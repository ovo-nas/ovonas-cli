//! `ovocli tasks ...`：任务列表、详情与等待（`GET /api/v1/tasks[/{id}]`）。
//!
//! - `tasks [ID]`：列表或详情；
//! - `tasks list` / `tasks show <ID>`：显式写法；
//! - `tasks wait <ID> [--timeout 300]`：固定 1 秒轮询直到终态。
//!
//! Core 的列表响应允许两种形态：`{"tasks":[...]}`（推荐）或裸数组；
//! 任务详情允许裸任务对象或 `{"task":{...}}`。CLI 都接受，避免早期实现变更导致崩。
//!
//! 终态：`succeeded` / `failed` / `cancelled` / `interrupted`。
//! `--json` 时等待命令输出**服务端返回的最终任务对象原文**，不重新拼装；
//! 非成功终态的退出码由 [`crate::error::CliError::TaskFailed`] 映射。

use std::time::Duration;

use clap::Subcommand;
use ovonas_common::error::Problem;
use ovonas_common::task::Task;
use serde::Deserialize;
use serde_json::Value;

use crate::client::{Client, api_path, path_segment};
use crate::error::CliError;
use crate::output::Printer;

/// 等待任务的默认超时（秒）。
pub const DEFAULT_TIMEOUT_SECS: u64 = 300;
/// 轮询间隔：固定 1 秒，足以覆盖 Task Manager 的持久化节奏。
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// `tasks` 子命令。
#[derive(Debug, Subcommand)]
pub enum TasksCommand {
    /// 列出任务。
    List,
    /// 查看单个任务。
    Show {
        /// 任务 ID。
        id: String,
    },
    /// 轮询任务直到终态（succeeded/failed/cancelled/interrupted）。
    Wait {
        /// 任务 ID。
        id: String,
        /// 最长等待秒数，超时退出码 3。
        #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECS, value_name = "SECS")]
        timeout: u64,
    },
}

/// 任务列表响应。
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum TaskList {
    Wrapped { tasks: Vec<Task> },
    Bare(Vec<Task>),
}

impl TaskList {
    #[must_use]
    pub fn into_tasks(self) -> Vec<Task> {
        match self {
            Self::Wrapped { tasks } | Self::Bare(tasks) => tasks,
        }
    }
}

pub fn run(
    client: &mut Client,
    command: Option<TasksCommand>,
    id: Option<String>,
) -> Result<(), CliError> {
    match command {
        Some(TasksCommand::List) => list(client),
        Some(TasksCommand::Show { id }) => show(client, &id),
        Some(TasksCommand::Wait { id, timeout }) => wait_and_report(client, &id, timeout),
        None => match id {
            Some(id) => show(client, &id),
            None => list(client),
        },
    }
}

fn list(client: &mut Client) -> Result<(), CliError> {
    let list: TaskList = client.get(&api_path("/tasks"))?;
    let tasks = list.into_tasks();
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&tasks);
    }
    if tasks.is_empty() {
        printer.line("没有任务。");
        return Ok(());
    }
    for task in &tasks {
        print_task(printer, task);
    }
    Ok(())
}

fn show(client: &mut Client, id: &str) -> Result<(), CliError> {
    let task: Task = client.get(&task_url(id)?)?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&task);
    }
    print_task(printer, &task);
    Ok(())
}

fn task_url(id: &str) -> Result<String, CliError> {
    let id = path_segment("任务 ID", id)?;
    Ok(api_path(&format!("/tasks/{id}")))
}

fn print_task(printer: Printer, task: &Task) {
    let mut line = format!(
        "{}  {:<10}  {:<28}",
        task.id,
        task.status.as_str(),
        task.kind
    );
    if let Some(progress) = &task.progress {
        if let Some(percent) = progress.percent {
            line.push_str(&format!(" {percent:>3}%"));
        }
        if let Some(stage) = &progress.stage {
            line.push_str(&format!(" [{stage}]"));
        }
    }
    if let Some(target) = &task.target {
        line.push_str(&format!("  目标 {target}"));
    }
    printer.line(line);

    if let Some(error) = &task.error {
        printer.line(format!("    错误：[{}] {}", error.code, error.message));
    }
    if let Some(payload) = &task.result {
        printer.line(format!("    结果：{payload}"));
    }
}

/// 任务的最终快照（`raw` 是服务端原文，供 `--json` 原样输出）。
#[derive(Debug, Clone)]
pub struct FinalTask {
    pub id: String,
    pub status: String,
    pub value: Value,
}

impl FinalTask {
    fn from_value(requested_id: &str, value: Value) -> Result<Self, CliError> {
        // 容忍 `{"task":{...}}` 包装，但保留原文输出。
        let inner = value
            .get("task")
            .filter(|inner| inner.is_object())
            .unwrap_or(&value);
        let status = inner
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                CliError::Protocol(
                    "任务响应缺少 status 字段（后端未实现任务详情接口？）".to_owned(),
                )
            })?
            .to_owned();
        let id = inner
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or(requested_id)
            .to_owned();
        Ok(Self { id, status, value })
    }

    #[must_use]
    pub fn is_success(&self) -> bool {
        self.status == "succeeded"
    }

    /// 服务端的结构化错误（若任务失败且带 `error`）。
    #[must_use]
    pub fn problem(&self) -> Option<Problem> {
        let inner = self.value.get("task").unwrap_or(&self.value);
        inner
            .get("error")
            .filter(|error| error.is_object())
            .and_then(|error| serde_json::from_value(error.clone()).ok())
    }

    fn result(&self) -> Option<&Value> {
        let inner = self.value.get("task").unwrap_or(&self.value);
        inner.get("result").filter(|result| !result.is_null())
    }

    fn progress(&self) -> Option<&Value> {
        let inner = self.value.get("task").unwrap_or(&self.value);
        inner.get("progress").filter(|progress| !progress.is_null())
    }

    /// 非成功终态 → 结构化错误（附带错误码用于退出码映射）。
    #[must_use]
    pub fn into_failure(self) -> CliError {
        let (code, message) = match self.problem() {
            Some(problem) => {
                let message = match &problem.detail {
                    Some(detail) => format!("{}：{detail}", problem.message),
                    None => problem.message.clone(),
                };
                (Some(problem.code), message)
            }
            None => (None, format!("任务状态为 {}", self.status)),
        };
        CliError::TaskFailed {
            id: self.id,
            status: self.status,
            code,
            message,
        }
    }
}

/// 状态是否终态；未知状态按非终态处理（继续等待直到超时）。
#[must_use]
pub fn is_terminal(status: &str) -> bool {
    matches!(status, "succeeded" | "failed" | "cancelled" | "interrupted")
}

/// 固定 1 秒轮询，直到终态或超时。
pub fn wait(client: &mut Client, id: &str, timeout_secs: u64) -> Result<FinalTask, CliError> {
    let id = id.trim();
    if id.is_empty() {
        return Err(CliError::Config("任务 ID 不能为空".to_owned()));
    }
    let url = task_url(id)?;
    let mut waited = 0u64;
    loop {
        let value = client.get_value(&url)?;
        let task = FinalTask::from_value(id, value)?;
        if is_terminal(&task.status) {
            return Ok(task);
        }
        if waited >= timeout_secs {
            return Err(CliError::Timeout(format!(
                "等待任务 {id} 超过 {timeout_secs} 秒（当前状态 {}）",
                task.status
            )));
        }
        std::thread::sleep(POLL_INTERVAL);
        waited = waited.saturating_add(POLL_INTERVAL.as_secs().max(1));
    }
}

/// 打印（文本）或原样输出（JSON）最终任务对象。
pub fn report_final(client: &Client, task: &FinalTask) -> Result<(), CliError> {
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&task.value);
    }
    printer.line(format!("任务 {} 已到终态：{}", task.id, task.status));
    if let Some(progress) = task.progress() {
        let mut line = String::from("    进度");
        if let Some(percent) = progress.get("percent").and_then(Value::as_u64) {
            line.push_str(&format!(" {percent:>3}%"));
        }
        if let Some(stage) = progress.get("stage").and_then(Value::as_str) {
            line.push_str(&format!(" [{stage}]"));
        }
        if let Some(message) = progress.get("message").and_then(Value::as_str) {
            line.push_str(&format!(" {message}"));
        }
        printer.line(line);
    }
    if let Some(result) = task.result() {
        printer.line(format!("    结果：{result}"));
    }
    if let Some(problem) = task.problem() {
        printer.line(format!("    错误：[{}] {}", problem.code, problem.message));
        if let Some(detail) = &problem.detail {
            printer.line(format!("    {detail}"));
        }
        if let Some(trace) = &problem.trace_id {
            printer.line(format!("    trace {trace}"));
        }
    }
    Ok(())
}

/// 成功返回 `Ok(())`，否则把最终任务转成结构化错误。
pub fn ensure_succeeded(task: FinalTask) -> Result<(), CliError> {
    if task.is_success() {
        Ok(())
    } else {
        Err(task.into_failure())
    }
}

fn wait_and_report(client: &mut Client, id: &str, timeout: u64) -> Result<(), CliError> {
    let task = wait(client, id, timeout)?;
    report_final(client, &task)?;
    ensure_succeeded(task)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TASK_JSON: &str = r#"{
        "id":"11111111-2222-3333-4444-555555555555",
        "kind":"storage.pool.create",
        "status":"running",
        "target":"ata-demo",
        "payload":{},
        "progress":{"percent":40,"stage":"mkfs"},
        "created_at":"2026-12-09T10:00:00Z",
        "updated_at":"2026-12-09T10:01:00Z"
    }"#;

    #[test]
    fn accepts_wrapped_task_list() {
        let list: TaskList =
            serde_json::from_str(&format!(r#"{{"tasks":[{TASK_JSON}]}}"#)).expect("deserialize");
        let tasks = list.into_tasks();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].status.as_str(), "running");
    }

    #[test]
    fn accepts_bare_task_array() {
        let list: TaskList = serde_json::from_str(&format!("[{TASK_JSON}]")).expect("deserialize");
        assert_eq!(list.into_tasks().len(), 1);
    }

    #[test]
    fn accepts_empty_forms() {
        let list: TaskList = serde_json::from_str(r#"{"tasks":[]}"#).expect("wrapped");
        assert!(list.into_tasks().is_empty());
        let list: TaskList = serde_json::from_str("[]").expect("bare");
        assert!(list.into_tasks().is_empty());
    }

    #[test]
    fn terminal_states_are_recognised() {
        for status in ["succeeded", "failed", "cancelled", "interrupted"] {
            assert!(is_terminal(status), "{status}");
        }
        for status in ["queued", "running", ""] {
            assert!(!is_terminal(status), "{status}");
        }
    }

    #[test]
    fn final_task_keeps_the_server_document_verbatim() {
        let value: Value = serde_json::from_str(
            r#"{"id":"t1","status":"succeeded","result":{"pool":"p1"},"extra":{"x":1}}"#,
        )
        .expect("json");
        let task = FinalTask::from_value("t1", value.clone()).expect("task");
        assert_eq!(task.id, "t1");
        assert!(task.is_success());
        assert_eq!(task.value, value);
        assert_eq!(task.result().expect("result")["pool"], "p1");
    }

    #[test]
    fn final_task_unwraps_envelope_but_outputs_original() {
        let value: Value =
            serde_json::from_str(r#"{"task":{"id":"t2","status":"failed"}}"#).expect("json");
        let task = FinalTask::from_value("fallback", value.clone()).expect("task");
        assert_eq!(task.id, "t2");
        assert_eq!(task.status, "failed");
        assert_eq!(task.value, value);
        assert!(!task.is_success());
    }

    #[test]
    fn missing_status_is_a_protocol_error() {
        let value: Value = serde_json::from_str(r#"{"ok":true}"#).expect("json");
        let error = FinalTask::from_value("t", value).expect_err("must fail");
        assert!(error.to_string().contains("缺少 status"));
    }

    #[test]
    fn failure_keeps_problem_code_for_exit_mapping() {
        let value: Value = serde_json::from_str(
            r#"{"id":"t3","status":"failed","error":{"code":"storage.device_protected","message":"设备受保护","detail":"系统盘"}}"#,
        )
        .expect("json");
        let task = FinalTask::from_value("t3", value).expect("task");
        assert_eq!(
            task.problem().expect("problem").code,
            "storage.device_protected"
        );
        let error = task.into_failure();
        assert_eq!(error.exit_code(), crate::error::EXIT_FORBIDDEN);
        let rendered = error.render();
        assert!(rendered.contains("设备受保护"));
        assert!(rendered.contains("系统盘"));
    }

    #[test]
    fn cancelled_task_is_a_generic_error() {
        let value: Value =
            serde_json::from_str(r#"{"id":"t4","status":"cancelled"}"#).expect("json");
        let error = FinalTask::from_value("t4", value)
            .expect("task")
            .into_failure();
        assert_eq!(error.exit_code(), crate::error::EXIT_ERROR);
        assert!(error.to_string().contains("cancelled"));
    }

    #[test]
    fn empty_task_id_is_rejected_before_any_request() {
        let mut client = Client::new(
            crate::client::ClientOptions {
                server: "https://127.0.0.1:8443".to_owned(),
                insecure: false,
                cookie_file: None,
            },
            Printer::new(true),
        )
        .expect("client");
        let error = wait(&mut client, "  ", 1).expect_err("must fail");
        assert_eq!(error.exit_code(), crate::error::EXIT_USAGE);
    }
}
