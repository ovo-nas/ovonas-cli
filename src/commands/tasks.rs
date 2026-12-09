//! `ovocli tasks [ID]`：任务列表或单个任务详情（`GET /api/v1/tasks`）。
//!
//! Core 的列表响应允许两种形态：`{"tasks":[...]}`（推荐）或裸数组。
//! CLI 两者都接受，避免 Core 早期实现变更导致 CLI 直接崩。

use ovonas_common::task::Task;
use serde::Deserialize;

use crate::client::{Client, api_path};
use crate::error::CliError;
use crate::output::Printer;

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

pub fn run(client: &mut Client, id: Option<String>) -> Result<(), CliError> {
    let printer = client.printer();
    if let Some(id) = id {
        let task: Task = client.get(&api_path(&format!("/tasks/{id}")))?;
        if printer.is_json() {
            return printer.emit(&task);
        }
        print_task(printer, &task);
        return Ok(());
    }

    let list: TaskList = client.get(&api_path("/tasks"))?;
    let tasks = list.into_tasks();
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
}
