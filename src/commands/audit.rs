//! `ovocli audit --limit N`：查看最近审计事件。
//!
//! 计划中的 API 是 `GET /api/v1/audit?limit=N`；当前 Core 骨架已实现
//! `GET /api/v1/audit/events?limit=N`，因此 404 时会做一次**同源**兼容回退。
//! 两者都 404 时明确报告"尚未实现"，绝不打印伪造或缓存的条目。

use ovonas_common::error::{Problem, codes};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::{Client, api_path, with_query};
use crate::error::CliError;

/// 审计主体。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Actor {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub uid: Option<u32>,
}

/// 审计事件。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditEvent {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub at: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub actor: Actor,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub detail: Option<Value>,
}

/// 合法的 `--limit` 范围（与 Core 的 `clamp(1, 500)` 一致，但超范围直接报错，
/// 避免用户以为拿到了 1000 条）。
pub const MAX_LIMIT: u32 = 500;

pub fn run(client: &mut Client, limit: u32) -> Result<(), CliError> {
    if limit == 0 || limit > MAX_LIMIT {
        return Err(CliError::Config(format!(
            "--limit 必须在 1..={MAX_LIMIT} 之间"
        )));
    }
    let value = fetch(client, limit)?;
    let events: Vec<AuditEvent> = super::list_from_value("audit", value, &["events", "items"])?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&events);
    }
    if events.is_empty() {
        printer.line("没有审计事件。");
        return Ok(());
    }
    for event in &events {
        let mut line = format!(
            "{:<24} {:<8} {:<28} {:<8}",
            event.at.as_deref().unwrap_or("-"),
            event.outcome.as_deref().unwrap_or("-"),
            event.action,
            event.source.as_deref().unwrap_or("-"),
        );
        if let Some(target) = &event.target {
            line.push_str(&format!(" {target}"));
        }
        if !event.actor.name.is_empty() {
            line.push_str(&format!("  by {}", event.actor.name));
        }
        printer.line(line);
    }
    Ok(())
}

fn fetch(client: &mut Client, limit: u32) -> Result<Value, CliError> {
    let limit_text = limit.to_string();
    let params: [(&str, &str); 1] = [("limit", limit_text.as_str())];
    let primary = with_query(&api_path("/audit"), &params);
    match client.get_value(&primary) {
        Ok(value) => Ok(value),
        Err(error) if error.is_not_found() => {
            let fallback = with_query(&api_path("/audit/events"), &params);
            match client.get_value(&fallback) {
                Ok(value) => Ok(value),
                Err(error) if error.is_not_found() => Err(CliError::Http {
                    status: 404,
                    problem: Some(Problem::new(
                        codes::NOT_FOUND,
                        "Core 尚未实现审计接口（/api/v1/audit 与 /api/v1/audit/events 均返回 404）",
                    )),
                    body: String::new(),
                }),
                Err(other) => Err(other),
            }
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVENT_JSON: &str = r#"{
        "id":"11111111-2222-3333-4444-555555555555",
        "at":"2026-12-09T10:00:00Z",
        "source":"core",
        "actor":{"kind":"administrator","name":"alice","uid":1000},
        "action":"storage.pool.create",
        "target":"/dev/disk/by-id/ata-demo",
        "outcome":"success"
    }"#;

    #[test]
    fn parses_items_events_and_bare_lists() {
        for document in [
            format!(r#"{{"items":[{EVENT_JSON}]}}"#),
            format!(r#"{{"events":[{EVENT_JSON}]}}"#),
            format!("[{EVENT_JSON}]"),
        ] {
            let value: Value = serde_json::from_str(&document).expect("json");
            let events: Vec<AuditEvent> =
                super::super::list_from_value("audit", value, &["events", "items"]).expect("list");
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].action, "storage.pool.create");
            assert_eq!(events[0].actor.name, "alice");
        }
    }

    #[test]
    fn json_shape_is_stable() {
        let event: AuditEvent = serde_json::from_str(EVENT_JSON).expect("event");
        let value = serde_json::to_value(&event).expect("json");
        for key in [
            "id",
            "at",
            "source",
            "actor",
            "action",
            "target",
            "outcome",
            "request_id",
            "detail",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["actor"]["name"], "alice");
    }

    #[test]
    fn rejects_out_of_range_limit_before_any_request() {
        let mut client = Client::new(
            crate::client::ClientOptions {
                server: "https://127.0.0.1:8443".to_owned(),
                insecure: false,
                cookie_file: None,
            },
            crate::output::Printer::new(true),
        )
        .expect("client");
        for limit in [0, MAX_LIMIT + 1] {
            let error = run(&mut client, limit).expect_err("must reject");
            assert_eq!(error.exit_code(), crate::error::EXIT_USAGE);
        }
    }

    #[test]
    fn double_404_reports_unimplemented_with_not_found_code() {
        let error = CliError::Http {
            status: 404,
            problem: Some(Problem::new(
                codes::NOT_FOUND,
                "Core 尚未实现审计接口（/api/v1/audit 与 /api/v1/audit/events 均返回 404）",
            )),
            body: String::new(),
        };
        assert_eq!(error.exit_code(), crate::error::EXIT_NOT_FOUND);
        assert!(error.render().contains("尚未在当前 Core 版本实现"));
    }
}
