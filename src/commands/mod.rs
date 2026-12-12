//! `ovocli` 子命令实现。
//!
//! 所有命令只经过 Core HTTP API，不直接访问 Helper、设备或配置文件。
//!
//! 列表类接口的响应形态尚未冻结：CLI 同时接受裸数组与 `{"<key>":[...]}`，
//! 但**只解析真实响应**，不在本地编造条目。

pub mod apps;
pub mod audit;
pub mod deps;
pub mod doctor;
pub mod files;
pub mod login;
pub mod reauth;
pub mod services;
pub mod shares;
pub mod status;
pub mod storage;
pub mod system;
pub mod tasks;
pub mod users;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::CliError;

/// 从裸数组或包装对象里取出列表并反序列化。
///
/// `keys` 按优先级尝试（例如 `["pools", "items"]`）。找不到时返回明确的协议错误，
/// 而不是打印空列表——空列表只应来自服务端真实的空数组。
pub fn list_from_value<T: DeserializeOwned>(
    what: &str,
    value: Value,
    keys: &[&str],
) -> Result<Vec<T>, CliError> {
    let items = match value {
        Value::Array(items) => Value::Array(items),
        Value::Object(mut map) => {
            let mut found = None;
            for key in keys {
                if let Some(inner) = map.remove(*key) {
                    found = Some((key, inner));
                    break;
                }
            }
            let Some((key, inner)) = found else {
                return Err(CliError::Protocol(format!(
                    "{what} 响应缺少列表字段（尝试过：{}）",
                    keys.join(", ")
                )));
            };
            if !inner.is_array() {
                return Err(CliError::Protocol(format!(
                    "{what} 响应的 `{key}` 不是数组"
                )));
            }
            inner
        }
        other => {
            return Err(CliError::Protocol(format!(
                "{what} 响应既不是数组也不是对象：{}",
                compact(&other)
            )));
        }
    };
    serde_json::from_value(items)
        .map_err(|error| CliError::Protocol(format!("{what} 列表条目不符合预期：{error}")))
}

/// 单个资源可能被包装成 `{"pool": {...}}`；取出内层对象，否则原样返回。
#[must_use]
pub fn unwrap_object(value: Value, keys: &[&str]) -> Value {
    if let Value::Object(map) = &value {
        for key in keys {
            if let Some(inner) = map.get(*key) {
                if inner.is_object() {
                    return inner.clone();
                }
            }
        }
    }
    value
}

/// 高危操作提交后返回给调用方的统一 JSON 形状。
#[derive(Debug, Clone, Serialize)]
pub struct MutationOutcome {
    /// 稳定动作名，例如 `app.install`。
    pub action: String,
    /// 操作目标（池 UUID / 应用 ID / 路径）。
    pub target: String,
    /// 服务端原始响应（可能是 `null`、任务对象或应用对象）。
    pub response: Value,
}

impl MutationOutcome {
    #[must_use]
    pub fn new(action: impl Into<String>, target: impl Into<String>, response: Value) -> Self {
        Self {
            action: action.into(),
            target: target.into(),
            response,
        }
    }

    /// 从常见字段里挑出任务 ID，仅用于人类可读输出。
    #[must_use]
    pub fn task_id(&self) -> Option<&str> {
        ["task_id", "task", "id"]
            .iter()
            .find_map(|key| self.response.get(*key).and_then(Value::as_str))
    }
}

/// 统一打印高危/变更类操作的提交结果（`--json` 时输出 [`MutationOutcome`]）。
pub fn emit_mutation(
    client: &crate::client::Client,
    outcome: &MutationOutcome,
) -> Result<(), CliError> {
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(outcome);
    }
    match outcome.task_id() {
        Some(task) => printer.line(format!("已提交 {}：{task}", outcome.action)),
        None => printer.line(format!("已完成 {}：{}", outcome.action, outcome.target)),
    }
    Ok(())
}

fn compact(value: &Value) -> String {
    let text = value.to_string();
    text.chars().take(120).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    struct Item {
        name: String,
    }

    #[test]
    fn accepts_bare_and_wrapped_lists() {
        let bare = serde_json::json!([{"name":"a"}]);
        let items: Vec<Item> = list_from_value("demo", bare, &["items"]).expect("bare");
        assert_eq!(items.len(), 1);

        let wrapped = serde_json::json!({"items":[{"name":"a"},{"name":"b"}]});
        let items: Vec<Item> = list_from_value("demo", wrapped, &["items"]).expect("wrapped");
        assert_eq!(items.len(), 2);
    }

    #[test]
    fn tries_keys_in_order() {
        let value = serde_json::json!({"items":[{"name":"x"}]});
        let items: Vec<Item> =
            list_from_value("demo", value, &["apps", "items"]).expect("fallback");
        assert_eq!(items[0].name, "x");
    }

    #[test]
    fn missing_list_field_is_an_error_not_empty() {
        let value = serde_json::json!({"status":"ok"});
        let error = list_from_value::<Item>("demo", value, &["items"]).expect_err("must fail");
        assert!(error.to_string().contains("缺少列表字段"));
        assert!(!error.to_string().contains("[]"));
    }

    #[test]
    fn non_array_field_is_rejected() {
        let value = serde_json::json!({"items":"nope"});
        let error = list_from_value::<Item>("demo", value, &["items"]).expect_err("must fail");
        assert!(error.to_string().contains("不是数组"));
    }

    #[test]
    fn unwraps_nested_resource_object() {
        let value = serde_json::json!({"pool":{"id":"p1"}});
        assert_eq!(unwrap_object(value, &["pool"])["id"], "p1");

        let value = serde_json::json!({"id":"p1"});
        assert_eq!(unwrap_object(value, &["pool"])["id"], "p1");
    }

    #[test]
    fn mutation_outcome_shape_is_stable() {
        let outcome = MutationOutcome::new(
            "app.install",
            "jellyfin",
            serde_json::json!({"task_id":"t1"}),
        );
        assert_eq!(outcome.task_id(), Some("t1"));
        let value = serde_json::to_value(&outcome).expect("json");
        assert_eq!(value["action"], "app.install");
        assert_eq!(value["target"], "jellyfin");
        assert_eq!(value["response"]["task_id"], "t1");
        assert!(value.get("password").is_none());
    }

    #[test]
    fn mutation_outcome_tolerates_null_response() {
        let outcome = MutationOutcome::new("files.mkdir", "/data/docs", Value::Null);
        assert!(outcome.task_id().is_none());
        assert_eq!(
            serde_json::to_value(&outcome).expect("json"),
            serde_json::json!({
                "action": "files.mkdir",
                "target": "/data/docs",
                "response": null
            })
        );
    }
}
