//! `ovocli users`：查看 ovoNAS 用户（`GET /api/v1/users`）。
//!
//! 计划中的 API；需要 `UserManage` 权限（或只读子集，由 Core 决定）。
//! 只展示非敏感字段，绝不请求或打印密码哈希。

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::{Client, api_path};
use crate::error::CliError;

/// 用户视图（与 Core 的 `UserView` 同形，额外字段忽略）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct User {
    #[serde(default)]
    pub id: Option<i64>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub host_uid: Option<u32>,
    #[serde(default)]
    pub created_at: Option<String>,
}

pub fn run(client: &mut Client) -> Result<(), CliError> {
    let value: Value = client.get_value(&api_path("/users"))?;
    let users: Vec<User> = super::list_from_value("users", value, &["users", "items"])?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&users);
    }
    if users.is_empty() {
        printer.line("没有用户。");
        return Ok(());
    }
    for user in &users {
        let mut line = format!(
            "{:<6} {:<24} {:<14}",
            user.id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "-".to_owned()),
            user.username,
            user.role.as_deref().unwrap_or("-"),
        );
        if let Some(uid) = user.host_uid {
            line.push_str(&format!(" uid={uid}"));
        }
        if let Some(created_at) = &user.created_at {
            line.push_str(&format!("  {created_at}"));
        }
        printer.line(line);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER_JSON: &str = r#"{
        "id":1,"username":"alice","role":"administrator","host_uid":1000
    }"#;

    #[test]
    fn parses_user_list_variants() {
        let value: Value =
            serde_json::from_str(&format!(r#"{{"users":[{USER_JSON}]}}"#)).expect("json");
        let users: Vec<User> =
            super::super::list_from_value("users", value, &["users", "items"]).expect("list");
        assert_eq!(users[0].username, "alice");
        assert_eq!(users[0].id, Some(1));

        let value: Value = serde_json::from_str(&format!("[{USER_JSON}]")).expect("json");
        let users: Vec<User> =
            super::super::list_from_value("users", value, &["users"]).expect("list");
        assert_eq!(users[0].host_uid, Some(1000));
    }

    #[test]
    fn json_shape_is_stable_and_has_no_password() {
        let user: User = serde_json::from_str(USER_JSON).expect("user");
        let value = serde_json::to_value(&user).expect("json");
        for key in ["id", "username", "role", "host_uid", "created_at"] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert!(value.get("password_hash").is_none());
        assert!(value.get("password").is_none());
    }

    #[test]
    fn missing_id_and_role_are_tolerated() {
        let user: User = serde_json::from_str(r#"{"username":"bob"}"#).expect("user");
        assert!(user.id.is_none());
        assert!(user.role.is_none());
    }
}
