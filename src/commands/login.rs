//! `ovocli login`：建立 Web 会话（`POST /api/v1/auth/login`）。
//!
//! 默认**不保存**会话：Cookie 只存在于当前进程，命令退出即失效（§21.1 / §2.7）。
//! 只有显式给出全局参数 `--cookie-file <PATH>` 时才写入 0600 明文文件，
//! 用于开发/调试；自动化场景仍不支持长期凭据。
//!
//! 登录响应里的 `csrf_token` 与 Cookie 成对使用：CLI 把它保存在同一会话文件里
//! （单独的注释行，绝不作为 Cookie 发送），后续写操作自动放进 `X-CSRF-Token`。

use ovonas_common::secret::SecretString;
use serde::{Deserialize, Serialize};

use crate::client::{Client, api_path};
use crate::error::CliError;

#[derive(Debug, Serialize)]
struct LoginRequest {
    username: String,
    password: SecretString,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct LoginUser {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    role: Option<String>,
}

/// 登录响应：字段容忍扩展（`username`/`role` 可能在顶层或 `user` 对象内）。
#[derive(Debug, Clone, Default, Deserialize)]
struct LoginResponse {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    user: Option<LoginUser>,
    /// 非 HttpOnly；写操作必须回传。
    #[serde(default)]
    csrf_token: Option<String>,
}

/// 展示给用户的登录结果（不含任何凭据）。
#[derive(Debug, Clone, Serialize)]
pub struct LoginOutcome {
    pub username: String,
    pub role: Option<String>,
    pub session_saved: bool,
    pub cookie_file: Option<String>,
    /// 拿到了 CSRF token（不代表会被保存；未保存时仅当前进程可用）。
    pub csrf_ready: bool,
}

pub fn run(client: &mut Client, username: Option<String>) -> Result<(), CliError> {
    ensure_interactive()?;
    let username = match username {
        Some(username) if !username.trim().is_empty() => username.trim().to_owned(),
        Some(_) => return Err(CliError::Config("用户名不能为空".to_owned())),
        None => prompt_username()?,
    };
    let password = rpassword::prompt_password(format!("{username} 的密码（不保存）："))
        .map_err(|error| CliError::Prompt(error.to_string()))?;
    if password.is_empty() {
        return Err(CliError::Prompt("密码为空，已取消".to_owned()));
    }

    let response: LoginResponse = client.post(
        &api_path("/auth/login"),
        &LoginRequest {
            username: username.clone(),
            password: SecretString::new(password),
        },
    )?;

    let LoginResponse {
        username: top_username,
        role: top_role,
        user,
        csrf_token,
    } = response;
    let resolved_username = top_username
        .or_else(|| user.as_ref().and_then(|user| user.username.clone()))
        .unwrap_or(username);
    let resolved_role = top_role.or_else(|| user.and_then(|user| user.role));

    let csrf_ready = csrf_token
        .as_deref()
        .is_some_and(|token| !token.trim().is_empty());
    client.set_csrf(csrf_token);

    let session_saved = client.cookie_file().is_some();
    if session_saved {
        client.save_session()?;
    }
    if !client.has_session() {
        crate::output::Printer::hint("提示：服务端未返回会话 Cookie，后续请求可能需要重新登录。");
    }
    if !csrf_ready {
        crate::output::Printer::hint(
            "提示：服务端未返回 CSRF token，后续写操作可能被拒绝（HTTP 403）。",
        );
    }

    let outcome = LoginOutcome {
        username: resolved_username,
        role: resolved_role,
        session_saved,
        cookie_file: client.cookie_file().map(|path| path.display().to_string()),
        csrf_ready,
    };
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&outcome);
    }
    printer.line(format!(
        "已登录：{}（角色 {}）",
        outcome.username,
        outcome.role.as_deref().unwrap_or("未知")
    ));
    match &outcome.cookie_file {
        Some(path) => crate::output::Printer::hint(format!(
            "会话 Cookie 与 CSRF token 已保存到 {path}（明文，0600，仅开发用途；默认不建议保存）"
        )),
        None => printer.line("会话只保存在当前进程内，命令退出后立即失效。"),
    }
    Ok(())
}

fn prompt_username() -> Result<String, CliError> {
    use std::io::Write;
    print!("用户名：");
    std::io::stdout()
        .flush()
        .map_err(|error| CliError::Prompt(error.to_string()))?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|error| CliError::Prompt(error.to_string()))?;
    let username = line.trim().to_owned();
    if username.is_empty() {
        return Err(CliError::Prompt("用户名不能为空".to_owned()));
    }
    Ok(username)
}

fn ensure_interactive() -> Result<(), CliError> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() || std::io::stderr().is_terminal() {
        return Ok(());
    }
    Err(CliError::Prompt(
        "需要交互式终端输入密码；v1 不支持自动化/无 TTY 场景".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flat_login_response() {
        let response: LoginResponse = serde_json::from_str(
            r#"{"username":"alice","role":"administrator","csrf_token":"tok"}"#,
        )
        .expect("deserialize");
        assert_eq!(response.username.as_deref(), Some("alice"));
        assert_eq!(response.role.as_deref(), Some("administrator"));
        assert_eq!(response.csrf_token.as_deref(), Some("tok"));
        assert!(response.user.is_none());
    }

    #[test]
    fn parses_nested_login_response() {
        let response: LoginResponse =
            serde_json::from_str(r#"{"user":{"username":"bob","role":"readonly"}}"#)
                .expect("deserialize");
        assert!(response.username.is_none());
        assert_eq!(
            response.user.as_ref().and_then(|user| user.role.as_deref()),
            Some("readonly")
        );
    }

    #[test]
    fn ignores_extra_fields() {
        let response: LoginResponse = serde_json::from_str(
            r#"{"username":"alice","csrf_token":"x","expires_at":"2026-12-09T10:00:00Z"}"#,
        )
        .expect("deserialize");
        assert_eq!(response.username.as_deref(), Some("alice"));
    }

    #[test]
    fn login_request_hides_password_in_debug() {
        let request = LoginRequest {
            username: "alice".to_owned(),
            password: SecretString::new("hunter2"),
        };
        assert!(!format!("{request:?}").contains("hunter2"));
    }

    #[test]
    fn outcome_shape_is_stable_and_secret_free() {
        let outcome = LoginOutcome {
            username: "alice".to_owned(),
            role: Some("administrator".to_owned()),
            session_saved: true,
            cookie_file: Some("/tmp/cookie".to_owned()),
            csrf_ready: true,
        };
        let value = serde_json::to_value(&outcome).expect("json");
        assert_eq!(value["username"], "alice");
        assert_eq!(value["session_saved"], true);
        assert_eq!(value["csrf_ready"], true);
        assert!(value.get("password").is_none());
        assert!(value.get("csrf_token").is_none());
    }
}
