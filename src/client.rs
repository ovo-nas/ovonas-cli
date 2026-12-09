//! Core API 客户端（只用 HTTP，不直接接触 Helper / 设备）。
//!
//! 安全约定（§21.1 / §2.7）：
//! - CLI 不保存长期凭据；`login` 的会话默认只存在于当前进程；
//! - 只有显式给出 `--cookie-file` 时才读写会话文件（明文，0600，仅开发用途）；
//! - sudo 密码只在 `reauth` 一次请求内存在内存里，由 `SecretString` 负责零化；
//! - 请求/错误信息不记录密码与 Cookie。

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ovonas_common::API_PREFIX;
use reqwest::Method;
use reqwest::blocking::Client as HttpClient;
use reqwest::header::{ACCEPT, CONTENT_TYPE, COOKIE, HeaderMap, SET_COOKIE};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::CliError;
use crate::output::Printer;

/// 客户端选项。
#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub server: String,
    /// 允许自签证书（关闭证书校验），仅开发环境。
    pub insecure: bool,
    /// 可选会话 Cookie 文件；`None` 表示完全不落地。
    pub cookie_file: Option<PathBuf>,
}

/// API 客户端。
#[derive(Debug)]
pub struct Client {
    base: String,
    http: HttpClient,
    session: Session,
    printer: Printer,
}

impl Client {
    pub fn new(options: ClientOptions, printer: Printer) -> Result<Self, CliError> {
        // 提前校验 URL，避免第一次请求才失败。
        join_url(&options.server, "/")?;
        let base = options.server.trim().trim_end_matches('/').to_owned();
        let http = HttpClient::builder()
            .danger_accept_invalid_certs(options.insecure)
            .timeout(Duration::from_secs(30))
            .user_agent(format!("ovocli/{}", ovonas_common::VERSION))
            .build()
            .map_err(|error| CliError::Config(format!("无法初始化 HTTP 客户端：{error}")))?;
        if options.insecure {
            Printer::hint("警告：--insecure 已关闭证书校验，仅限开发环境使用。");
        }
        let session = Session::load(options.cookie_file)?;
        Ok(Self {
            base,
            http,
            session,
            printer,
        })
    }

    #[must_use]
    pub fn printer(&self) -> Printer {
        self.printer
    }

    /// 当前进程是否有会话 Cookie。
    #[must_use]
    pub fn has_session(&self) -> bool {
        !self.session.cookies.is_empty()
    }

    /// 会话文件路径（`--cookie-file`）。
    #[must_use]
    pub fn cookie_file(&self) -> Option<&Path> {
        self.session.path.as_deref()
    }

    /// 把当前会话写入 `--cookie-file`（仅登录命令显式调用）。
    pub fn save_session(&self) -> Result<(), CliError> {
        self.session.save()
    }

    pub fn get<T: DeserializeOwned>(&mut self, path: &str) -> Result<T, CliError> {
        let text = self.send(Method::GET, path, None)?;
        decode(path, &text)
    }

    pub fn post<B: Serialize, T: DeserializeOwned>(
        &mut self,
        path: &str,
        body: &B,
    ) -> Result<T, CliError> {
        let text = self.post_raw(path, body)?;
        decode(path, &text)
    }

    fn post_raw<B: Serialize>(&mut self, path: &str, body: &B) -> Result<String, CliError> {
        let payload = serde_json::to_vec(body)
            .map_err(|error| CliError::Protocol(format!("无法序列化请求体：{error}")))?;
        self.send(Method::POST, path, Some(payload))
    }

    fn send(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<String, CliError> {
        let url = join_url(&self.base, path)?;
        let mut request = self
            .http
            .request(method, &url)
            .header(ACCEPT, "application/json");
        if let Some(cookie) = self.session.header_value() {
            request = request.header(COOKIE, cookie);
        }
        if let Some(payload) = body {
            request = request
                .header(CONTENT_TYPE, "application/json")
                .body(payload);
        }
        let response = request
            .send()
            .map_err(|error| map_reqwest(&self.base, error))?;
        self.session.update_from_headers(response.headers());
        let status = response.status().as_u16();
        let text = response
            .text()
            .map_err(|error| CliError::Protocol(format!("读取响应失败：{error}")))?;
        if !(200..300).contains(&status) {
            let problem = serde_json::from_str(&text).ok();
            return Err(CliError::Http {
                status,
                problem,
                body: text,
            });
        }
        Ok(text)
    }
}

fn decode<T: DeserializeOwned>(path: &str, text: &str) -> Result<T, CliError> {
    if text.trim().is_empty() {
        return Err(CliError::Protocol(format!("{path} 返回了空响应")));
    }
    serde_json::from_str(text)
        .map_err(|error| CliError::Protocol(format!("{path} 响应不符合预期：{error}")))
}

fn map_reqwest(server: &str, error: reqwest::Error) -> CliError {
    if error.is_timeout() {
        CliError::Timeout(error.to_string())
    } else {
        CliError::Network {
            server: server.to_owned(),
            detail: error.to_string(),
        }
    }
}

/// 拼接 API 路径；`suffix` 以 `/` 开头。
#[must_use]
pub fn api_path(suffix: &str) -> String {
    format!("{API_PREFIX}{suffix}")
}

/// 拼接 `--server` 与 API 路径，并做严格校验。
///
/// 只允许 `http://` / `https://`，不允许在 server 里带查询、片段或路径，
/// 也不允许路径里出现 `..`，避免把请求发到非预期位置。
pub fn join_url(base: &str, path: &str) -> Result<String, CliError> {
    let base = base.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err(CliError::Config("--server 不能为空".to_owned()));
    }
    let rest = if let Some(rest) = base.strip_prefix("https://") {
        rest
    } else if let Some(rest) = base.strip_prefix("http://") {
        rest
    } else {
        return Err(CliError::Config(format!(
            "--server 必须以 https:// 或 http:// 开头：{base}"
        )));
    };
    if rest.is_empty() || rest.starts_with('/') {
        return Err(CliError::Config(format!("--server 缺少主机名：{base}")));
    }
    if rest.contains(['?', '#']) {
        return Err(CliError::Config(format!(
            "--server 不能包含查询或片段：{base}"
        )));
    }
    // 允许主机名 + 可选端口，不允许内嵌路径：避免 `https://host/prefix` 的歧义。
    if rest.contains('/') {
        return Err(CliError::Config(format!(
            "--server 不能包含路径前缀：{base}"
        )));
    }
    if !path.starts_with('/') {
        return Err(CliError::Config(format!("API 路径必须以 / 开头：{path}")));
    }
    if path.split('/').any(|segment| segment == "..") {
        return Err(CliError::Config(format!("API 路径不允许包含 ..：{path}")));
    }
    Ok(format!("{base}{path}"))
}

/// 会话 Cookie（内存 + 可选文件）。
#[derive(Debug, Default)]
struct Session {
    cookies: BTreeMap<String, String>,
    path: Option<PathBuf>,
}

impl Session {
    fn load(path: Option<PathBuf>) -> Result<Self, CliError> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        match std::fs::metadata(&path) {
            Ok(metadata) => {
                let mode = metadata.permissions().mode();
                if mode & 0o077 != 0 {
                    return Err(CliError::Config(format!(
                        "会话文件 {} 权限过宽（要求 0600），请执行 chmod 600",
                        path.display()
                    )));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    cookies: BTreeMap::new(),
                    path: Some(path),
                });
            }
            Err(error) => {
                return Err(CliError::Config(format!(
                    "无法读取会话文件 {}：{error}",
                    path.display()
                )));
            }
        }
        let text = std::fs::read_to_string(&path).map_err(|error| {
            CliError::Config(format!("无法读取会话文件 {}：{error}", path.display()))
        })?;
        let mut cookies = BTreeMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((name, value)) = line.split_once('=') {
                let name = name.trim();
                let value = value.trim();
                if !name.is_empty() && !value.is_empty() {
                    cookies.insert(name.to_owned(), value.to_owned());
                }
            }
        }
        Ok(Self {
            cookies,
            path: Some(path),
        })
    }

    fn header_value(&self) -> Option<String> {
        if self.cookies.is_empty() {
            return None;
        }
        Some(
            self.cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    fn update_from_headers(&mut self, headers: &HeaderMap) {
        for value in headers.get_all(SET_COOKIE) {
            let Ok(text) = value.to_str() else {
                continue;
            };
            let Some(pair) = text.split(';').next() else {
                continue;
            };
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            let name = name.trim();
            let value = value.trim();
            if name.is_empty() {
                continue;
            }
            if value.is_empty() || text.to_ascii_lowercase().contains("max-age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
    }

    fn save(&self) -> Result<(), CliError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let mut text =
            String::from("# ovocli 会话 Cookie（明文保存，仅开发用途；请保持 0600 权限）\n");
        for (name, value) in &self.cookies {
            text.push_str(name);
            text.push('=');
            text.push_str(value);
            text.push('\n');
        }
        std::fs::write(path, text).map_err(|error| {
            CliError::Config(format!("无法写入会话文件 {}：{error}", path.display()))
        })?;
        let permissions = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(path, permissions).map_err(|error| {
            CliError::Config(format!("无法设置会话文件权限 {}：{error}", path.display()))
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_default_server_with_api_path() {
        assert_eq!(
            join_url("https://127.0.0.1:8443", "/api/v1/health").expect("join"),
            "https://127.0.0.1:8443/api/v1/health"
        );
        assert_eq!(
            join_url("https://127.0.0.1:8443/", "/api/v1/health").expect("join"),
            "https://127.0.0.1:8443/api/v1/health"
        );
        assert_eq!(
            join_url("http://nas.local:8080", "/api/v1/tasks").expect("join"),
            "http://nas.local:8080/api/v1/tasks"
        );
    }

    #[test]
    fn rejects_malformed_servers() {
        for server in [
            "",
            "127.0.0.1:8443",
            "ftp://nas",
            "https://",
            "https:///api",
            "https://nas.local/api",
            "https://nas.local?x=1",
        ] {
            assert!(join_url(server, "/api/v1/health").is_err(), "{server}");
        }
    }

    #[test]
    fn rejects_unsafe_paths() {
        assert!(join_url("https://nas.local", "api/v1/health").is_err());
        assert!(join_url("https://nas.local", "/api/../etc").is_err());
    }

    #[test]
    fn api_path_uses_versioned_prefix() {
        assert_eq!(api_path("/health"), "/api/v1/health");
        assert_eq!(api_path("/system/info"), "/api/v1/system/info");
        assert_eq!(api_path("/auth/reauth"), "/api/v1/auth/reauth");
    }

    #[test]
    fn cookies_are_merged_and_deleted() {
        let mut session = Session::default();
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            "ovonas_session=abc123; Path=/; HttpOnly; Secure; SameSite=Lax"
                .parse()
                .expect("header"),
        );
        headers.append(SET_COOKIE, "csrf=xyz; Path=/".parse().expect("header"));
        session.update_from_headers(&headers);
        assert_eq!(
            session.header_value().as_deref(),
            Some("csrf=xyz; ovonas_session=abc123")
        );

        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            "ovonas_session=; Path=/; Max-Age=0"
                .parse()
                .expect("header"),
        );
        session.update_from_headers(&headers);
        assert_eq!(session.header_value().as_deref(), Some("csrf=xyz"));
        assert!(headers.get(SET_COOKIE).is_some());
    }

    #[test]
    fn missing_cookie_file_is_not_an_error() {
        let session =
            Session::load(Some(PathBuf::from("/nonexistent/ovocli-cookie"))).expect("load");
        assert!(session.header_value().is_none());
    }
}
