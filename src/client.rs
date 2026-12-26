//! Core API 客户端（只用 HTTP，不直接接触 Helper / 设备）。
//!
//! 安全约定（§21.1 / §2.7）：
//! - CLI 不保存长期凭据；`login` 的会话默认只存在于当前进程；
//! - 只有显式给出 `--cookie-file` 时才读写会话文件（明文，0600，仅开发用途）；
//! - sudo 密码只在 `reauth` 一次请求内存在内存里，由 `SecretString` 负责零化；
//! - 一次性授权（`X-Ovonas-Ticket`）只存在于当前进程，从不落地；
//! - 请求/错误信息不记录密码、Cookie 与票据。

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ovonas_common::API_PREFIX;
use reqwest::Method;
use reqwest::blocking::{Body, Client as HttpClient, Response};
use reqwest::header::{ACCEPT, CONTENT_TYPE, COOKIE, HeaderMap, SET_COOKIE};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::CliError;
use crate::output::Printer;

/// 单次 HTTP 请求超时；避免 Core 卡死时 CLI 永久挂起。
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// 二次认证失败时 Core 返回的稳定错误码之外的客户端提示。
pub const TICKET_HEADER: &str = "X-Ovonas-Ticket";
/// 非安全方法（POST/PUT/PATCH/DELETE）必须携带的 CSRF 头。
pub const CSRF_HEADER: &str = "X-CSRF-Token";

const CSRF_COMMENT_PREFIX: &str = "# csrf_token:";

/// 客户端选项。
#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub server: String,
    /// 允许自签证书（关闭证书校验），仅开发环境。
    pub insecure: bool,
    /// 可选会话 Cookie 文件；`None` 表示完全不落地。
    pub cookie_file: Option<PathBuf>,
}

/// 一个成功的下载结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadReport {
    pub bytes: u64,
    pub destination: PathBuf,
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
            .timeout(REQUEST_TIMEOUT)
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

    /// `--server` 的规范化值（不含尾部 `/`）。
    #[must_use]
    pub fn server(&self) -> &str {
        &self.base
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

    /// 保存登录响应里的 CSRF token（非 HttpOnly，Web/CLI 都要回传）。
    pub fn set_csrf(&mut self, token: Option<String>) {
        self.session.csrf = token.filter(|value| !value.trim().is_empty());
    }

    /// 把当前会话写入 `--cookie-file`（仅登录命令显式调用）。
    pub fn save_session(&self) -> Result<(), CliError> {
        self.session.save()
    }

    /// 为一次高危操作挂上一次性授权票据。
    pub fn set_ticket(&mut self, token: String) {
        self.session.ticket = Some(token);
    }

    /// 是否有待使用的一次性授权。
    #[must_use]
    pub fn has_ticket(&self) -> bool {
        self.session.ticket.is_some()
    }

    /// 有会话 Cookie 但没有 CSRF token 时（例如从 `--cookie-file` 恢复），
    /// 用 `GET /auth/session` 取回；没有会话时直接返回，让 401 走正常错误路径。
    pub fn ensure_csrf(&mut self) -> Result<(), CliError> {
        if self.session.csrf.is_some() || self.session.cookies.is_empty() {
            return Ok(());
        }
        #[derive(Debug, serde::Deserialize)]
        struct SessionInfo {
            #[serde(default)]
            csrf_token: Option<String>,
        }
        // 这是纯前置请求，绝不能消耗已经挂上的高危操作票据。
        let ticket = self.session.ticket.take();
        let result: Result<SessionInfo, CliError> = self.get(&api_path("/auth/session"));
        self.session.ticket = ticket;
        let info = result?;
        let Some(token) = info.csrf_token.filter(|value| !value.trim().is_empty()) else {
            return Err(CliError::Protocol(
                "/auth/session 未返回 CSRF token，无法执行写操作".to_owned(),
            ));
        };
        self.session.csrf = Some(token);
        Ok(())
    }

    /// 读取并反序列化一个 GET 响应。
    pub fn get<T: DeserializeOwned>(&mut self, path: &str) -> Result<T, CliError> {
        let text = self.send(Method::GET, path, None, None)?;
        decode(path, &text)
    }

    /// 读取 GET 响应为 JSON 值（用于按需解析列表/包装对象）。
    pub fn get_value(&mut self, path: &str) -> Result<Value, CliError> {
        let text = self.send(Method::GET, path, None, None)?;
        decode_value(path, &text)
    }

    /// POST JSON 并反序列化响应。
    pub fn post<B: Serialize, T: DeserializeOwned>(
        &mut self,
        path: &str,
        body: &B,
    ) -> Result<T, CliError> {
        let payload = serde_json::to_vec(body)
            .map_err(|error| CliError::Protocol(format!("无法序列化请求体：{error}")))?;
        let text = self.send(
            Method::POST,
            path,
            Some(Body::from(payload)),
            Some("application/json"),
        )?;
        decode(path, &text)
    }

    /// POST JSON，返回 JSON 值；2xx 空响应视为 `null`。
    pub fn post_value<B: Serialize>(&mut self, path: &str, body: &B) -> Result<Value, CliError> {
        let payload = serde_json::to_vec(body)
            .map_err(|error| CliError::Protocol(format!("无法序列化请求体：{error}")))?;
        let text = self.send(
            Method::POST,
            path,
            Some(Body::from(payload)),
            Some("application/json"),
        )?;
        decode_value(path, &text)
    }

    /// PATCH JSON，返回 JSON 值。
    pub fn patch_value<B: Serialize>(&mut self, path: &str, body: &B) -> Result<Value, CliError> {
        let payload = serde_json::to_vec(body)
            .map_err(|error| CliError::Protocol(format!("无法序列化请求体：{error}")))?;
        let text = self.send(
            Method::PATCH,
            path,
            Some(Body::from(payload)),
            Some("application/json"),
        )?;
        decode_value(path, &text)
    }

    /// DELETE，返回 JSON 值；2xx 空响应视为 `null`。
    pub fn delete_value(&mut self, path: &str) -> Result<Value, CliError> {
        let text = self.send(Method::DELETE, path, None, None)?;
        decode_value(path, &text)
    }

    /// 上传本地文件（流式请求体，`application/octet-stream`）。
    pub fn put_file_value(
        &mut self,
        path: &str,
        file: File,
        length: u64,
    ) -> Result<Value, CliError> {
        let body = Body::from(file);
        let response = self.execute(
            Method::PUT,
            path,
            Some(body),
            Some("application/octet-stream"),
            Some(length),
        )?;
        let text = read_success_text(response, path)?;
        decode_value(path, &text)
    }

    /// 下载到本地文件。目标已存在时报错，绝不静默覆盖。
    pub fn download(&mut self, path: &str, destination: &Path) -> Result<DownloadReport, CliError> {
        let mut response = self.execute(Method::GET, path, None, None, None)?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            let text = read_text(response)?;
            return Err(http_error(status, text));
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(destination)
            .map_err(|error| {
                CliError::Config(format!(
                    "无法创建下载目标 {}（若已存在请先移除）：{error}",
                    destination.display()
                ))
            })?;
        let bytes = match response.copy_to(&mut file) {
            Ok(bytes) => bytes,
            Err(error) => {
                drop(file);
                let _ = std::fs::remove_file(destination);
                return Err(CliError::Protocol(format!("下载中断：{error}")));
            }
        };
        file.flush()
            .map_err(|error| CliError::Protocol(format!("写入下载文件失败：{error}")))?;
        Ok(DownloadReport {
            bytes,
            destination: destination.to_path_buf(),
        })
    }

    fn send(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Body>,
        content_type: Option<&str>,
    ) -> Result<String, CliError> {
        let response = self.execute(method, path, body, content_type, None)?;
        read_success_text(response, path)
    }

    fn execute(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Body>,
        content_type: Option<&str>,
        content_length: Option<u64>,
    ) -> Result<Response, CliError> {
        let url = join_url(&self.base, path)?;
        let mut request = self.http.request(method, &url).header(
            ACCEPT,
            "application/json, application/octet-stream;q=0.9, */*;q=0.8",
        );
        if let Some(cookie) = self.session.header_value() {
            request = request.header(COOKIE, cookie);
        }
        if let Some(csrf) = self.session.csrf.as_deref() {
            request = request.header(CSRF_HEADER, csrf);
        }
        // 票据一次性使用：发出后无论结果如何都不在本进程复用。
        if let Some(ticket) = self.session.ticket.take() {
            request = request.header(TICKET_HEADER, ticket);
        }
        if let Some(payload) = body {
            request = request.header(CONTENT_TYPE, content_type.unwrap_or("application/json"));
            request = request.body(payload);
            if let Some(length) = content_length {
                request = request.header(reqwest::header::CONTENT_LENGTH, length);
            }
        }
        let response = request
            .send()
            .map_err(|error| map_reqwest(&self.base, error))?;
        self.session.update_from_headers(response.headers());
        Ok(response)
    }
}

fn read_success_text(response: Response, path: &str) -> Result<String, CliError> {
    let status = response.status().as_u16();
    let content_type = header_text(response.headers(), CONTENT_TYPE);
    let text = read_text(response)?;
    if !(200..300).contains(&status) {
        return Err(http_error(status, text));
    }
    // problem+json 也可能以 2xx 返回（不应发生），按服务端错误处理而不是当成业务数据。
    if content_type.is_some_and(|value| value.contains("problem+json")) {
        return Err(CliError::Protocol(format!(
            "{path} 以 2xx 返回了 problem+json：{}",
            truncate(&text)
        )));
    }
    Ok(text)
}

fn read_text(response: Response) -> Result<String, CliError> {
    let bytes = response
        .bytes()
        .map_err(|error| CliError::Protocol(format!("读取响应失败：{error}")))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn header_text(headers: &HeaderMap, name: reqwest::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn http_error(status: u16, text: String) -> CliError {
    // 只有能解析成 `Problem` 的 JSON 才当作结构化错误；其余保留原文。
    let problem = serde_json::from_str::<ovonas_common::error::Problem>(&text).ok();
    CliError::Http {
        status,
        problem,
        body: text,
    }
}

fn truncate(text: &str) -> String {
    text.chars().take(200).collect()
}

fn decode<T: DeserializeOwned>(path: &str, text: &str) -> Result<T, CliError> {
    if text.trim().is_empty() {
        return Err(CliError::Protocol(format!("{path} 返回了空响应")));
    }
    serde_json::from_str(text)
        .map_err(|error| CliError::Protocol(format!("{path} 响应不符合预期：{error}")))
}

fn decode_value(path: &str, text: &str) -> Result<Value, CliError> {
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(text)
        .map_err(|error| CliError::Protocol(format!("{path} 响应不符合预期：{error}")))
}

fn map_reqwest(server: &str, error: reqwest::Error) -> CliError {
    if error.is_timeout() {
        CliError::Timeout(format!("超过 {} 秒未响应", REQUEST_TIMEOUT.as_secs()))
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

/// 把任意字符串编码成 URL 查询值 / 路径片段（RFC 3986 unreserved 之外的字节转义）。
#[must_use]
pub fn encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// 编码单个路径片段；`.` / `..` 会被转义，避免改变路径结构。
#[must_use]
pub fn encode_segment(value: &str) -> String {
    if value == "." || value == ".." {
        return "%2E".repeat(value.len());
    }
    encode_component(value)
}

/// 校验并编码一个资源标识（池 UUID、应用 ID），禁止空值与控制字符。
pub fn path_segment(field: &str, value: &str) -> Result<String, CliError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(CliError::Config(format!("{field} 不能为空")));
    }
    if value.chars().any(char::is_control) {
        return Err(CliError::Config(format!("{field} 不能包含控制字符")));
    }
    Ok(encode_segment(value))
}

/// `/api/v1/storage/pools/{id}{suffix}`，池标识按路径片段编码。
pub fn pool_path(pool: &str, suffix: &str) -> Result<String, CliError> {
    let id = path_segment("池标识", pool)?;
    Ok(api_path(&format!("/storage/pools/{id}{suffix}")))
}

/// `/api/v1/apps/{id}{suffix}`，应用 ID 按路径片段编码。
pub fn app_path(app: &str, suffix: &str) -> Result<String, CliError> {
    let id = path_segment("应用 ID", app)?;
    Ok(api_path(&format!("/apps/{id}{suffix}")))
}

/// `/api/v1/storage/devices/{stable_id}{suffix}`。
///
/// 稳定标识通常是 `/dev/disk/by-id/...`，其中的 `/` 必须整体编码成一个路径片段，
/// 否则会被解释成多级路径。
pub fn device_path(stable_id: &str, suffix: &str) -> Result<String, CliError> {
    let id = path_segment("设备稳定标识", stable_id)?;
    Ok(api_path(&format!("/storage/devices/{id}{suffix}")))
}

/// 追加查询参数；键值都做百分号编码。路径本身由内部代码构造，不含用户可控的 `?`。
#[must_use]
pub fn with_query(path: &str, params: &[(&str, &str)]) -> String {
    if params.is_empty() {
        return path.to_owned();
    }
    let mut url = path.to_owned();
    url.push(if path.contains('?') { '&' } else { '?' });
    for (index, (key, value)) in params.iter().enumerate() {
        if index > 0 {
            url.push('&');
        }
        url.push_str(&encode_component(key));
        url.push('=');
        url.push_str(&encode_component(value));
    }
    url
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
    if path.contains('#') {
        return Err(CliError::Config(format!("API 路径不能包含片段：{path}")));
    }
    // 只检查 URL 路径本身；`?path=../x` 是查询数据，由 Core/Helper 按逻辑路径校验。
    let (path_only, _query) = path.split_once('?').unwrap_or((path, ""));
    if path_only.split('/').any(|segment| segment == "..") {
        return Err(CliError::Config(format!("API 路径不允许包含 ..：{path}")));
    }
    Ok(format!("{base}{path}"))
}

/// 会话 Cookie（内存 + 可选文件）。
#[derive(Debug, Default)]
struct Session {
    cookies: BTreeMap<String, String>,
    /// 非 HttpOnly 的 CSRF token，用于 POST/PUT/DELETE。
    csrf: Option<String>,
    /// 一次性授权票据；永不落盘。
    ticket: Option<String>,
    path: Option<PathBuf>,
}

impl Session {
    fn load(path: Option<PathBuf>) -> Result<Self, CliError> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(CliError::Config(format!(
                        "会话文件 {} 是符号链接，拒绝读取",
                        path.display()
                    )));
                }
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
                    csrf: None,
                    ticket: None,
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
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(0o400000); // O_NOFOLLOW
        }
        let mut file = options.open(&path).map_err(|error| {
            CliError::Config(format!("无法读取会话文件 {}：{error}", path.display()))
        })?;
        let metadata = file.metadata().map_err(|error| {
            CliError::Config(format!(
                "无法读取会话文件元数据 {}：{error}",
                path.display()
            ))
        })?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(CliError::Config(format!(
                "会话文件 {} 必须是权限 0600 的普通文件",
                path.display()
            )));
        }
        let mut text = String::new();
        std::io::Read::read_to_string(&mut file, &mut text).map_err(|error| {
            CliError::Config(format!("无法读取会话文件 {}：{error}", path.display()))
        })?;
        let mut cookies = BTreeMap::new();
        let mut csrf = None;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(value) = line.strip_prefix(CSRF_COMMENT_PREFIX) {
                let value = value.trim();
                if !value.is_empty() {
                    csrf = Some(value.to_owned());
                }
                continue;
            }
            if line.starts_with('#') {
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
            csrf,
            ticket: None,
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
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            if metadata.file_type().is_symlink() {
                return Err(CliError::Config(format!(
                    "会话文件 {} 是符号链接，拒绝写入",
                    path.display()
                )));
            }
        }
        let mut text =
            String::from("# ovocli 会话 Cookie（明文保存，仅开发用途；请保持 0600 权限）\n");
        if let Some(csrf) = &self.csrf {
            // CSRF token 与 Cookie 成对使用，但绝不能作为 Cookie 回传。
            text.push_str(CSRF_COMMENT_PREFIX);
            text.push(' ');
            text.push_str(csrf);
            text.push('\n');
        }
        for (name, value) in &self.cookies {
            text.push_str(name);
            text.push('=');
            text.push_str(value);
            text.push('\n');
        }
        let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let temp = parent.join(format!(
            ".{}.tmp.{}.{stamp}",
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("session"),
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut file = options.open(&temp).map_err(|error| {
            CliError::Config(format!("无法写入会话临时文件 {}：{error}", temp.display()))
        })?;
        file.write_all(text.as_bytes()).map_err(|error| {
            let _ = std::fs::remove_file(&temp);
            CliError::Config(format!("无法写入会话文件 {}：{error}", path.display()))
        })?;
        file.sync_all().map_err(|error| {
            let _ = std::fs::remove_file(&temp);
            CliError::Config(format!("无法同步会话文件 {}：{error}", path.display()))
        })?;
        drop(file);
        std::fs::rename(&temp, path).map_err(|error| {
            let _ = std::fs::remove_file(&temp);
            CliError::Config(format!("无法替换会话文件 {}：{error}", path.display()))
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("ovocli-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn write_session_file(path: &Path, contents: &str) {
        std::fs::write(path, contents).expect("write");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }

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
        assert!(join_url("https://nas.local", "/api/v1/x#frag").is_err());
        // 查询参数里的 `..` 是数据而不是 URL 路径；编码后由服务端按逻辑路径校验。
        assert!(join_url("https://nas.local", "/api/v1/files?path=..%2Fetc").is_ok());
        assert!(join_url("https://nas.local", "/api/v1/../etc").is_err());
    }

    #[test]
    fn api_path_uses_versioned_prefix() {
        assert_eq!(api_path("/health"), "/api/v1/health");
        assert_eq!(api_path("/system/info"), "/api/v1/system/info");
        assert_eq!(api_path("/auth/reauth"), "/api/v1/auth/reauth");
    }

    #[test]
    fn encodes_query_values_and_path_segments() {
        assert_eq!(encode_component("abc-._~"), "abc-._~");
        assert_eq!(
            encode_component("/用户 文件/a b&c=d"),
            "%2F%E7%94%A8%E6%88%B7%20%E6%96%87%E4%BB%B6%2Fa%20b%26c%3Dd"
        );
        assert_eq!(encode_component("a/b?c#d"), "a%2Fb%3Fc%23d");
        assert_eq!(encode_segment(".."), "%2E%2E");
        assert_eq!(encode_segment("."), "%2E");
        assert_eq!(encode_segment("pool-id"), "pool-id");
    }

    #[test]
    fn builds_query_strings_in_stable_order() {
        assert_eq!(with_query("/api/v1/x", &[]), "/api/v1/x");
        assert_eq!(
            with_query("/api/v1/files", &[("path", "/a b"), ("limit", "5")]),
            "/api/v1/files?path=%2Fa%20b&limit=5"
        );
        assert_eq!(
            with_query("/api/v1/x?y=1", &[("z", "2")]),
            "/api/v1/x?y=1&z=2"
        );
    }

    #[test]
    fn path_segment_rejects_empty_and_control() {
        assert!(path_segment("pool", "").is_err());
        assert!(path_segment("pool", "a\nb").is_err());
        assert_eq!(
            path_segment("pool", " 11111111-2222-3333-4444-555555555555 ").expect("segment"),
            "11111111-2222-3333-4444-555555555555"
        );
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

    #[test]
    fn rejects_world_or_group_readable_cookie_file() {
        let path = temp_path("wide");
        std::fs::write(&path, "ovonas_session=abc\n").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let error = Session::load(Some(path.clone())).expect_err("must reject");
        assert!(error.to_string().contains("0600"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rejects_symlinked_cookie_file() {
        let target = temp_path("symlink-target");
        write_session_file(&target, "ovonas_session=abc\n");
        let link = temp_path("symlink");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let error = Session::load(Some(link.clone())).expect_err("must reject");
        assert!(error.to_string().contains("符号链接"));
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn session_files_round_trip_cookies_and_csrf() {
        let path = temp_path("roundtrip");
        write_session_file(
            &path,
            "# ovocli 会话 Cookie\n# csrf_token: tok-123\novonas_session=abc\ncsrf=xyz\n",
        );
        let session = Session::load(Some(path.clone())).expect("load");
        assert_eq!(session.csrf.as_deref(), Some("tok-123"));
        assert_eq!(
            session.header_value().as_deref(),
            Some("csrf=xyz; ovonas_session=abc")
        );
        assert!(session.ticket.is_none());

        session.save().expect("save");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let reloaded = Session::load(Some(path.clone())).expect("reload");
        assert_eq!(reloaded.csrf.as_deref(), Some("tok-123"));
        assert_eq!(
            reloaded.header_value().as_deref(),
            Some("csrf=xyz; ovonas_session=abc")
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn csrf_is_never_serialized_as_a_cookie() {
        let path = temp_path("csrf-only");
        write_session_file(&path, "# csrf_token: tok-123\n");
        let session = Session::load(Some(path.clone())).expect("load");
        assert!(session.header_value().is_none());
        assert_eq!(session.csrf.as_deref(), Some("tok-123"));
        let _ = std::fs::remove_file(&path);
    }
}
