//! `ovocli reauth <op> <target>`：为一次高危操作重新认证（§21.1 / §2.7）。
//!
//! 流程：
//! 1. CLI 每次调用都提示输入 sudo 密码（不缓存、不落地、不写日志）；
//! 2. 密码只随本次 `POST /api/v1/auth/reauth` 发送，Core 转发给 Helper 用 PAM 校验；
//! 3. 请求携带 `op` / `target` / `operation_digest`，后三者绑定"授权 A 不能执行 B"；
//! 4. 成功后把一次性令牌放进**当前进程**的 `X-Ovonas-Ticket` 头，命令结束即消失；
//! 5. 终端只打印授权有效期，绝不打印令牌；Helper 在内部重新判定目标。

use ovonas_common::rpc::{OperationKind, operation_digest};
use ovonas_common::secret::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::client::{Client, api_path};
use crate::error::CliError;

/// 可用操作类型（dotted 形式，与 `OperationKind::as_str` 一致）。
pub const KNOWN_OPERATIONS: &[&str] = &[
    "storage.pool.create",
    "storage.pool.delete",
    "storage.pool.destroy",
    "storage.pool.unmount",
    "storage.disk.wipe",
    "storage.filesystem.check",
    "storage.btrfs.device_add",
    "storage.btrfs.device_remove",
    "storage.mount",
    "storage.unmount",
    "app.install",
    "app.update",
    "app.uninstall",
    "config.restore",
    "file.delete",
    "file.purge",
];

/// 重新认证请求。`operation_digest` 绑定操作语义；密码由 `SecretString` 打码与零化。
#[derive(Debug, Serialize)]
struct ReauthRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    admin_user: Option<&'a str>,
    password: SecretString,
    op: &'a str,
    target: &'a str,
    operation_digest: &'a str,
}

/// 重新认证响应：令牌只在内存中使用，`Debug` 打码，绝不序列化到输出。
#[derive(Debug, Clone, Deserialize)]
struct ReauthResponse {
    #[serde(default)]
    token: Option<SecretString>,
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    target: Option<String>,
    /// ISO-8601 时间；不解析成时间类型，避免 CLI 依赖 Core 的时间格式。
    #[serde(default)]
    expires_at: Option<String>,
}

/// 一次成功的二次认证（不含令牌的展示字段；令牌只在内存里）。
#[derive(Debug, Clone)]
pub struct Grant {
    pub target: String,
    pub operation_digest: String,
    pub expires_at: Option<String>,
    /// 一次性票据原文：只有需要把它放进请求体的命令（存储创建/磁盘清空）才取用。
    ticket: Option<SecretString>,
}

impl Grant {
    /// 票据只在调用方的请求体内短暂使用；`Debug` 已打码，永不打印。
    #[must_use]
    pub fn ticket(&self) -> Option<&SecretString> {
        self.ticket.as_ref()
    }
}

/// 展示给用户的重新认证结果（不含任何凭据）。
#[derive(Debug, Clone, Serialize)]
pub struct ReauthOutcome {
    pub op: String,
    pub target: String,
    pub operation_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// 一次性票据已放入当前进程，将随下一次请求发送。
    pub ticket_attached: bool,
}

pub fn run(
    client: &mut Client,
    op: &str,
    target: &str,
    plan: Option<&str>,
    user: Option<String>,
) -> Result<(), CliError> {
    let operation = parse_operation(op)?;
    validate_target(target)?;
    let plan = parse_plan(plan)?;
    let grant = authorize(client, operation, target, &plan, user.as_deref())?;

    let outcome = ReauthOutcome {
        op: operation.as_str().to_owned(),
        target: grant.target.clone(),
        operation_digest: grant.operation_digest.clone(),
        expires_at: grant.expires_at.clone(),
        ticket_attached: true,
    };
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&outcome);
    }
    printer.line(format!("认证通过：{} → {}", outcome.op, outcome.target));
    match &outcome.expires_at {
        Some(expires_at) => printer.line(format!(
            "授权有效期至 {expires_at}（仅限本次操作；Helper 会重新判定目标设备）"
        )),
        None => printer.line("授权已签发（约 120 秒内有效，仅限本次操作）"),
    }
    crate::output::Printer::hint("密码未保存，也不会出现在日志中；一次性票据只存在于当前进程。");
    Ok(())
}

/// 执行一次二次认证，并把令牌挂到客户端的下一次请求上。
///
/// 高危命令（`files rm`、`apps install/remove/update`）复用它；令牌不返回给调用方，
/// 调用方只能通过 [`Client::has_ticket`] 确认已就绪。
/// 操作摘要在这里由 CLI 计算（与 Core/Helper 共用 [`operation_digest`] 规则）。
pub fn authorize(
    client: &mut Client,
    operation: OperationKind,
    target: &str,
    plan: &Value,
    user: Option<&str>,
) -> Result<Grant, CliError> {
    let digest = operation_digest(operation, target, plan);
    authorize_with_digest(client, operation, target, &digest, user)
}

/// 同 [`authorize`]，但使用调用方给出的操作摘要。
///
/// 存储池创建/导入的摘要由 `POST /storage/pools/plan` 返回，是后端真正会校验的值；
/// CLI 不得用本地重算值替换它，否则票据与提交体不一致。
pub fn authorize_with_digest(
    client: &mut Client,
    operation: OperationKind,
    target: &str,
    digest: &str,
    user: Option<&str>,
) -> Result<Grant, CliError> {
    if !client.has_session() {
        return Err(CliError::Unauthenticated(
            "高危操作需要会话。请先在同一台机器上执行 \
             `ovocli login --user <name> --cookie-file <PATH>`（显式选择才保存 Cookie，仅开发用途）"
                .to_owned(),
        ));
    }
    ensure_interactive()?;
    let admin_user = resolve_admin_user(user)?;
    let label = admin_user.as_deref().unwrap_or("当前登录用户");
    let password = rpassword::prompt_password(format!(
        "请输入 {label} 的 sudo 密码（仅本次使用，不保存）："
    ))
    .map_err(|error| CliError::Prompt(error.to_string()))?;
    if password.is_empty() {
        return Err(CliError::Prompt("密码为空，已取消".to_owned()));
    }

    let body = ReauthRequest {
        admin_user: admin_user.as_deref(),
        password: SecretString::new(password),
        op: operation.as_str(),
        target,
        operation_digest: digest,
    };
    client.ensure_csrf()?;
    let response: ReauthResponse = client.post(&api_path("/auth/reauth"), &body)?;
    drop(body);

    // 服务端若回显 op/target，必须与本次请求一致，防止票据被串用。
    if response
        .op
        .as_deref()
        .is_some_and(|value| value != operation.as_str())
    {
        return Err(CliError::Protocol(
            "二次认证响应的 op 与请求不一致；已中止高危操作".to_owned(),
        ));
    }
    if response
        .target
        .as_deref()
        .is_some_and(|value| value != target)
    {
        return Err(CliError::Protocol(
            "二次认证响应的 target 与请求不一致；已中止高危操作".to_owned(),
        ));
    }

    let Some(token) = response.token else {
        return Err(CliError::Protocol(
            "Core 未返回一次性授权令牌（X-Ovonas-Ticket 接口可能尚未实现）；已中止高危操作"
                .to_owned(),
        ));
    };
    if token.is_empty() {
        return Err(CliError::Protocol(
            "Core 返回了空的授权令牌；已中止高危操作".to_owned(),
        ));
    }
    client.set_ticket(token.expose().to_owned());

    Ok(Grant {
        target: target.to_owned(),
        operation_digest: digest.to_owned(),
        expires_at: response.expires_at,
        ticket: Some(token),
    })
}

/// 解析操作类型：接受 `storage.pool.create` 与 `storage_pool_create` 两种写法。
pub fn parse_operation(raw: &str) -> Result<OperationKind, CliError> {
    let normalized = raw.trim().to_ascii_lowercase().replace(['.', '-'], "_");
    // 审计用的 dotted 名与 serde 的 snake_case 名在 Btrfs / 挂载类操作上不一致：
    // `storage.btrfs.device_add` 对应 serde 名 `btrfs_device_add`（无 `storage_` 前缀）。
    // 两种形式都接受，先试完整名字，再试去掉 `storage_` 前缀的版本。
    let stripped = normalized.strip_prefix("storage_").map(str::to_owned);
    let parsed =
        serde_json::from_value::<OperationKind>(serde_json::Value::String(normalized.clone()))
            .or_else(|_| {
                let candidate = stripped.unwrap_or_else(|| normalized.clone());
                serde_json::from_value::<OperationKind>(serde_json::Value::String(candidate))
            });
    parsed.map_err(|_| {
        CliError::Config(format!(
            "未知操作类型：{raw}；可用：{}",
            KNOWN_OPERATIONS.join(", ")
        ))
    })
}

/// 校验目标稳定标识：禁止把 `/dev/sdX` 之类易变内核名作为授权目标（§21.3）。
pub fn validate_target(target: &str) -> Result<(), CliError> {
    let target = target.trim();
    if target.is_empty() {
        return Err(CliError::Config("目标标识不能为空".to_owned()));
    }
    if target.chars().any(char::is_control) || target.chars().any(char::is_whitespace) {
        return Err(CliError::Config(format!(
            "目标标识不能包含空白或控制字符：{target}"
        )));
    }
    if target.starts_with("/dev/") {
        let name = target.rsplit('/').next().unwrap_or_default();
        let named_unstable = name.starts_with("nvme")
            || name.starts_with("mmcblk")
            || name.starts_with("dm-")
            || name.starts_with("loop");
        let unstable = named_unstable
            || ["sd", "hd", "vd", "xvd"].iter().any(|prefix| {
                name.strip_prefix(prefix).is_some_and(|rest| {
                    !rest.is_empty()
                        && rest
                            .chars()
                            .all(|ch| ch.is_ascii_alphabetic() || ch.is_ascii_digit())
                })
            });
        if unstable {
            return Err(CliError::Config(format!(
                "禁止使用 /dev/{name} 等不稳定内核名作为授权目标，请改用 /dev/disk/by-id/... "
            )));
        }
    }
    Ok(())
}

fn parse_plan(raw: Option<&str>) -> Result<Value, CliError> {
    match raw {
        None => Ok(json!({})),
        Some(raw) => {
            let value: Value = serde_json::from_str(raw)
                .map_err(|error| CliError::Config(format!("--plan 不是合法 JSON：{error}")))?;
            if !value.is_object() {
                return Err(CliError::Config(
                    "--plan 必须是 JSON 对象（操作计划）".to_owned(),
                ));
            }
            Ok(value)
        }
    }
}

fn resolve_admin_user(user: Option<&str>) -> Result<Option<String>, CliError> {
    if let Some(name) = user.map(str::trim).filter(|value| !value.is_empty()) {
        return Ok(Some(name.to_owned()));
    }
    let default = std::env::var("USER")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    // 通过 sudo 运行时，$SUDO_USER 就是可信的调用者；否则用 $USER 作为提示默认值。
    let sudo_user = std::env::var("SUDO_USER").ok();
    match pick_admin_user(None, sudo_user, default.clone()) {
        // 有默认值时仍然提示，让用户能换成别的宿主机账号；直接回车即用默认值。
        Some(name) => prompt_admin_user(Some(&name)),
        None => prompt_admin_user(None),
    }
}

/// 纯选择逻辑（无 IO，便于测试）：显式参数 > `$SUDO_USER` > `$USER`。
fn pick_admin_user(
    user: Option<&str>,
    sudo_user: Option<String>,
    default_user: Option<String>,
) -> Option<String> {
    let clean = |value: String| {
        let value = value.trim().to_owned();
        if value.is_empty() { None } else { Some(value) }
    };
    user.map(str::to_owned)
        .and_then(clean)
        .or_else(|| sudo_user.and_then(clean))
        .or_else(|| default_user.and_then(clean))
}

fn prompt_admin_user(default: Option<&str>) -> Result<Option<String>, CliError> {
    use std::io::Write;
    let label = match default {
        Some(name) => format!("宿主机管理员用户名（用于 sudo 校验，回车使用 {name}）："),
        None => "宿主机管理员用户名（用于 sudo 校验）：".to_owned(),
    };
    eprint!("{label}");
    std::io::stderr()
        .flush()
        .map_err(|error| CliError::Prompt(error.to_string()))?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|error| CliError::Prompt(error.to_string()))?;
    let name = line.trim();
    if name.is_empty() {
        return Ok(default.map(str::to_owned));
    }
    Ok(Some(name.to_owned()))
}

/// 非交互环境明确报错，不静默失败（ADR-0017）。
fn ensure_interactive() -> Result<(), CliError> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() || std::io::stderr().is_terminal() {
        return Ok(());
    }
    Err(CliError::Prompt(
        "需要交互式终端输入 sudo 密码；v1 不支持自动化/无 TTY 场景".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> Client {
        Client::new(
            crate::client::ClientOptions {
                server: "https://127.0.0.1:8443".to_owned(),
                insecure: false,
                cookie_file: None,
            },
            crate::output::Printer::new(true),
        )
        .expect("client")
    }

    #[test]
    fn parses_dotted_operation_names() {
        assert_eq!(
            parse_operation("storage.pool.create").expect("parse"),
            OperationKind::StoragePoolCreate
        );
        assert_eq!(
            parse_operation("storage.btrfs.device_add").expect("parse"),
            OperationKind::BtrfsDeviceAdd
        );
        assert_eq!(
            parse_operation("storage.btrfs.device-remove").expect("parse"),
            OperationKind::BtrfsDeviceRemove
        );
        assert_eq!(
            parse_operation("FILE.DELETE").expect("parse"),
            OperationKind::FileDelete
        );
        assert_eq!(
            parse_operation("FILE.PURGE").expect("parse"),
            OperationKind::FilePurge
        );
    }

    #[test]
    fn rejects_unknown_operation_with_hint_list() {
        let error = parse_operation("storage.pool.rename").expect_err("unknown");
        let text = error.to_string();
        assert!(text.contains("storage.pool.create"));
        assert_eq!(error.exit_code(), crate::error::EXIT_USAGE);
    }

    #[test]
    fn stable_targets_are_accepted() {
        assert!(validate_target("/dev/disk/by-id/ata-Samsung_SSD_860").is_ok());
        assert!(validate_target("/dev/disk/by-partuuid/0123abcd-01").is_ok());
        assert!(validate_target("/dev/mapper/vg-data").is_ok());
        assert!(validate_target("11111111-2222-3333-4444-555555555555").is_ok());
    }

    #[test]
    fn unstable_targets_are_rejected() {
        for target in ["/dev/sda", "/dev/sdb1", "/dev/vda", "/dev/nvme0n1"] {
            let error = validate_target(target).expect_err("must reject");
            assert!(error.to_string().contains("/dev/disk/by-id/"), "{target}");
        }
        assert!(validate_target("").is_err());
        assert!(validate_target("/dev/disk/by-id/ata x").is_err());
        assert!(validate_target("/dev/disk/by-id/ata\nx").is_err());
    }

    #[test]
    fn reauth_response_tolerates_partial_documents() {
        let response: ReauthResponse =
            serde_json::from_str(r#"{"expires_at":"2026-12-09T10:02:00Z"}"#).expect("deserialize");
        assert_eq!(response.expires_at.as_deref(), Some("2026-12-09T10:02:00Z"));
        assert!(response.op.is_none());
        assert!(response.token.is_none());

        let response: ReauthResponse = serde_json::from_str("{}").expect("deserialize");
        assert!(response.expires_at.is_none());
    }

    #[test]
    fn reauth_response_debug_masks_token() {
        let response: ReauthResponse =
            serde_json::from_str(r#"{"token":"super-secret-ticket"}"#).expect("deserialize");
        let debug = format!("{response:?}");
        assert!(!debug.contains("super-secret-ticket"), "{debug}");
        assert!(debug.contains("SecretString(***)"));
        assert_eq!(
            response.token.as_ref().map(SecretString::expose),
            Some("super-secret-ticket")
        );
    }

    #[test]
    fn request_body_does_not_leak_password_in_debug() {
        let body = ReauthRequest {
            admin_user: Some("alice"),
            password: SecretString::new("hunter2"),
            op: "storage.mount",
            target: "/dev/disk/by-id/ata-demo",
            operation_digest: "digest",
        };
        let debug = format!("{body:?}");
        assert!(!debug.contains("hunter2"), "{debug}");
        assert!(debug.contains("SecretString(***)"));
        let json = serde_json::to_string(&body).expect("serialize");
        // 序列化必须携带真实密码（否则认证无法进行），但 CLI 不得打印该 JSON。
        assert!(json.contains("hunter2"));
        assert!(json.contains("operation_digest"));
        assert!(!format!("{body:?}").contains("hunter2"));
    }

    #[test]
    fn reauth_outcome_never_contains_the_token() {
        let outcome = ReauthOutcome {
            op: "file.purge".to_owned(),
            target: "pool:/x".to_owned(),
            operation_digest: "abc".to_owned(),
            expires_at: Some("2026-12-09T10:02:00Z".to_owned()),
            ticket_attached: true,
        };
        let value = serde_json::to_value(&outcome).expect("json");
        assert_eq!(value["ticket_attached"], true);
        assert!(value.get("token").is_none());
        assert_eq!(value["operation_digest"], "abc");
    }

    #[test]
    fn authorize_requires_a_session_before_prompting() {
        let mut client = client();
        let error = authorize(
            &mut client,
            OperationKind::AppInstall,
            "jellyfin",
            &json!({"app":"jellyfin"}),
            None,
        )
        .expect_err("no session");
        assert_eq!(error.exit_code(), crate::error::EXIT_UNAUTHENTICATED);
        assert!(error.to_string().contains("login"));
        assert!(!client.has_ticket());
    }

    #[test]
    fn plan_must_be_an_object() {
        assert!(parse_plan(None).expect("default").is_object());
        assert!(parse_plan(Some(r#"{"pool":"p","path":"/x"}"#)).is_ok());
        assert!(parse_plan(Some("[]")).is_err());
        assert!(parse_plan(Some("not json")).is_err());
    }

    #[test]
    fn digest_binds_the_plan() {
        let a = operation_digest(OperationKind::FilePurge, "pool:/x", &json!({"pool":"p"}));
        let b = operation_digest(OperationKind::FilePurge, "pool:/y", &json!({"pool":"p"}));
        assert_ne!(a, b);
        let c = operation_digest(OperationKind::FilePurge, "pool:/x", &json!({"pool":"q"}));
        assert_ne!(a, c);
    }

    #[test]
    fn reauth_request_uses_the_provided_digest_verbatim() {
        // 存储计划接口返回的摘要必须原样进入 reauth 请求，不能被本地重算值替换。
        let body = ReauthRequest {
            admin_user: Some("alice"),
            password: SecretString::new("hunter2"),
            op: OperationKind::StoragePoolCreate.as_str(),
            target: "pool:data",
            operation_digest: "server-side-digest",
        };
        let value = serde_json::to_value(&body).expect("json");
        assert_eq!(value["op"], "storage.pool.create");
        assert_eq!(value["target"], "pool:data");
        assert_eq!(value["operation_digest"], "server-side-digest");
        assert_eq!(value["admin_user"], "alice");
        assert_eq!(value["password"], "hunter2");
        assert!(!format!("{body:?}").contains("hunter2"));
    }

    #[test]
    fn admin_user_prefers_explicit_then_sudo_then_default() {
        assert_eq!(
            pick_admin_user(
                Some("alice"),
                Some("bob".to_owned()),
                Some("carol".to_owned())
            ),
            Some("alice".to_owned())
        );
        assert_eq!(
            pick_admin_user(None, Some("bob".to_owned()), Some("carol".to_owned())),
            Some("bob".to_owned())
        );
        assert_eq!(
            pick_admin_user(None, None, Some("carol".to_owned())),
            Some("carol".to_owned())
        );
        assert_eq!(pick_admin_user(Some("  "), None, None), None);
        assert_eq!(pick_admin_user(None, Some("  ".to_owned()), None), None);
    }
}
