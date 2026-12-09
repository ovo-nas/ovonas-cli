//! `ovocli reauth <op> <target>`：为一次高危操作重新认证（§21.1 / §2.7）。
//!
//! 流程：
//! 1. CLI 每次调用都提示输入 sudo 密码（不缓存、不落地、不写日志）；
//! 2. 密码只随本次 `POST /api/v1/auth/reauth` 发送，Core 转发给 Helper 用 PAM 校验；
//! 3. 成功只打印授权有效期，不打印令牌，也不保存任何凭据；
//! 4. Helper 在内部生成一次性授权并独立重新判定目标，CLI 侧不参与授权决策。

use ovonas_common::rpc::OperationKind;
use ovonas_common::secret::SecretString;
use serde::{Deserialize, Serialize};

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
    "file.purge",
];

/// 重新认证请求。`operation_digest` 由 Core 根据操作计划计算，CLI 不接触。
#[derive(Debug, Serialize)]
struct ReauthRequest<'a> {
    admin_user: &'a str,
    password: SecretString,
    op: &'a str,
    target: &'a str,
}

/// 重新认证响应：只关心有效期，令牌由 Core 保存并转发给 Helper。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReauthResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// ISO-8601 时间；不解析成时间类型，避免 CLI 依赖 Core 的时间格式。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

pub fn run(
    client: &mut Client,
    op: &str,
    target: &str,
    user: Option<String>,
) -> Result<(), CliError> {
    let operation = parse_operation(op)?;
    validate_target(target)?;

    let admin_user = resolve_admin_user(user)?;
    let password = rpassword::prompt_password(format!(
        "请输入 {admin_user} 的 sudo 密码（仅本次使用，不保存）："
    ))
    .map_err(|error| CliError::Prompt(error.to_string()))?;
    if password.is_empty() {
        return Err(CliError::Prompt("密码为空，已取消".to_owned()));
    }

    // `SecretString` 在离开作用域时零化；请求体不实现 Debug 打印。
    let body = ReauthRequest {
        admin_user: &admin_user,
        password: SecretString::new(password),
        op: operation.as_str(),
        target,
    };
    let response: ReauthResponse = client.post(&api_path("/auth/reauth"), &body)?;
    drop(body);

    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&response);
    }
    printer.line(format!("认证通过：{} → {}", operation.as_str(), target));
    match &response.expires_at {
        Some(expires_at) => printer.line(format!(
            "授权有效期至 {expires_at}（仅限本次操作；Helper 会重新判定目标设备）"
        )),
        None => printer.line("授权已签发（约 120 秒内有效，仅限本次操作）"),
    }
    crate::output::Printer::hint("密码未保存，也不会出现在日志中。");
    Ok(())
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

fn resolve_admin_user(user: Option<String>) -> Result<String, CliError> {
    let user = user
        .or_else(|| std::env::var("SUDO_USER").ok())
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_else(|| "root".to_owned());
    let user = user.trim().to_owned();
    if user.is_empty() {
        return Err(CliError::Config(
            "无法确定管理员用户名，请使用 --user 指定".to_owned(),
        ));
    }
    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let response: ReauthResponse = serde_json::from_str("{}").expect("deserialize");
        assert!(response.expires_at.is_none());
    }

    #[test]
    fn request_body_does_not_leak_password_in_debug() {
        let body = ReauthRequest {
            admin_user: "alice",
            password: SecretString::new("hunter2"),
            op: "storage.mount",
            target: "/dev/disk/by-id/ata-demo",
        };
        let debug = format!("{body:?}");
        assert!(!debug.contains("hunter2"), "{debug}");
        assert!(debug.contains("SecretString(***)"));
        let json = serde_json::to_string(&body).expect("serialize");
        // 序列化必须携带真实密码（否则认证无法进行），但 CLI 不得打印该 JSON。
        assert!(json.contains("hunter2"));
        assert!(!format!("{body:?}").contains("hunter2"));
    }
}
