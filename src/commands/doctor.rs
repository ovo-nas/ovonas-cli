//! `ovocli doctor`：本地自检。
//!
//! 检查项全部通过 **Core HTTP API** 获取（不直连 Helper socket、不读 Core 数据库）：
//! 1. Core 可达性（`GET /api/v1/health`）；
//! 2. 版本（Core 报告版本 vs CLI 编译时版本）；
//! 3. Helper 状态（`health.helper`）；
//! 4. 配置路径是否存在（本机文件系统，仅当 CLI 与 Core 同机时有意义）。
//!
//! 自检失败（`fail`）时退出码为 1；只有警告（`warn`）时仍为 0。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::{Client, api_path};
use crate::error::CliError;

/// 单项检查状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

impl CheckStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// 单项检查结果。
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

impl Check {
    fn ok(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: CheckStatus::Ok,
            detail: detail.into(),
        }
    }

    fn warn(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: CheckStatus::Warn,
            detail: detail.into(),
        }
    }

    fn fail(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: CheckStatus::Fail,
            detail: detail.into(),
        }
    }
}

/// 自检报告。
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub server: String,
    pub ok: bool,
    pub checks: Vec<Check>,
}

/// `GET /api/v1/health` 的最小字段集（容忍扩展）。
#[derive(Debug, Clone, Default, Deserialize)]
struct Health {
    #[serde(default)]
    status: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    helper: Option<HelperHealth>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct HelperHealth {
    #[serde(default)]
    reachable: bool,
    #[serde(default)]
    latency_ms: Option<u64>,
    #[serde(default)]
    error: Option<String>,
}

pub fn run(client: &mut Client) -> Result<(), CliError> {
    let mut checks = Vec::new();
    let health = client.get_value(&api_path("/health"));

    match health {
        Ok(value) => {
            checks.push(Check::ok("Core 可达", client.server().to_owned()));
            checks.extend(health_checks(value));
        }
        Err(error) => {
            checks.push(Check::fail(
                "Core 可达",
                format!("{}：{}", client.server(), one_line(&error.render())),
            ));
        }
    }

    checks.extend(path_checks(&config_paths()));
    if let Some(path) = client.cookie_file() {
        checks.push(session_check(path));
    }

    let ok = !checks.iter().any(|check| check.status == CheckStatus::Fail);
    let report = Report {
        server: client.server().to_owned(),
        ok,
        checks,
    };

    let warnings = report
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Warn)
        .count();
    let failures = report
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Fail)
        .count();

    let printer = client.printer();
    if printer.is_json() {
        printer.emit(&report)?;
    } else {
        for check in &report.checks {
            printer.line(format!(
                "[{}] {}：{}",
                check.status.label(),
                check.name,
                check.detail
            ));
        }
        printer.line(format!(
            "自检完成：{} 项通过，{warnings} 项警告，{failures} 项失败",
            report.checks.len() - warnings - failures
        ));
    }

    if !report.ok {
        return Err(CliError::SelfCheck(format!("{} 项失败", failures)));
    }
    Ok(())
}

fn health_checks(value: Value) -> Vec<Check> {
    let health: Health = match serde_json::from_value(value) {
        Ok(health) => health,
        Err(error) => {
            return vec![Check::fail(
                "Core 版本",
                format!("/health 响应不符合预期：{error}"),
            )];
        }
    };

    let mut checks = Vec::new();
    if health.status.eq_ignore_ascii_case("ok") {
        checks.push(Check::ok("Core 状态", health.status));
    } else if health.status.is_empty() {
        checks.push(Check::warn("Core 状态", "响应未包含 status 字段"));
    } else {
        checks.push(Check::warn(
            "Core 状态",
            format!("{}（非 ok，检查 Core/Helper 日志）", health.status),
        ));
    }

    match health.version.as_deref() {
        Some(version) if version == ovonas_common::VERSION => {
            checks.push(Check::ok("Core 版本", version));
        }
        Some(version) => checks.push(Check::warn(
            "Core 版本",
            format!(
                "Core {version} / CLI {}（跨仓库版本可能不同步，请按发版说明对齐）",
                ovonas_common::VERSION
            ),
        )),
        None => checks.push(Check::warn("Core 版本", "Core 未报告版本号")),
    }

    match health.helper {
        Some(helper) if helper.reachable => {
            let latency = helper
                .latency_ms
                .map(|ms| format!("，延迟 {ms} ms"))
                .unwrap_or_default();
            checks.push(Check::ok("Helper 状态", format!("可达{latency}")));
        }
        Some(helper) => {
            let detail = helper
                .error
                .unwrap_or_else(|| "Helper 不可达（特权操作将全部失败）".to_owned());
            checks.push(Check::fail("Helper 状态", detail));
        }
        None => checks.push(Check::warn(
            "Helper 状态",
            "Core /health 未报告 Helper 状态；无法确认特权操作可用",
        )),
    }
    checks
}

/// 默认配置路径；测试/打包可通过环境变量覆盖。
fn config_paths() -> Vec<(String, PathBuf)> {
    let config_dir = std::env::var_os("OVONAS_CONFIG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/ovonas"));
    let data_dir = std::env::var_os("OVONAS_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/ovonas"));
    vec![
        ("Core 配置".to_owned(), config_dir.join("config.toml")),
        ("TLS 证书".to_owned(), config_dir.join("tls").join("ca.crt")),
        ("数据目录".to_owned(), data_dir),
    ]
}

fn path_checks(paths: &[(String, PathBuf)]) -> Vec<Check> {
    paths
        .iter()
        .map(|(name, path)| {
            if path.exists() {
                Check::ok(name.clone(), path.display().to_string())
            } else {
                Check::warn(
                    name.clone(),
                    format!(
                        "{} 不存在（若 CLI 与 Core 不同机可忽略；同机请检查安装）",
                        path.display()
                    ),
                )
            }
        })
        .collect()
}

fn session_check(path: &Path) -> Check {
    match std::fs::metadata(path) {
        Ok(metadata) => {
            use std::os::unix::fs::PermissionsExt;
            let mode = metadata.permissions().mode() & 0o777;
            if mode == 0o600 {
                Check::ok("会话文件", format!("{}（0600）", path.display()))
            } else {
                Check::warn(
                    "会话文件",
                    format!("{} 权限为 {mode:o}，建议 chmod 600", path.display()),
                )
            }
        }
        Err(_) => Check::warn(
            "会话文件",
            format!("{} 不存在（登录时才会创建）", path.display()),
        ),
    }
}

fn one_line(text: &str) -> String {
    text.replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_report_is_ok() {
        // 版本与 CLI 编译版本一致时才算 ok；否则是 warn（不是 fail）。
        let checks = health_checks(with_version(ovonas_common::VERSION));
        assert!(checks.iter().all(|check| check.status != CheckStatus::Fail));
        assert!(checks.iter().any(|check| check.name == "Helper 状态"));
    }

    fn with_version(version: &str) -> Value {
        serde_json::json!({
            "status":"ok",
            "version": version,
            "helper":{"reachable":true,"latency_ms":3}
        })
    }

    #[test]
    fn version_mismatch_and_unreachable_helper_are_reported() {
        let checks = health_checks(with_version("99.0.0"));
        let version = checks
            .iter()
            .find(|check| check.name == "Core 版本")
            .expect("version check");
        assert_eq!(version.status, CheckStatus::Warn);

        let value = serde_json::json!({
            "status":"degraded",
            "version":"0.1.0",
            "helper":{"reachable":false,"error":"socket 不存在"}
        });
        let checks = health_checks(value);
        let helper = checks
            .iter()
            .find(|check| check.name == "Helper 状态")
            .expect("helper check");
        assert_eq!(helper.status, CheckStatus::Fail);
        let core = checks
            .iter()
            .find(|check| check.name == "Core 状态")
            .expect("status check");
        assert_eq!(core.status, CheckStatus::Warn);
    }

    #[test]
    fn missing_helper_status_is_a_warning_not_a_failure() {
        let value = serde_json::json!({"status":"ok","version":"0.1.0"});
        let checks = health_checks(value);
        let helper = checks
            .iter()
            .find(|check| check.name == "Helper 状态")
            .expect("helper check");
        assert_eq!(helper.status, CheckStatus::Warn);
        assert!(!checks.iter().any(|check| check.status == CheckStatus::Fail));
    }

    #[test]
    fn malformed_health_is_a_failure() {
        let checks = health_checks(serde_json::json!({"helper":"nope"}));
        assert_eq!(checks[0].status, CheckStatus::Fail);
    }

    #[test]
    fn path_checks_report_existing_and_missing() {
        let dir = std::env::temp_dir().join(format!("ovocli-doctor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let existing = dir.join("config.toml");
        std::fs::write(&existing, "x").expect("write");
        let missing = dir.join("missing.toml");

        let checks = path_checks(&[
            ("存在".to_owned(), existing.clone()),
            ("缺失".to_owned(), missing.clone()),
        ]);
        assert_eq!(checks[0].status, CheckStatus::Ok);
        assert_eq!(checks[1].status, CheckStatus::Warn);

        let _ = std::fs::remove_file(&existing);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn report_json_shape_is_stable() {
        let report = Report {
            server: "https://127.0.0.1:8443".to_owned(),
            ok: false,
            checks: vec![
                Check::ok("Core 可达", "https://127.0.0.1:8443"),
                Check::fail("Helper 状态", "不可达"),
            ],
        };
        let value = serde_json::to_value(&report).expect("json");
        assert_eq!(value["ok"], false);
        assert_eq!(value["checks"][0]["status"], "ok");
        assert_eq!(value["checks"][1]["status"], "fail");
        assert_eq!(value["server"], "https://127.0.0.1:8443");
    }
}
