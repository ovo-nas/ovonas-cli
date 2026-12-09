//! `ovocli status`：查询 Core 健康状态（无需认证）。
//!
//! 对应 `GET /api/v1/health`。响应字段容忍扩展，CLI 只依赖 `status` 与可选的 `version`。

use serde::{Deserialize, Serialize};

use crate::client::{Client, api_path};
use crate::error::CliError;

/// 健康检查响应（最小字段集）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    /// `ok` / `degraded` / `starting` 等；未知值原样展示。
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl HealthResponse {
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.status.eq_ignore_ascii_case("ok")
    }
}

pub fn run(client: &mut Client) -> Result<(), CliError> {
    let health: HealthResponse = client.get(&api_path("/health"))?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&health);
    }
    let status = if health.status.is_empty() {
        "unknown"
    } else {
        health.status.as_str()
    };
    printer.field("ovoNAS Core", status);
    if let Some(version) = &health.version {
        printer.field("版本", version);
    }
    if !health.is_ok() {
        crate::output::Printer::hint("提示：Core 未报告 ok，请检查 Core 服务与 Helper 连接。");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_health_document() {
        let health: HealthResponse =
            serde_json::from_str(r#"{"status":"ok","version":"0.1.0"}"#).expect("deserialize");
        assert!(health.is_ok());
        assert_eq!(health.version.as_deref(), Some("0.1.0"));
    }

    #[test]
    fn tolerates_extra_fields_and_missing_status() {
        let health: HealthResponse =
            serde_json::from_str(r#"{"helper":"connected","uptime_secs":42}"#)
                .expect("deserialize");
        assert!(!health.is_ok());
        assert_eq!(health.status, "");
    }
}
