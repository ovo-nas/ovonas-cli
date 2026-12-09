//! `ovocli services`：查看 Core 管理的系统服务（`GET /api/v1/services`）。
//!
//! 计划中的 API；后端未实现时 404 会明确提示。字段全部容忍缺失。

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::{Client, api_path};
use crate::error::CliError;

/// 服务视图。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Service {
    #[serde(default, alias = "id")]
    pub name: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub healthy: Option<bool>,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
}

pub fn run(client: &mut Client) -> Result<(), CliError> {
    let value: Value = client.get_value(&api_path("/services"))?;
    let services: Vec<Service> = super::list_from_value("services", value, &["services", "items"])?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&services);
    }
    if services.is_empty() {
        printer.line("没有可展示的服务。");
        return Ok(());
    }
    for service in &services {
        let health = match service.healthy {
            Some(true) => "healthy",
            Some(false) => "unhealthy",
            None => "-",
        };
        let mut line = format!(
            "{:<24} {:<12} {:<10} {:<10}",
            service.name,
            service.status.as_deref().unwrap_or("-"),
            health,
            if service.enabled {
                "enabled"
            } else {
                "disabled"
            },
        );
        if let Some(port) = service.port {
            line.push_str(&format!(" :{port}"));
        }
        printer.line(line);
        if let Some(detail) = &service.detail {
            printer.line(format!("    {detail}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVICE_JSON: &str = r#"{
        "name":"smb","status":"running","enabled":true,
        "healthy":true,"detail":"Samba 4.20","port":445
    }"#;

    #[test]
    fn parses_service_list_variants() {
        let value: Value =
            serde_json::from_str(&format!(r#"{{"services":[{SERVICE_JSON}]}}"#)).expect("json");
        let services: Vec<Service> =
            super::super::list_from_value("services", value, &["services", "items"]).expect("list");
        assert_eq!(services[0].name, "smb");
        assert_eq!(services[0].port, Some(445));

        let value: Value = serde_json::from_str(&format!("[{SERVICE_JSON}]")).expect("json");
        let services: Vec<Service> =
            super::super::list_from_value("services", value, &["services"]).expect("list");
        assert_eq!(services[0].healthy, Some(true));
    }

    #[test]
    fn json_shape_is_stable() {
        let service: Service = serde_json::from_str(SERVICE_JSON).expect("service");
        let value = serde_json::to_value(&service).expect("json");
        for key in ["name", "status", "enabled", "healthy", "detail", "port"] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["enabled"], true);
    }

    #[test]
    fn missing_fields_default() {
        let service: Service = serde_json::from_str(r#"{"name":"nfs"}"#).expect("service");
        assert!(!service.enabled);
        assert!(service.status.is_none());
    }
}
