//! `ovocli services`：查看 Core 管理的系统服务（`GET /api/v1/services`）。
//!
//! 字段与 Core `ServiceStatusView` 对齐：`unit` / `description` /
//! `load_state` / `active_state` / `sub_state` / `unit_file_state` / `present`。

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::{Client, api_path};
use crate::error::CliError;

/// 服务视图。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Service {
    #[serde(default, alias = "unit", alias = "id")]
    pub name: String,
    #[serde(default, alias = "active_state")]
    pub status: Option<String>,
    #[serde(default)]
    pub present: bool,
    #[serde(default, alias = "unit_file_state")]
    pub unit_file_state: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub load_state: Option<String>,
    #[serde(default)]
    pub sub_state: Option<String>,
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
        let mut line = format!(
            "{:<24} {:<12} {:<8} {:<10}",
            service.name,
            service.status.as_deref().unwrap_or("-"),
            if service.present { "present" } else { "absent" },
            service.unit_file_state.as_deref().unwrap_or("-"),
        );
        if let Some(sub) = &service.sub_state {
            line.push_str(&format!(" {sub}"));
        }
        printer.line(line);
        if let Some(description) = &service.description {
            printer.line(format!("    {description}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVICE_JSON: &str = r#"{
        "unit":"smbd.service","description":"Samba SMB Daemon",
        "load_state":"loaded","active_state":"active","sub_state":"running",
        "unit_file_state":"enabled","present":true
    }"#;

    #[test]
    fn parses_service_list_variants() {
        let value: Value =
            serde_json::from_str(&format!(r#"{{"services":[{SERVICE_JSON}]}}"#)).expect("json");
        let services: Vec<Service> =
            super::super::list_from_value("services", value, &["services", "items"]).expect("list");
        assert_eq!(services[0].name, "smbd.service");
        assert_eq!(services[0].status.as_deref(), Some("active"));
        assert!(services[0].present);
        assert_eq!(services[0].unit_file_state.as_deref(), Some("enabled"));

        let value: Value = serde_json::from_str(&format!("[{SERVICE_JSON}]")).expect("json");
        let services: Vec<Service> =
            super::super::list_from_value("services", value, &["services"]).expect("list");
        assert_eq!(services[0].sub_state.as_deref(), Some("running"));
    }

    #[test]
    fn json_shape_is_stable() {
        let service: Service = serde_json::from_str(SERVICE_JSON).expect("service");
        let value = serde_json::to_value(&service).expect("json");
        for key in [
            "name",
            "status",
            "present",
            "unit_file_state",
            "description",
            "load_state",
            "sub_state",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["present"], true);
    }

    #[test]
    fn missing_fields_default() {
        let service: Service = serde_json::from_str(r#"{"unit":"nfs-server"}"#).expect("service");
        assert_eq!(service.name, "nfs-server");
        assert!(!service.present);
        assert!(service.status.is_none());
    }
}
