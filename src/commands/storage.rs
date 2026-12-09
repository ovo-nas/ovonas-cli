//! `ovocli storage ...`：设备与存储池的只读视图。
//!
//! 计划中的 Core API（后端未实现时返回 404，CLI 会明确提示，不伪造数据）：
//! - `GET /api/v1/storage/devices`；
//! - `GET /api/v1/storage/pools`；
//! - `GET /api/v1/storage/pools/{uuid}`。
//!
//! 字段按"容忍扩展"解析：所有字段都有默认值，未知字段忽略，缺失字段显示 `-`。

use crate::client::{Client, api_path, pool_path};
use crate::error::CliError;
use crate::output::{Printer, format_bytes};
use clap::Subcommand;
use serde::{Deserialize, Serialize};

/// `storage` 子命令。
#[derive(Debug, Subcommand)]
pub enum StorageCommand {
    /// 列出块设备。
    Devices,
    /// 列出存储池。
    Pools,
    /// 查看单个存储池。
    Pool {
        /// 存储池 UUID。
        id: String,
    },
}

pub fn run(client: &mut Client, command: StorageCommand) -> Result<(), CliError> {
    match command {
        StorageCommand::Devices => devices(client),
        StorageCommand::Pools => pools(client),
        StorageCommand::Pool { id } => pool(client, &id),
    }
}

/// 块设备视图。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Device {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, alias = "device")]
    pub path: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default, alias = "size")]
    pub size_bytes: u64,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default, alias = "protected", alias = "is_system")]
    pub system_disk: bool,
    #[serde(default)]
    pub state: Option<String>,
}

impl Device {
    fn label(&self) -> &str {
        if !self.path.is_empty() {
            &self.path
        } else if !self.name.is_empty() {
            &self.name
        } else {
            &self.id
        }
    }
}

/// 存储池视图。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Pool {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, alias = "fs")]
    pub fs_type: Option<String>,
    #[serde(default, alias = "mount_point")]
    pub mountpoint: Option<String>,
    #[serde(default, alias = "size")]
    pub size_bytes: u64,
    #[serde(default, alias = "used")]
    pub used_bytes: u64,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub devices: Vec<String>,
}

fn devices(client: &mut Client) -> Result<(), CliError> {
    let value = client.get_value(&api_path("/storage/devices"))?;
    let devices: Vec<Device> =
        super::list_from_value("storage devices", value, &["devices", "items"])?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&devices);
    }
    if devices.is_empty() {
        printer.line("没有检测到块设备。");
        return Ok(());
    }
    for device in &devices {
        let mut line = format!(
            "{:<40} {:<10} {:>10}  {:<8}",
            device.label(),
            device.kind.as_deref().unwrap_or("-"),
            format_bytes(device.size_bytes),
            device.state.as_deref().unwrap_or("-"),
        );
        if let Some(model) = &device.model {
            line.push_str(&format!(" {model}"));
        }
        if device.system_disk {
            line.push_str("  [系统盘]");
        }
        printer.line(line);
        if let Some(serial) = &device.serial {
            printer.line(format!("    SN {serial}"));
        }
    }
    Ok(())
}

fn pools(client: &mut Client) -> Result<(), CliError> {
    let value = client.get_value(&api_path("/storage/pools"))?;
    let pools: Vec<Pool> = super::list_from_value("storage pools", value, &["pools", "items"])?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&pools);
    }
    if pools.is_empty() {
        printer.line("没有存储池。");
        return Ok(());
    }
    for pool in &pools {
        print_pool_line(printer, pool);
    }
    Ok(())
}

fn pool(client: &mut Client, id: &str) -> Result<(), CliError> {
    let value = client.get_value(&pool_path(id, "")?)?;
    let value = super::unwrap_object(value, &["pool"]);
    let pool: Pool = serde_json::from_value(value)
        .map_err(|error| CliError::Protocol(format!("存储池响应不符合预期：{error}")))?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&pool);
    }
    print_pool_line(printer, &pool);
    let id = if pool.id.is_empty() {
        "-"
    } else {
        pool.id.as_str()
    };
    printer.field("UUID", id);
    printer.field("类型", pool.fs_type.as_deref().unwrap_or("-"));
    printer.field("挂载点", pool.mountpoint.as_deref().unwrap_or("-"));
    printer.field(
        "容量",
        format!(
            "已用 {} / 共 {}",
            format_bytes(pool.used_bytes),
            format_bytes(pool.size_bytes)
        ),
    );
    if pool.devices.is_empty() {
        printer.field("成员设备", "-");
    } else {
        printer.field("成员设备", pool.devices.join(", "));
    }
    Ok(())
}

fn print_pool_line(printer: Printer, pool: &Pool) {
    let name = if pool.name.is_empty() {
        &pool.id
    } else {
        &pool.name
    };
    let mut line = format!(
        "{:<24} {:<10} {:<36} {:>10}",
        name,
        pool.fs_type.as_deref().unwrap_or("-"),
        pool.id,
        format_bytes(pool.size_bytes),
    );
    if let Some(status) = &pool.status {
        line.push_str(&format!("  {status}"));
    }
    printer.line(line);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const DEVICE_JSON: &str = r#"{
        "id":"disk-1","name":"sda","path":"/dev/disk/by-id/ata-demo",
        "model":"Demo SSD","serial":"SN123","size_bytes":512110190592,
        "kind":"disk","system_disk":true,"state":"ok"
    }"#;

    const POOL_JSON: &str = r#"{
        "id":"11111111-2222-3333-4444-555555555555","name":"data",
        "fs_type":"btrfs","mountpoint":"/mnt/data","size_bytes":1024,
        "used_bytes":512,"status":"mounted","devices":["ata-demo"]
    }"#;

    #[test]
    fn parses_wrapped_and_bare_device_lists() {
        let value: Value =
            serde_json::from_str(&format!(r#"{{"devices":[{DEVICE_JSON}]}}"#)).expect("json");
        let devices: Vec<Device> =
            super::super::list_from_value("storage devices", value, &["devices", "items"])
                .expect("list");
        assert_eq!(devices.len(), 1);
        assert!(devices[0].system_disk);
        assert_eq!(devices[0].label(), "/dev/disk/by-id/ata-demo");

        let value: Value = serde_json::from_str(&format!("[{DEVICE_JSON}]")).expect("json");
        let devices: Vec<Device> =
            super::super::list_from_value("storage devices", value, &["devices"]).expect("list");
        assert_eq!(devices[0].serial.as_deref(), Some("SN123"));
    }

    #[test]
    fn parses_pool_and_aliases() {
        let pool: Pool = serde_json::from_str(POOL_JSON).expect("pool");
        assert_eq!(pool.fs_type.as_deref(), Some("btrfs"));
        assert_eq!(pool.mountpoint.as_deref(), Some("/mnt/data"));
        assert_eq!(pool.used_bytes, 512);

        let pool: Pool = serde_json::from_str(
            r#"{"id":"p","fs":"ext4","mount_point":"/mnt/x","size":100,"used":10}"#,
        )
        .expect("aliases");
        assert_eq!(pool.fs_type.as_deref(), Some("ext4"));
        assert_eq!(pool.mountpoint.as_deref(), Some("/mnt/x"));
        assert_eq!(pool.size_bytes, 100);
        assert_eq!(pool.used_bytes, 10);
    }

    #[test]
    fn missing_fields_are_tolerated() {
        let device: Device =
            serde_json::from_str(r#"{"path":"/dev/disk/by-id/x"}"#).expect("device");
        assert_eq!(device.size_bytes, 0);
        assert!(device.model.is_none());
        assert!(!device.system_disk);
    }

    #[test]
    fn json_shape_contains_stable_keys() {
        let pool: Pool = serde_json::from_str(POOL_JSON).expect("pool");
        let value = serde_json::to_value(&pool).expect("json");
        for key in [
            "id",
            "name",
            "fs_type",
            "mountpoint",
            "size_bytes",
            "used_bytes",
            "status",
            "devices",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["size_bytes"], 1024);
    }

    #[test]
    fn unwraps_single_pool_envelope() {
        let value: Value =
            serde_json::from_str(&format!(r#"{{"pool":{POOL_JSON}}}"#)).expect("json");
        let value = super::super::unwrap_object(value, &["pool"]);
        let pool: Pool = serde_json::from_value(value).expect("pool");
        assert_eq!(pool.name, "data");
    }
}
