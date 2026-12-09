//! `ovocli system`：系统信息（`GET /api/v1/system/info`）。
//!
//! 直接复用 `ovonas_common::rpc::SystemInfo`，保证与 Core / Helper 的字段完全一致。

use ovonas_common::rpc::SystemInfo;

use crate::client::{Client, api_path};
use crate::error::CliError;

pub fn run(client: &mut Client) -> Result<(), CliError> {
    let info: SystemInfo = client.get(&api_path("/system/info"))?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&info);
    }

    printer.field("主机名", &info.hostname);
    printer.field("系统", format!("{} {}", info.os_name, info.os_version));
    printer.field("内核", &info.kernel);
    printer.field("架构", &info.arch);
    printer.field("CPU", format!("{} 核", info.cpu_count));
    printer.field(
        "内存",
        format!(
            "可用 {} / 共 {}",
            format_kib(info.memory_available_kib),
            format_kib(info.memory_total_kib)
        ),
    );
    printer.field("运行时间", format_duration(info.uptime_secs));
    printer.field(
        "负载",
        format!(
            "{:.2} / {:.2} / {:.2}",
            info.load_average[0], info.load_average[1], info.load_average[2]
        ),
    );
    printer.field(
        "Helper",
        if info.helper_privileged {
            "已就绪（root）"
        } else {
            "未就绪（非 root）"
        },
    );
    printer.field("ovoNAS 版本", &info.ovonas_version);
    Ok(())
}

/// KiB → GiB，保留一位小数。
#[must_use]
fn format_kib(kib: u64) -> String {
    let gib = kib as f64 / 1024.0 / 1024.0;
    format!("{gib:.1} GiB")
}

/// 秒 → `Nd Nh Nm`（省略为 0 的高位单位）。
#[must_use]
fn format_duration(seconds: u64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let minutes = (seconds % 3_600) / 60;
    if days > 0 {
        format!("{days} 天 {hours} 小时 {minutes} 分")
    } else if hours > 0 {
        format!("{hours} 小时 {minutes} 分")
    } else {
        format!("{minutes} 分")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_memory_in_gib() {
        assert_eq!(format_kib(0), "0.0 GiB");
        assert_eq!(format_kib(1024 * 1024), "1.0 GiB");
        assert_eq!(format_kib(1024 * 1024 * 3 / 2), "1.5 GiB");
    }

    #[test]
    fn formats_uptime_with_largest_unit() {
        assert_eq!(format_duration(30), "0 分");
        assert_eq!(format_duration(3_600), "1 小时 0 分");
        assert_eq!(format_duration(90_061), "1 天 1 小时 1 分");
    }

    #[test]
    fn system_info_round_trips() {
        // 字段与 `ovonas_common::rpc::SystemInfo` 保持一致，Core 返回后可直接反序列化。
        let json = r#"{
            "hostname":"nas","os_name":"Debian","os_version":"13",
            "kernel":"6.12.1","arch":"x86_64","cpu_count":4,
            "memory_total_kib":8192000,"memory_available_kib":4096000,
            "uptime_secs":3600,"load_average":[0.1,0.2,0.3],
            "ovonas_version":"0.1.0","helper_privileged":true
        }"#;
        let info: SystemInfo = serde_json::from_str(json).expect("deserialize");
        assert_eq!(info.hostname, "nas");
        assert!(info.helper_privileged);
    }
}
