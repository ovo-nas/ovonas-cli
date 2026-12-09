//! `ovocli storage ...`：块设备、存储池计划、创建/导入、挂载、销毁与清空。
//!
//! Core API 契约（后端未实现时返回 404，CLI 明确提示「后端未实现」，不伪造数据）：
//! - `GET    /api/v1/storage/devices`
//! - `POST   /api/v1/storage/pools/plan`                  `{name,filesystem,devices,mount_path,data_profile?,metadata_profile?}`
//! - `POST   /api/v1/storage/pools`                       同上 + `{ticket,operation_digest}` → `{task_id}`
//! - `GET    /api/v1/storage/pools`、`GET /api/v1/storage/pools/{id}`
//! - `POST   /api/v1/storage/pools/{id}/mount|unmount|scrub` → `{task_id}`
//! - `POST   /api/v1/storage/pools/{id}/destroy`          → `{task_id}`
//! - `DELETE /api/v1/storage/pools/{id}`                  只删管理记录
//! - `POST   /api/v1/storage/devices/{stable_id}/wipe`    `{level,ticket,operation_digest}`
//! - `GET    /api/v1/tasks/{id}`                          等待任务终态
//!
//! 安全约定：授权目标一律用稳定标识（`/dev/disk/by-id/...`），本地先拒绝 `/dev/sdX`；
//! sudo 密码与一次性票据只在内存中，不落盘、不打印。

use std::io::{IsTerminal, Read, Write};

use clap::{Args, Subcommand};
use ovonas_common::rpc::OperationKind;
use ovonas_common::secret::SecretString;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use crate::client::{Client, api_path, device_path, pool_path};
use crate::commands::tasks::{self, DEFAULT_TIMEOUT_SECS};
use crate::commands::{MutationOutcome, emit_mutation, list_from_value, reauth, unwrap_object};
use crate::error::CliError;
use crate::output::{Printer, format_bytes};

/// `storage` 子命令。
#[derive(Debug, Subcommand)]
pub enum StorageCommand {
    /// 列出块设备（路径/型号/容量/稳定标识/SMART/系统盘锁定原因）。
    Devices,
    /// 列出存储池。
    Pools,
    /// 查看单个存储池。
    Pool {
        /// 存储池 UUID。
        id: String,
    },
    /// 生成创建计划（只调用 plan 接口，不执行任何变更）。
    Plan(PlanArgs),
    /// 按计划创建存储池（高危：sudo 二次认证 + 确认）。
    Create(CreateArgs),
    /// 显式导入已有 ext4/Btrfs 文件系统（高危：sudo 二次认证 + 确认）。
    Import(CreateArgs),
    /// 挂载存储池（高危：`storage.mount`）。
    Mount(PoolActionArgs),
    /// 卸载存储池（高危：`storage.unmount`）。
    Unmount(PoolActionArgs),
    /// 文件系统检查 / Btrfs scrub（高危：`storage.filesystem.check`）。
    Scrub(PoolActionArgs),
    /// 销毁存储池文件系统（高危：`storage.pool.destroy`，必须二次确认名称）。
    Destroy(DestroyArgs),
    /// 只删除 ovoNAS 管理记录，不动磁盘数据（`storage.pool.delete`）。
    Forget {
        /// 存储池 UUID。
        id: String,
        /// 宿主机管理员用户名；缺省时交互输入。
        #[arg(long, value_name = "NAME")]
        user: Option<String>,
    },
    /// 擦除磁盘签名，可选完全清零（高危：`storage.disk.wipe`）。
    Wipe(WipeArgs),
}

/// `storage plan` 的完整参数（全部必填）。
#[derive(Debug, Args)]
pub struct PlanArgs {
    /// 存储池名称。
    #[arg(long, value_name = "NAME")]
    name: String,
    /// 文件系统：ext4 或 btrfs。
    #[arg(long = "fs", value_name = "ext4|btrfs", value_parser = ["ext4", "btrfs"])]
    fs: String,
    /// 设备稳定标识（例如 /dev/disk/by-id/ata-...），可重复。
    #[arg(long = "device", value_name = "STABLE_ID", required = true)]
    device: Vec<String>,
    /// 挂载点（绝对路径）。
    #[arg(long = "mount", value_name = "PATH")]
    mount: String,
    /// Btrfs data profile（single/raid0/raid1/raid1c3/raid1c4/raid10）。
    #[arg(long = "data-profile", value_name = "PROFILE")]
    data_profile: Option<String>,
    /// Btrfs metadata profile。
    #[arg(long = "metadata-profile", value_name = "PROFILE")]
    metadata_profile: Option<String>,
}

impl PlanArgs {
    fn into_spec(self) -> PlanSpec {
        PlanSpec {
            name: self.name,
            filesystem: self.fs,
            devices: self.device,
            mount_path: self.mount,
            data_profile: self.data_profile,
            metadata_profile: self.metadata_profile,
        }
    }
}

/// `storage create|import` 参数：`--plan-file` 或直接给 plan 参数。
#[derive(Debug, Args)]
pub struct CreateArgs {
    /// 计划 JSON 文件；`-` 表示从标准输入读取。与 --name/--fs/--device/--mount 互斥。
    #[arg(long = "plan-file", value_name = "FILE")]
    plan_file: Option<String>,
    /// 存储池名称。
    #[arg(long, value_name = "NAME")]
    name: Option<String>,
    /// 文件系统：ext4 或 btrfs。
    #[arg(long = "fs", value_name = "ext4|btrfs", value_parser = ["ext4", "btrfs"])]
    fs: Option<String>,
    /// 设备稳定标识（例如 /dev/disk/by-id/ata-...），可重复。
    #[arg(long = "device", value_name = "STABLE_ID")]
    device: Vec<String>,
    /// 挂载点（绝对路径）。
    #[arg(long = "mount", value_name = "PATH")]
    mount: Option<String>,
    /// Btrfs data profile。
    #[arg(long = "data-profile", value_name = "PROFILE")]
    data_profile: Option<String>,
    /// Btrfs metadata profile。
    #[arg(long = "metadata-profile", value_name = "PROFILE")]
    metadata_profile: Option<String>,
    /// 宿主机管理员用户名；缺省时交互输入。
    #[arg(long, value_name = "NAME")]
    user: Option<String>,
    /// 跳过「输入 yes」确认（仍需 sudo 密码）。
    #[arg(long)]
    yes: bool,
    /// 提交后轮询任务直到终态。
    #[arg(long)]
    wait: bool,
    /// `--wait` 的超时秒数。
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECS, value_name = "SECS")]
    timeout: u64,
}

impl CreateArgs {
    fn spec(&self) -> Result<PlanSpec, CliError> {
        if let Some(path) = &self.plan_file {
            let direct = self.name.is_some()
                || self.fs.is_some()
                || !self.device.is_empty()
                || self.mount.is_some()
                || self.data_profile.is_some()
                || self.metadata_profile.is_some();
            if direct {
                return Err(CliError::Config(
                    "--plan-file 不能与 --name/--fs/--device/--mount/--*-profile 同时使用"
                        .to_owned(),
                ));
            }
            return read_plan_spec(path);
        }
        let name = self
            .name
            .clone()
            .ok_or_else(|| CliError::Config("缺少 --name（或改用 --plan-file）".to_owned()))?;
        let filesystem = self
            .fs
            .clone()
            .ok_or_else(|| CliError::Config("缺少 --fs（或改用 --plan-file）".to_owned()))?;
        let mount_path = self
            .mount
            .clone()
            .ok_or_else(|| CliError::Config("缺少 --mount（或改用 --plan-file）".to_owned()))?;
        if self.device.is_empty() {
            return Err(CliError::Config(
                "缺少 --device（或改用 --plan-file）".to_owned(),
            ));
        }
        Ok(PlanSpec {
            name,
            filesystem,
            devices: self.device.clone(),
            mount_path,
            data_profile: self.data_profile.clone(),
            metadata_profile: self.metadata_profile.clone(),
        })
    }
}

/// `storage mount|unmount|scrub` 参数。
#[derive(Debug, Args)]
pub struct PoolActionArgs {
    /// 存储池 UUID。
    id: String,
    /// 宿主机管理员用户名；缺省时交互输入。
    #[arg(long, value_name = "NAME")]
    user: Option<String>,
    /// 提交后轮询任务直到终态。
    #[arg(long)]
    wait: bool,
    /// `--wait` 的超时秒数。
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECS, value_name = "SECS")]
    timeout: u64,
}

/// `storage destroy` 参数：必须输入与存储池名称完全一致的 `--confirm`。
#[derive(Debug, Args)]
pub struct DestroyArgs {
    /// 存储池 UUID。
    id: String,
    /// 二次确认：必须与存储池名称完全一致。
    #[arg(long, value_name = "POOL_NAME")]
    confirm: String,
    /// 宿主机管理员用户名；缺省时交互输入。
    #[arg(long, value_name = "NAME")]
    user: Option<String>,
    /// 提交后轮询任务直到终态。
    #[arg(long)]
    wait: bool,
    /// `--wait` 的超时秒数。
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECS, value_name = "SECS")]
    timeout: u64,
}

/// `storage wipe` 参数。
#[derive(Debug, Args)]
pub struct WipeArgs {
    /// 设备稳定标识（例如 /dev/disk/by-id/ata-...）。
    stable_id: String,
    /// 擦除级别：signatures（wipefs，快）或 full-zero（完全清零，高危）。
    #[arg(long, default_value = "signatures", value_parser = ["signatures", "full-zero"])]
    level: String,
    /// `full-zero` 必须提供，且必须与稳定标识完全一致。
    #[arg(long, value_name = "STABLE_ID")]
    confirm: Option<String>,
    /// 宿主机管理员用户名；缺省时交互输入。
    #[arg(long, value_name = "NAME")]
    user: Option<String>,
    /// 提交后轮询任务直到终态。
    #[arg(long)]
    wait: bool,
    /// `--wait` 的超时秒数。
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECS, value_name = "SECS")]
    timeout: u64,
}

pub fn run(client: &mut Client, command: StorageCommand) -> Result<(), CliError> {
    match command {
        StorageCommand::Devices => devices(client),
        StorageCommand::Pools => pools(client),
        StorageCommand::Pool { id } => pool(client, &id),
        StorageCommand::Plan(args) => plan(client, args.into_spec()),
        StorageCommand::Create(args) => create(client, &args, CreateAction::Create),
        StorageCommand::Import(args) => create(client, &args, CreateAction::Import),
        StorageCommand::Mount(args) => pool_action(client, &args, PoolAction::Mount),
        StorageCommand::Unmount(args) => pool_action(client, &args, PoolAction::Unmount),
        StorageCommand::Scrub(args) => pool_action(client, &args, PoolAction::Scrub),
        StorageCommand::Destroy(args) => destroy(client, &args),
        StorageCommand::Forget { id, user } => forget(client, &id, user.as_deref()),
        StorageCommand::Wipe(args) => wipe(client, &args),
    }
}

// ---------------------------------------------------------------------------
// 视图
// ---------------------------------------------------------------------------

/// SMART 摘要。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Smart {
    #[serde(default)]
    pub health: Option<String>,
    #[serde(default)]
    pub temperature_celsius: Option<i64>,
    #[serde(default)]
    pub power_on_hours: Option<u64>,
    #[serde(default)]
    pub message: Option<String>,
}

impl Smart {
    fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(health) = &self.health {
            parts.push(health.clone());
        }
        if let Some(temperature) = self.temperature_celsius {
            parts.push(format!("{temperature}°C"));
        }
        if let Some(hours) = self.power_on_hours {
            parts.push(format!("{hours}h"));
        }
        if parts.is_empty() {
            parts.push("-".to_owned());
        }
        let mut text = parts.join(" ");
        if let Some(message) = &self.message {
            if !message.trim().is_empty() {
                text.push_str(&format!(" ({message})"));
            }
        }
        text
    }
}

/// 块设备视图（字段容忍扩展：缺失字段显示 `-`，未知字段忽略）。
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
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default, alias = "size")]
    pub size_bytes: u64,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub transport: Option<String>,
    /// 稳定标识；授权目标只用它（禁止 `/dev/sdX`）。
    #[serde(default)]
    pub stable_id: String,
    #[serde(default)]
    pub stable_id_kind: Option<String>,
    #[serde(default)]
    pub smart: Smart,
    #[serde(default, alias = "protected", alias = "is_system")]
    pub system_disk: bool,
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    pub lock_reason: Option<String>,
    #[serde(default)]
    pub mounted: bool,
    #[serde(default)]
    pub filesystem: Option<String>,
    #[serde(default)]
    pub in_use_by: Option<String>,
}

impl Device {
    fn path_or_dash(&self) -> &str {
        if !self.path.is_empty() {
            &self.path
        } else if !self.name.is_empty() {
            &self.name
        } else {
            "-"
        }
    }

    fn stable_or_dash(&self) -> &str {
        if self.stable_id.is_empty() {
            "-"
        } else {
            &self.stable_id
        }
    }

    /// 展示 / 授权优先用稳定标识。
    #[cfg(test)]
    fn label(&self) -> &str {
        if !self.stable_id.is_empty() {
            &self.stable_id
        } else if !self.path.is_empty() {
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
    #[serde(
        default,
        alias = "fs",
        alias = "fs_type",
        alias = "filesystem_type",
        alias = "type"
    )]
    pub filesystem: Option<String>,
    #[serde(default, alias = "mountpoint", alias = "mount_point", alias = "mount")]
    pub mount_path: Option<String>,
    #[serde(default, alias = "size")]
    pub size_bytes: u64,
    #[serde(default, alias = "used")]
    pub used_bytes: u64,
    #[serde(default, alias = "free_bytes")]
    pub available_bytes: Option<u64>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub data_profile: Option<String>,
    #[serde(default)]
    pub metadata_profile: Option<String>,
    #[serde(default, deserialize_with = "string_list")]
    pub devices: Vec<String>,
    #[serde(default, deserialize_with = "string_list")]
    pub missing_devices: Vec<String>,
    #[serde(default)]
    pub mounted: bool,
    #[serde(default)]
    pub created_at: Option<String>,
}

fn devices(client: &mut Client) -> Result<(), CliError> {
    let value = client.get_value(&api_path("/storage/devices"))?;
    let devices: Vec<Device> = list_from_value("storage devices", value, &["items", "devices"])?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&devices);
    }
    if devices.is_empty() {
        printer.line("没有检测到块设备。");
        return Ok(());
    }
    for device in &devices {
        print_device(printer, device);
    }
    Ok(())
}

fn print_device(printer: Printer, device: &Device) {
    printer.line(format!(
        "{:<44} {:<24} {:>10}  {:<32} {}",
        device.path_or_dash(),
        device.model.as_deref().unwrap_or("-"),
        format_bytes(device.size_bytes),
        device.stable_or_dash(),
        device.smart.summary(),
    ));

    let mut notes = Vec::new();
    if device.system_disk {
        notes.push("系统盘（受保护）".to_owned());
    }
    if device.locked {
        notes.push(format!(
            "锁定：{}",
            device.lock_reason.as_deref().unwrap_or("原因未知")
        ));
    }
    if device.mounted {
        match &device.filesystem {
            Some(filesystem) => notes.push(format!("已挂载（{filesystem}）")),
            None => notes.push("已挂载".to_owned()),
        }
    }
    if let Some(user) = &device.in_use_by {
        notes.push(format!("使用中：{user}"));
    }
    if let Some(kind) = &device.kind {
        let mut text = kind.clone();
        if let Some(transport) = &device.transport {
            text.push('/');
            text.push_str(transport);
        }
        notes.push(text);
    }
    if !notes.is_empty() {
        printer.line(format!("    {}", notes.join("；")));
    }
    if let Some(serial) = &device.serial {
        printer.line(format!("    SN {serial}"));
    }
}

fn pools(client: &mut Client) -> Result<(), CliError> {
    let value = client.get_value(&api_path("/storage/pools"))?;
    let pools: Vec<Pool> = list_from_value("storage pools", value, &["pools", "items"])?;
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
    let pool = fetch_pool(client, id)?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&pool);
    }
    print_pool_line(printer, &pool);
    printer.field("UUID", if pool.id.is_empty() { id } else { &pool.id });
    printer.field(
        "名称",
        if pool.name.is_empty() {
            "-"
        } else {
            &pool.name
        },
    );
    printer.field("文件系统", pool.filesystem.as_deref().unwrap_or("-"));
    printer.field("挂载点", pool.mount_path.as_deref().unwrap_or("-"));
    printer.field(
        "容量",
        format!(
            "已用 {} / 共 {}",
            format_bytes(pool.used_bytes),
            format_bytes(pool.size_bytes)
        ),
    );
    if let Some(available) = pool.available_bytes {
        printer.field("可用", format_bytes(available));
    }
    if let Some(profile) = &pool.data_profile {
        printer.field("数据 profile", profile);
    }
    if let Some(profile) = &pool.metadata_profile {
        printer.field("元数据 profile", profile);
    }
    printer.field("状态", pool.status.as_deref().unwrap_or("-"));
    printer.field(
        "成员设备",
        if pool.devices.is_empty() {
            "-".to_owned()
        } else {
            pool.devices.join(", ")
        },
    );
    if !pool.missing_devices.is_empty() {
        printer.field("缺失设备", pool.missing_devices.join(", "));
    }
    Ok(())
}

fn fetch_pool(client: &mut Client, id: &str) -> Result<Pool, CliError> {
    let value = client.get_value(&pool_path(id, "")?)?;
    let value = unwrap_object(value, &["pool"]);
    serde_json::from_value(value)
        .map_err(|error| CliError::Protocol(format!("存储池响应不符合预期：{error}")))
}

fn print_pool_line(printer: Printer, pool: &Pool) {
    let name = if pool.name.is_empty() {
        &pool.id
    } else {
        &pool.name
    };
    let mut line = format!(
        "{:<24} {:<8} {:<36} {:>10}",
        name,
        pool.filesystem.as_deref().unwrap_or("-"),
        pool.id,
        format_bytes(pool.size_bytes),
    );
    if let Some(mount) = &pool.mount_path {
        line.push_str(&format!("  {mount}"));
    }
    if let Some(status) = &pool.status {
        line.push_str(&format!("  {status}"));
    }
    printer.line(line);
}

// ---------------------------------------------------------------------------
// 计划
// ---------------------------------------------------------------------------

/// plan 请求体（也是 create/import 请求体的主体）。
///
/// `data_profile` / `metadata_profile` 只用于 Btrfs，省略时不发送该字段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanSpec {
    pub name: String,
    #[serde(alias = "fs", alias = "fs_type", alias = "filesystem_type")]
    pub filesystem: String,
    #[serde(default, alias = "device")]
    pub devices: Vec<String>,
    #[serde(alias = "mount", alias = "mountpoint", alias = "mount_point")]
    pub mount_path: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "dataProfile"
    )]
    pub data_profile: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "metadataProfile"
    )]
    pub metadata_profile: Option<String>,
}

/// plan 接口响应；除 `plan` 外都可能缺失（由调用方判断是否满足契约）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlanResponse {
    #[serde(default)]
    pub plan: Value,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub operation_digest: Option<String>,
    #[serde(default)]
    pub warnings: Vec<Value>,
    #[serde(default)]
    pub blockers: Vec<Value>,
}

fn plan(client: &mut Client, spec: PlanSpec) -> Result<(), CliError> {
    validate_spec(&spec)?;
    let response = request_plan(client, &spec)?;
    let printer = client.printer();
    if printer.is_json() {
        printer.emit(&response)?;
    } else {
        show_plan(printer, &spec, &response);
    }
    ensure_unblocked(&response)
}

fn request_plan(client: &mut Client, spec: &PlanSpec) -> Result<PlanResponse, CliError> {
    client.ensure_csrf()?;
    let value = client.post_value(&api_path("/storage/pools/plan"), spec)?;
    parse_plan_response(value)
}

fn parse_plan_response(value: Value) -> Result<PlanResponse, CliError> {
    if !value.is_object() {
        return Err(CliError::Protocol(format!(
            "storage plan 响应不是对象（后端未实现该接口？）：{}",
            compact(&value)
        )));
    }
    serde_json::from_value(value)
        .map_err(|error| CliError::Protocol(format!("storage plan 响应不符合契约：{error}")))
}

fn ensure_unblocked(response: &PlanResponse) -> Result<(), CliError> {
    if response.blockers.is_empty() {
        return Ok(());
    }
    let first = response
        .blockers
        .first()
        .map(item_text)
        .unwrap_or_else(|| "-".to_owned());
    Err(CliError::Conflict(format!(
        "计划包含 {} 个阻塞项：{first}",
        response.blockers.len()
    )))
}

fn show_plan(printer: Printer, spec: &PlanSpec, response: &PlanResponse) {
    for line in plan_lines(spec, response) {
        if printer.is_json() {
            // JSON 模式只允许一个 JSON 文档出现在 stdout；计划详情走 stderr。
            Printer::hint(line);
        } else {
            printer.line(line);
        }
    }
}

fn plan_lines(spec: &PlanSpec, response: &PlanResponse) -> Vec<String> {
    let mut lines = vec![
        format!(
            "计划：{}（{}）→ {}",
            spec.name, spec.filesystem, spec.mount_path
        ),
        format!("设备：{}", spec.devices.join(", ")),
    ];
    if let Some(profile) = &spec.data_profile {
        lines.push(format!("数据 profile：{profile}"));
    }
    if let Some(profile) = &spec.metadata_profile {
        lines.push(format!("元数据 profile：{profile}"));
    }
    if let Some(target) = &response.target {
        lines.push(format!("授权目标：{target}"));
    }
    if let Some(digest) = &response.operation_digest {
        lines.push(format!("操作摘要：{digest}"));
    }
    let steps = plan_steps(&response.plan);
    if steps.is_empty() {
        lines.push(format!("计划内容：{}", compact(&response.plan)));
    } else {
        lines.push("步骤：".to_owned());
        for (index, step) in steps.iter().enumerate() {
            lines.push(format!("  {}. {}", index + 1, item_text(step)));
        }
    }
    push_items(&mut lines, "警告", &response.warnings);
    push_items(&mut lines, "阻塞项", &response.blockers);
    lines
}

fn push_items(lines: &mut Vec<String>, title: &str, items: &[Value]) {
    if items.is_empty() {
        return;
    }
    lines.push(format!("{title}（{}）：", items.len()));
    for item in items {
        lines.push(format!("  - {}", item_text(item)));
    }
}

fn plan_steps(plan: &Value) -> Vec<Value> {
    match plan {
        Value::Array(items) => items.clone(),
        Value::Object(map) => ["steps", "operations", "actions"]
            .iter()
            .find_map(|key| map.get(*key)?.as_array().cloned())
            .unwrap_or_default(),
        Value::String(_) => vec![plan.clone()],
        _ => Vec::new(),
    }
}

/// 把字符串 / 对象 / 数组条目压成一行人类可读文本（不编造内容）。
fn item_text(item: &Value) -> String {
    match item {
        Value::String(text) => text.clone(),
        Value::Object(map) => [
            "message",
            "detail",
            "title",
            "step",
            "action",
            "description",
        ]
        .iter()
        .find_map(|key| map.get(*key).and_then(Value::as_str))
        .map_or_else(|| compact(item), str::to_owned),
        other => compact(other),
    }
}

fn compact(value: &Value) -> String {
    let text = value.to_string();
    if text.chars().count() <= 240 {
        text
    } else {
        format!("{}…", text.chars().take(240).collect::<String>())
    }
}

// ---------------------------------------------------------------------------
// 校验
// ---------------------------------------------------------------------------

/// 校验 plan 参数：名称、文件系统、设备稳定标识、挂载路径与 ext4 单设备约束。
pub fn validate_spec(spec: &PlanSpec) -> Result<(), CliError> {
    let name = spec.name.trim();
    if name.is_empty() {
        return Err(CliError::Config("存储池名称不能为空".to_owned()));
    }
    if name.chars().any(char::is_control) || name.contains('/') {
        return Err(CliError::Config(
            "存储池名称不能包含 / 或控制字符".to_owned(),
        ));
    }
    match spec.filesystem.as_str() {
        "ext4" | "btrfs" => {}
        other => {
            return Err(CliError::Config(format!(
                "不支持的文件系统：{other}（仅 ext4 / btrfs）"
            )));
        }
    }
    if spec.devices.is_empty() {
        return Err(CliError::Config("至少需要一个 --device".to_owned()));
    }
    for device in &spec.devices {
        validate_stable_id(device)?;
    }
    if spec.filesystem == "ext4" && spec.devices.len() != 1 {
        return Err(CliError::Config(
            "ext4 只支持单设备存储池；多设备请使用 btrfs".to_owned(),
        ));
    }
    validate_mount_path(&spec.mount_path)?;
    Ok(())
}

/// 稳定标识校验：复用 reauth 的规则，明确拒绝 `/dev/sdX` 等易变内核名。
pub fn validate_stable_id(stable_id: &str) -> Result<(), CliError> {
    reauth::validate_target(stable_id).map_err(|error| {
        CliError::Config(format!(
            "设备稳定标识不可用：{error}（设备列表中的 stable_id 字段即为此值）"
        ))
    })
}

fn validate_mount_path(path: &str) -> Result<(), CliError> {
    let path = path.trim();
    if path.is_empty() {
        return Err(CliError::Config("挂载点不能为空".to_owned()));
    }
    if !path.starts_with('/') {
        return Err(CliError::Config(format!("挂载点必须是绝对路径：{path}")));
    }
    if path.chars().any(char::is_control) {
        return Err(CliError::Config("挂载点不能包含控制字符".to_owned()));
    }
    if path.split('/').any(|segment| segment == "..") {
        return Err(CliError::Config(format!("挂载点不能包含 ..：{path}")));
    }
    Ok(())
}

fn require_field(value: Option<&str>, message: &str) -> Result<String, CliError> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| CliError::Protocol(message.to_owned()))
}

// ---------------------------------------------------------------------------
// 创建 / 导入
// ---------------------------------------------------------------------------

/// 创建请求体：plan 字段 + 一次性票据 + 操作摘要。
#[derive(Debug, Serialize)]
struct CreateRequest<'a> {
    #[serde(flatten)]
    spec: &'a PlanSpec,
    ticket: SecretString,
    operation_digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CreateAction {
    Create,
    Import,
}

impl CreateAction {
    fn operation(self) -> OperationKind {
        // 后端没有独立 import 授权类型时统一使用 storage.pool.create（见报告）。
        OperationKind::StoragePoolCreate
    }

    fn action(self) -> &'static str {
        match self {
            Self::Create => "storage.pool.create",
            Self::Import => "storage.pool.import",
        }
    }

    fn submit_path(self) -> String {
        match self {
            Self::Create => api_path("/storage/pools"),
            // 契约尚未定义导入专用路径；这里显式走 /storage/pools/import，
            // 后端未实现时返回 404，CLI 明确提示，不会退回成创建。
            Self::Import => api_path("/storage/pools/import"),
        }
    }
}

fn create(client: &mut Client, args: &CreateArgs, action: CreateAction) -> Result<(), CliError> {
    let spec = args.spec()?;
    validate_spec(&spec)?;

    let plan = request_plan(client, &spec)?;
    show_plan(client.printer(), &spec, &plan);
    ensure_unblocked(&plan)?;
    let target = require_field(
        plan.target.as_deref(),
        "plan 响应缺少 target（后端未实现该接口契约），已中止",
    )?;
    let digest = require_field(
        plan.operation_digest.as_deref(),
        "plan 响应缺少 operation_digest（后端未实现该接口契约），已中止",
    )?;

    if !args.yes {
        confirm_yes(&spec)?;
    }
    if action == CreateAction::Import {
        Printer::hint(
            "说明：后端尚未定义独立的 import 授权类型，本次使用 storage.pool.create 授权；\
             提交到 POST /storage/pools/import（契约未定义时会明确返回 404）。",
        );
    }

    // 先补齐 CSRF，避免票据被消耗在 `/auth/session` 这个前置 GET 上。
    client.ensure_csrf()?;
    let grant = reauth::authorize_with_digest(
        client,
        action.operation(),
        &target,
        &digest,
        args.user.as_deref(),
    )?;
    let ticket = grant
        .ticket()
        .cloned()
        .ok_or_else(|| CliError::Protocol("未获得一次性授权票据，已中止存储池操作".to_owned()))?;
    let body = CreateRequest {
        spec: &spec,
        ticket,
        operation_digest: grant.operation_digest.clone(),
    };
    submit(
        client,
        action.action(),
        &target,
        &action.submit_path(),
        &body,
        args.wait,
        args.timeout,
    )
}

fn confirm_yes(spec: &PlanSpec) -> Result<(), CliError> {
    if !std::io::stdin().is_terminal() {
        return Err(CliError::Config(
            "非交互环境无法确认计划；确认无误后请加 --yes".to_owned(),
        ));
    }
    eprint!(
        "请确认创建存储池 {}（{}）→ {}；输入 yes 继续：",
        spec.name, spec.filesystem, spec.mount_path
    );
    std::io::stderr()
        .flush()
        .map_err(|error| CliError::Prompt(error.to_string()))?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|error| CliError::Prompt(error.to_string()))?;
    if line.trim() != "yes" {
        return Err(CliError::Prompt("已取消：未输入 yes".to_owned()));
    }
    Ok(())
}

fn read_plan_spec(path: &str) -> Result<PlanSpec, CliError> {
    let text = if path == "-" {
        let mut buffer = String::new();
        std::io::stdin()
            .read_to_string(&mut buffer)
            .map_err(|error| CliError::Config(format!("无法读取标准输入：{error}")))?;
        buffer
    } else {
        std::fs::read_to_string(path)
            .map_err(|error| CliError::Config(format!("无法读取计划文件 {path}：{error}")))?
    };
    parse_plan_spec(&text)
}

fn parse_plan_spec(text: &str) -> Result<PlanSpec, CliError> {
    let value: Value = serde_json::from_str(text)
        .map_err(|error| CliError::Config(format!("计划文件不是合法 JSON：{error}")))?;
    let value = unwrap_object(value, &["request", "plan_request"]);
    if !value.is_object() {
        return Err(CliError::Config(
            "计划文件必须是 JSON 对象（name/filesystem/devices/mount_path）".to_owned(),
        ));
    }
    serde_json::from_value(value).map_err(|error| {
        CliError::Config(format!(
            "计划文件字段不符合契约（缺少 name/filesystem/devices/mount_path？）：{error}"
        ))
    })
}

// ---------------------------------------------------------------------------
// 挂载 / 卸载 / scrub / 销毁 / 忘记 / 清空
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PoolAction {
    Mount,
    Unmount,
    Scrub,
}

impl PoolAction {
    fn operation(self) -> OperationKind {
        match self {
            Self::Mount => OperationKind::Mount,
            Self::Unmount => OperationKind::Unmount,
            Self::Scrub => OperationKind::FilesystemCheck,
        }
    }

    fn action(self) -> &'static str {
        match self {
            Self::Mount => "storage.mount",
            Self::Unmount => "storage.unmount",
            Self::Scrub => "storage.filesystem.check",
        }
    }

    fn suffix(self) -> &'static str {
        match self {
            Self::Mount => "/mount",
            Self::Unmount => "/unmount",
            Self::Scrub => "/scrub",
        }
    }
}

fn pool_action(
    client: &mut Client,
    args: &PoolActionArgs,
    action: PoolAction,
) -> Result<(), CliError> {
    let target = args.id.trim();
    if target.is_empty() {
        return Err(CliError::Config("存储池 UUID 不能为空".to_owned()));
    }
    let plan = json!({ "pool_id": target, "action": action.action() });
    client.ensure_csrf()?;
    reauth::authorize(
        client,
        action.operation(),
        target,
        &plan,
        args.user.as_deref(),
    )?;
    if !client.has_ticket() {
        return Err(CliError::Protocol(
            "未获得一次性授权票据，已中止存储池操作".to_owned(),
        ));
    }
    submit(
        client,
        action.action(),
        target,
        &pool_path(target, action.suffix())?,
        &json!({}),
        args.wait,
        args.timeout,
    )
}

fn destroy(client: &mut Client, args: &DestroyArgs) -> Result<(), CliError> {
    let target = args.id.trim();
    if target.is_empty() {
        return Err(CliError::Config("存储池 UUID 不能为空".to_owned()));
    }
    let pool = fetch_pool(client, target)?;
    verify_destroy_confirm(&pool, &args.confirm)?;
    let name = pool.name.clone();
    let plan = json!({ "pool_id": target, "name": name, "action": "storage.pool.destroy" });
    client.ensure_csrf()?;
    reauth::authorize(
        client,
        OperationKind::StoragePoolDestroy,
        target,
        &plan,
        args.user.as_deref(),
    )?;
    if !client.has_ticket() {
        return Err(CliError::Protocol(
            "未获得一次性授权票据，已中止销毁".to_owned(),
        ));
    }
    submit(
        client,
        "storage.pool.destroy",
        target,
        &pool_path(target, "/destroy")?,
        &json!({}),
        args.wait,
        args.timeout,
    )
}

/// `--confirm` 必须与存储池名称完全一致；名称为空时拒绝（不猜）。
pub fn verify_destroy_confirm(pool: &Pool, confirm: &str) -> Result<(), CliError> {
    let name = pool.name.trim();
    if name.is_empty() {
        return Err(CliError::Config(
            "存储池响应缺少 name，无法完成销毁确认；已拒绝".to_owned(),
        ));
    }
    if confirm.trim() != name {
        return Err(CliError::Config(format!(
            "--confirm 与存储池名称不一致（期望 {name}），已拒绝销毁"
        )));
    }
    Ok(())
}

fn forget(client: &mut Client, id: &str, user: Option<&str>) -> Result<(), CliError> {
    let target = id.trim();
    if target.is_empty() {
        return Err(CliError::Config("存储池 UUID 不能为空".to_owned()));
    }
    let plan = json!({ "pool_id": target, "action": "storage.pool.delete" });
    client.ensure_csrf()?;
    reauth::authorize(
        client,
        OperationKind::StoragePoolDelete,
        target,
        &plan,
        user,
    )?;
    if !client.has_ticket() {
        return Err(CliError::Protocol(
            "未获得一次性授权票据，已中止删除管理记录".to_owned(),
        ));
    }
    let response = client.delete_value(&pool_path(target, "")?)?;
    emit_mutation(
        client,
        &MutationOutcome::new("storage.pool.delete", target, response),
    )
}

/// wipe 请求体：`{level,ticket,operation_digest}`。
#[derive(Debug, Serialize)]
struct WipeRequest<'a> {
    level: &'a str,
    ticket: SecretString,
    operation_digest: String,
}

fn wipe(client: &mut Client, args: &WipeArgs) -> Result<(), CliError> {
    let stable_id = args.stable_id.trim();
    validate_stable_id(stable_id)?;
    verify_wipe_confirm(&args.level, stable_id, args.confirm.as_deref())?;

    let plan = json!({ "stable_id": stable_id, "level": args.level });
    client.ensure_csrf()?;
    let grant = reauth::authorize(
        client,
        OperationKind::DiskWipe,
        stable_id,
        &plan,
        args.user.as_deref(),
    )?;
    let ticket = grant
        .ticket()
        .cloned()
        .ok_or_else(|| CliError::Protocol("未获得一次性授权票据，已中止清空".to_owned()))?;
    let body = WipeRequest {
        level: &args.level,
        ticket,
        operation_digest: grant.operation_digest.clone(),
    };
    submit(
        client,
        "storage.disk.wipe",
        stable_id,
        &device_path(stable_id, "/wipe")?,
        &body,
        args.wait,
        args.timeout,
    )
}

/// `full-zero` 必须显式确认；任何级别下给了 `--confirm` 就必须一致。
pub fn verify_wipe_confirm(
    level: &str,
    stable_id: &str,
    confirm: Option<&str>,
) -> Result<(), CliError> {
    match (level, confirm) {
        ("full-zero", None) => Err(CliError::Config(
            "--level full-zero 必须同时给出 --confirm <stable_id>".to_owned(),
        )),
        ("full-zero", Some(confirm)) if confirm.trim() != stable_id => Err(CliError::Config(
            "--confirm 与设备稳定标识不一致，已拒绝完全清零".to_owned(),
        )),
        (_, Some(confirm)) if confirm.trim() != stable_id => Err(CliError::Config(
            "--confirm 与设备稳定标识不一致，已拒绝清空".to_owned(),
        )),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// 提交与等待
// ---------------------------------------------------------------------------

fn submit<B: Serialize>(
    client: &mut Client,
    action: &str,
    target: &str,
    path: &str,
    body: &B,
    wait: bool,
    timeout: u64,
) -> Result<(), CliError> {
    let response = client.post_value(path, body)?;
    if !wait {
        return emit_mutation(client, &MutationOutcome::new(action, target, response));
    }

    let Some(task_id) = response_task_id(&response) else {
        Printer::hint("响应未包含 task_id，无法 --wait；已输出服务端原始响应。");
        return emit_mutation(client, &MutationOutcome::new(action, target, response));
    };
    if !client.printer().is_json() {
        client.printer().line(format!("已提交 {action}：{task_id}"));
    }
    let task = tasks::wait(client, &task_id, timeout)?;
    tasks::report_final(client, &task)?;
    tasks::ensure_succeeded(task)
}

fn response_task_id(response: &Value) -> Option<String> {
    for key in ["task_id", "task", "id"] {
        match response.get(key) {
            Some(Value::String(text)) if !text.trim().is_empty() => {
                return Some(text.trim().to_owned());
            }
            Some(Value::Object(map)) => {
                if let Some(text) = map.get("id").and_then(Value::as_str) {
                    if !text.trim().is_empty() {
                        return Some(text.trim().to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// 把 `in_use_by` / 成员设备列表里的对象压成字符串：字符串原样，对象取常见字段。
fn string_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<Vec<Value>>::deserialize(deserializer)?;
    Ok(value
        .unwrap_or_default()
        .into_iter()
        .filter_map(|item| match item {
            Value::String(text) => Some(text),
            Value::Object(map) => ["stable_id", "path", "id", "name"]
                .iter()
                .find_map(|key| map.get(*key).and_then(Value::as_str))
                .map(str::to_owned),
            _ => None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> PlanSpec {
        PlanSpec {
            name: "data".to_owned(),
            filesystem: "btrfs".to_owned(),
            devices: vec!["ata-Samsung_SSD_860".to_owned()],
            mount_path: "/mnt/data".to_owned(),
            data_profile: Some("single".to_owned()),
            metadata_profile: None,
        }
    }

    const DEVICE_JSON: &str = r#"{
        "id":"disk-1","name":"sda","path":"/dev/disk/by-id/ata-demo",
        "model":"Demo SSD","serial":"SN123","vendor":"Demo",
        "size_bytes":512110190592,"kind":"disk","transport":"sata",
        "stable_id":"/dev/disk/by-id/ata-demo","stable_id_kind":"by-id",
        "smart":{"health":"PASSED","temperature_celsius":41,"power_on_hours":1200,"message":null},
        "system_disk":false,"locked":true,"lock_reason":"可能包含系统数据",
        "mounted":false,"filesystem":null,"in_use_by":null
    }"#;

    const POOL_JSON: &str = r#"{
        "id":"11111111-2222-3333-4444-555555555555","name":"data",
        "filesystem":"btrfs","mount_path":"/mnt/data","size_bytes":1024,
        "used_bytes":512,"status":"mounted","data_profile":"raid1",
        "metadata_profile":"raid1","devices":["/dev/disk/by-id/ata-demo"],
        "missing_devices":[],"mounted":true
    }"#;

    #[test]
    fn plan_request_body_and_path_match_the_contract() {
        let value = serde_json::to_value(spec()).expect("json");
        assert_eq!(value["name"], "data");
        assert_eq!(value["filesystem"], "btrfs");
        assert_eq!(value["devices"], json!(["ata-Samsung_SSD_860"]));
        assert_eq!(value["mount_path"], "/mnt/data");
        assert_eq!(value["data_profile"], "single");
        // 可选字段缺失时不发送。
        assert!(value.get("metadata_profile").is_none());

        assert_eq!(
            api_path("/storage/pools/plan"),
            "/api/v1/storage/pools/plan"
        );
        assert_eq!(
            api_path("/storage/pools"),
            "/api/v1/storage/pools",
            "create 提交路径"
        );
    }

    #[test]
    fn create_request_carries_plan_ticket_and_digest() {
        let body = CreateRequest {
            spec: &spec(),
            ticket: SecretString::new("ticket-abc"),
            operation_digest: "server-digest".to_owned(),
        };
        let value = serde_json::to_value(&body).expect("json");
        assert_eq!(value["name"], "data");
        assert_eq!(value["filesystem"], "btrfs");
        assert_eq!(value["mount_path"], "/mnt/data");
        assert_eq!(value["ticket"], "ticket-abc");
        assert_eq!(value["operation_digest"], "server-digest");
        assert!(!format!("{body:?}").contains("ticket-abc"));
    }

    #[test]
    fn pool_and_device_paths_are_encoded() {
        assert_eq!(
            pool_path("11111111-2222-3333-4444-555555555555", "/mount").expect("path"),
            "/api/v1/storage/pools/11111111-2222-3333-4444-555555555555/mount"
        );
        // 稳定标识里的 `/` 必须整体编码，不能变成多级路径。
        assert_eq!(
            device_path("/dev/disk/by-id/ata-demo", "/wipe").expect("path"),
            "/api/v1/storage/devices/%2Fdev%2Fdisk%2Fby-id%2Fata-demo/wipe"
        );
    }

    #[test]
    fn blockers_map_to_conflict_exit_code() {
        let response: PlanResponse = serde_json::from_str(
            r#"{"plan":{"steps":["mkfs"]},"target":"pool:data","operation_digest":"d",
                "warnings":["RAID 不是备份"],"blockers":["设备已被挂载"]}"#,
        )
        .expect("plan");
        let error = ensure_unblocked(&response).expect_err("blocked");
        assert_eq!(error.exit_code(), crate::error::EXIT_CONFLICT);
        assert!(error.to_string().contains("设备已被挂载"));

        let ok: PlanResponse =
            serde_json::from_str(r#"{"plan":[],"blockers":[],"warnings":[]}"#).expect("plan");
        assert!(ensure_unblocked(&ok).is_ok());
    }

    #[test]
    fn plan_response_json_shape_keeps_contract_keys() {
        let response: PlanResponse = serde_json::from_str(
            r#"{"plan":{"steps":[{"title":"扫描设备"}]},"target":"/dev/disk/by-id/ata-demo",
                "operation_digest":"abc","warnings":[],"blockers":[]}"#,
        )
        .expect("plan");
        let value = serde_json::to_value(&response).expect("json");
        for key in ["plan", "target", "operation_digest", "warnings", "blockers"] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["operation_digest"], "abc");
        // 原样保留后端给出的结构，不做改写。
        assert_eq!(value["plan"]["steps"][0]["title"], "扫描设备");
    }

    #[test]
    fn devices_parse_contract_fields_and_json_shape() {
        let value: Value =
            serde_json::from_str(&format!(r#"{{"items":[{DEVICE_JSON}]}}"#)).expect("json");
        let devices: Vec<Device> =
            list_from_value("storage devices", value, &["items", "devices"]).expect("list");
        assert_eq!(devices.len(), 1);
        let device = &devices[0];
        assert_eq!(device.stable_id, "/dev/disk/by-id/ata-demo");
        assert_eq!(device.smart.health.as_deref(), Some("PASSED"));
        assert_eq!(device.smart.temperature_celsius, Some(41));
        assert!(device.locked);
        assert_eq!(device.lock_reason.as_deref(), Some("可能包含系统数据"));
        assert_eq!(device.label(), "/dev/disk/by-id/ata-demo");

        let value = serde_json::to_value(device).expect("json");
        for key in [
            "id",
            "path",
            "name",
            "model",
            "serial",
            "vendor",
            "size_bytes",
            "kind",
            "transport",
            "stable_id",
            "stable_id_kind",
            "smart",
            "system_disk",
            "locked",
            "lock_reason",
            "mounted",
            "filesystem",
            "in_use_by",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
    }

    #[test]
    fn tolerates_legacy_device_fields() {
        let device: Device = serde_json::from_str(
            r#"{"path":"/dev/disk/by-id/x","size":100,"protected":true,"state":"ok"}"#,
        )
        .expect("device");
        assert_eq!(device.size_bytes, 100);
        assert!(device.system_disk);
        assert!(device.smart.health.is_none());
    }

    #[test]
    fn pool_parses_new_and_aliased_fields() {
        let pool: Pool = serde_json::from_str(POOL_JSON).expect("pool");
        assert_eq!(pool.filesystem.as_deref(), Some("btrfs"));
        assert_eq!(pool.mount_path.as_deref(), Some("/mnt/data"));
        assert_eq!(pool.data_profile.as_deref(), Some("raid1"));
        assert_eq!(pool.devices.len(), 1);

        let pool: Pool = serde_json::from_str(
            r#"{"id":"p","fs_type":"ext4","mount_point":"/mnt/x","size":100,"used":10}"#,
        )
        .expect("aliases");
        assert_eq!(pool.filesystem.as_deref(), Some("ext4"));
        assert_eq!(pool.mount_path.as_deref(), Some("/mnt/x"));
        assert_eq!(pool.size_bytes, 100);

        // 成员设备是对象时取稳定标识，不让列表整体解析失败。
        let pool: Pool = serde_json::from_str(
            r#"{"id":"p","devices":[{"stable_id":"/dev/disk/by-id/a","id":"x"}]}"#,
        )
        .expect("objects");
        assert_eq!(pool.devices, vec!["/dev/disk/by-id/a".to_owned()]);

        let value = serde_json::to_value(&pool).expect("json");
        for key in ["id", "name", "filesystem", "mount_path", "devices"] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
    }

    #[test]
    fn stable_ids_reject_unstable_kernel_names() {
        assert!(validate_stable_id("/dev/disk/by-id/ata-Samsung_SSD_860").is_ok());
        assert!(validate_stable_id("/dev/disk/by-partuuid/0123abcd-01").is_ok());
        for bad in ["/dev/sda", "/dev/vdb", "/dev/nvme0n1", ""] {
            let error = validate_stable_id(bad).expect_err("must reject");
            assert_eq!(error.exit_code(), crate::error::EXIT_USAGE);
        }
        let error = validate_stable_id("/dev/sda").expect_err("reject");
        assert!(error.to_string().contains("/dev/disk/by-id/"), "{error}");
    }

    #[test]
    fn spec_validation_covers_filesystem_and_mount_rules() {
        assert!(validate_spec(&spec()).is_ok());

        let mut ext4_multi = spec();
        ext4_multi.filesystem = "ext4".to_owned();
        ext4_multi.devices = vec![
            "/dev/disk/by-id/a".to_owned(),
            "/dev/disk/by-id/b".to_owned(),
        ];
        assert!(validate_spec(&ext4_multi).is_err());

        let mut bad_mount = spec();
        bad_mount.mount_path = "mnt/data".to_owned();
        assert!(validate_spec(&bad_mount).is_err());
        bad_mount.mount_path = "/mnt/../etc".to_owned();
        assert!(validate_spec(&bad_mount).is_err());

        let mut no_device = spec();
        no_device.devices.clear();
        assert!(validate_spec(&no_device).is_err());

        let mut bad_name = spec();
        bad_name.name = "  ".to_owned();
        assert!(validate_spec(&bad_name).is_err());
    }

    #[test]
    fn destroy_confirmation_must_match_pool_name() {
        let pool: Pool = serde_json::from_str(POOL_JSON).expect("pool");
        assert!(verify_destroy_confirm(&pool, "data").is_ok());
        let error = verify_destroy_confirm(&pool, "data2").expect_err("mismatch");
        assert_eq!(error.exit_code(), crate::error::EXIT_USAGE);
        assert!(error.to_string().contains("不一致"));

        let unnamed = Pool::default();
        assert!(verify_destroy_confirm(&unnamed, "").is_err());
    }

    #[test]
    fn full_zero_requires_matching_confirm() {
        assert!(verify_wipe_confirm("signatures", "/dev/disk/by-id/a", None).is_ok());
        assert!(
            verify_wipe_confirm("signatures", "/dev/disk/by-id/a", Some("/dev/disk/by-id/a"))
                .is_ok()
        );
        assert!(verify_wipe_confirm("full-zero", "/dev/disk/by-id/a", None).is_err());
        assert!(verify_wipe_confirm("full-zero", "/dev/disk/by-id/a", Some("/dev/x")).is_err());
        assert!(
            verify_wipe_confirm("full-zero", "/dev/disk/by-id/a", Some("/dev/disk/by-id/a"))
                .is_ok()
        );
    }

    #[test]
    fn plan_file_accepts_aliases_and_rejects_incomplete_documents() {
        let spec = parse_plan_spec(
            r#"{"name":"data","fs":"ext4","device":["/dev/disk/by-id/a"],
                "mount":"/mnt/data","extra":"ignored"}"#,
        )
        .expect("plan file");
        assert_eq!(spec.filesystem, "ext4");
        assert_eq!(spec.mount_path, "/mnt/data");
        assert_eq!(spec.devices, vec!["/dev/disk/by-id/a".to_owned()]);

        let wrapped = parse_plan_spec(
            r#"{"request":{"name":"d","filesystem":"btrfs","devices":["/dev/disk/by-id/a"],"mount_path":"/mnt/d"}}"#,
        )
        .expect("wrapped");
        assert_eq!(wrapped.name, "d");

        assert!(parse_plan_spec("[]").is_err());
        assert!(parse_plan_spec("not json").is_err());
        assert!(parse_plan_spec(r#"{"name":"d"}"#).is_err());
    }

    #[test]
    fn create_args_reject_mixed_plan_file_and_flags() {
        let args = CreateArgs {
            plan_file: Some("/tmp/plan.json".to_owned()),
            name: Some("data".to_owned()),
            fs: None,
            device: Vec::new(),
            mount: None,
            data_profile: None,
            metadata_profile: None,
            user: None,
            yes: true,
            wait: false,
            timeout: 300,
        };
        assert!(args.spec().is_err());

        let missing = CreateArgs {
            plan_file: None,
            name: Some("data".to_owned()),
            fs: None,
            device: Vec::new(),
            mount: None,
            data_profile: None,
            metadata_profile: None,
            user: None,
            yes: true,
            wait: false,
            timeout: 300,
        };
        assert!(missing.spec().is_err());
    }

    #[test]
    fn task_id_extraction_accepts_contract_shapes() {
        assert_eq!(
            response_task_id(&json!({"task_id": "t1"})).as_deref(),
            Some("t1")
        );
        assert_eq!(
            response_task_id(&json!({"task": "t2"})).as_deref(),
            Some("t2")
        );
        assert_eq!(
            response_task_id(&json!({"task": {"id": "t3"}})).as_deref(),
            Some("t3")
        );
        assert_eq!(response_task_id(&json!({"ok": true})), None);
        assert_eq!(response_task_id(&json!({"task_id": "  "})), None);
    }

    #[test]
    fn plan_text_lists_steps_warnings_and_blockers() {
        let response: PlanResponse = serde_json::from_str(
            r#"{"plan":{"steps":["wipefs","mkfs.btrfs"]},"target":"pool:data",
                "operation_digest":"d","warnings":["RAID 不是备份"],
                "blockers":[{"message":"设备已挂载"}]}"#,
        )
        .expect("plan");
        let lines = plan_lines(&spec(), &response);
        let text = lines.join("\n");
        assert!(text.contains("1. wipefs"), "{text}");
        assert!(text.contains("2. mkfs.btrfs"), "{text}");
        assert!(text.contains("警告"), "{text}");
        assert!(text.contains("RAID 不是备份"), "{text}");
        assert!(text.contains("阻塞项"), "{text}");
        assert!(text.contains("设备已挂载"), "{text}");
        assert!(text.contains("pool:data"), "{text}");
    }

    #[test]
    fn create_actions_have_expected_paths_and_names() {
        assert_eq!(CreateAction::Create.submit_path(), "/api/v1/storage/pools");
        assert_eq!(
            CreateAction::Import.submit_path(),
            "/api/v1/storage/pools/import"
        );
        assert_eq!(CreateAction::Create.action(), "storage.pool.create");
        assert_eq!(CreateAction::Import.action(), "storage.pool.import");
        assert_eq!(
            CreateAction::Import.operation(),
            OperationKind::StoragePoolCreate
        );
    }

    #[test]
    fn pool_action_endpoints_and_operations_are_stable() {
        assert_eq!(PoolAction::Mount.suffix(), "/mount");
        assert_eq!(PoolAction::Unmount.suffix(), "/unmount");
        assert_eq!(PoolAction::Scrub.suffix(), "/scrub");
        assert_eq!(PoolAction::Mount.operation(), OperationKind::Mount);
        assert_eq!(PoolAction::Unmount.operation(), OperationKind::Unmount);
        assert_eq!(
            PoolAction::Scrub.operation(),
            OperationKind::FilesystemCheck
        );
        assert_eq!(PoolAction::Scrub.action(), "storage.filesystem.check");
    }
}
