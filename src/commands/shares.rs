//! `ovocli shares ...`：SMB / WebDAV / FTP 共享定义（§6）。
//!
//! 只通过 Core 的 `/api/v1/shares` 访问；不直接改 Samba/服务配置。

use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::client::{Client, api_path};
use crate::commands::list_from_value;
use crate::error::CliError;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Protocol {
    Smb,
    Webdav,
    Ftp,
    Nfs,
}

impl Protocol {
    fn as_str(self) -> &'static str {
        match self {
            Self::Smb => "smb",
            Self::Webdav => "webdav",
            Self::Ftp => "ftp",
            Self::Nfs => "nfs",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum SharesCommand {
    /// 列出共享。
    List,
    /// 创建共享。
    Create {
        /// 共享名（2..=32 个字符）。
        name: String,
        #[arg(long, value_enum)]
        protocol: Protocol,
        /// 存储池 UUID。
        #[arg(long)]
        pool: String,
        /// 池内相对路径；省略表示池根。
        #[arg(long, default_value = "")]
        path: String,
        #[arg(long)]
        read_only: bool,
        #[arg(long)]
        guest_ok: bool,
        #[arg(long)]
        comment: Option<String>,
        /// NFS 客户端列表（仅 --protocol nfs 使用；必须显式填写 IP/CIDR）。
        #[arg(long)]
        nfs_clients: Option<String>,
    },
    /// 删除共享（只删配置，不碰文件）。
    Delete {
        /// 共享 id。
        id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Share {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub pool_id: String,
    pub path: String,
    pub read_only: bool,
    pub guest_ok: bool,
    pub enabled: bool,
    #[serde(default)]
    pub comment: Option<String>,
}

pub fn run(client: &mut Client, command: SharesCommand) -> Result<(), CliError> {
    match command {
        SharesCommand::List => list(client),
        SharesCommand::Create {
            name,
            protocol,
            pool,
            path,
            read_only,
            guest_ok,
            comment,
            nfs_clients,
        } => create(
            client,
            &name,
            protocol,
            &pool,
            &path,
            read_only,
            guest_ok,
            comment.as_deref(),
            nfs_clients.as_deref(),
        ),
        SharesCommand::Delete { id } => delete(client, &id),
    }
}

fn list(client: &mut Client) -> Result<(), CliError> {
    let value = client.get_value(&api_path("/shares"))?;
    let shares: Vec<Share> = list_from_value("shares list", value, &["items", "shares"])?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&shares);
    }
    if shares.is_empty() {
        printer.line("还没有共享。");
        return Ok(());
    }
    for share in shares {
        let mode = if share.read_only { "ro" } else { "rw" };
        let enabled = if share.enabled { "" } else { "（已停用）" };
        printer.line(format!(
            "{:<10} {:<6} {:<3} {}:{}{}",
            share.name, share.protocol, mode, share.pool_id, share.path, enabled
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn create(
    client: &mut Client,
    name: &str,
    protocol: Protocol,
    pool: &str,
    path: &str,
    read_only: bool,
    guest_ok: bool,
    comment: Option<&str>,
    nfs_clients: Option<&str>,
) -> Result<(), CliError> {
    let nfs_clients = match protocol {
        Protocol::Nfs => {
            let value = nfs_clients.map(str::trim).unwrap_or_default();
            if value.is_empty() || value == "*" {
                return Err(CliError::Config(
                    "NFS 共享必须通过 --nfs-clients 显式填写 IP/CIDR（禁止 *）".to_owned(),
                ));
            }
            Some(value)
        }
        _ => None,
    };
    client.ensure_csrf()?;
    let response = client.post_value(
        &api_path("/shares"),
        &json!({
            "name": name,
            "protocol": protocol.as_str(),
            "pool_id": pool,
            "path": path,
            "read_only": read_only,
            "guest_ok": guest_ok,
            "comment": comment,
            "nfs_clients": nfs_clients,
        }),
    )?;
    let share: Share = serde_json::from_value(response)
        .map_err(|error| CliError::Protocol(format!("共享创建响应不符合预期：{error}")))?;
    client
        .printer()
        .line(format!("已创建共享 {}（{}）", share.name, share.protocol));
    Ok(())
}

fn delete(client: &mut Client, id: &str) -> Result<(), CliError> {
    client.ensure_csrf()?;
    client.delete_value(&api_path(&format!("/shares/{id}")))?;
    client.printer().line(format!("已删除共享 {id}"));
    Ok(())
}
