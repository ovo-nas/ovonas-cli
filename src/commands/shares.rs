//! `ovocli shares ...`：文件共享四协议开关（SMB / WebDAV / FTP / NFS）。
//!
//! 只通过 Core 的 `/api/v1/shares` 访问；协议启用后自动暴露在线存储池。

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
    /// 列出 4 个文件共享协议及其开关状态。
    List,
    /// 启用协议（NFS 可通过 --nfs-clients 同时设置客户端列表）。
    Enable {
        #[arg(value_enum)]
        protocol: Protocol,
        /// NFS 客户端列表（空格分隔 IP/CIDR；禁止 *）。
        #[arg(long)]
        nfs_clients: Option<String>,
    },
    /// 停用协议。
    Disable {
        #[arg(value_enum)]
        protocol: Protocol,
    },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct Endpoint {
    url: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct ProtocolView {
    protocol: String,
    enabled: bool,
    scheme: String,
    #[serde(default)]
    nfs_clients: Option<String>,
    #[serde(default)]
    pools: Vec<Endpoint>,
}

pub fn run(client: &mut Client, command: SharesCommand) -> Result<(), CliError> {
    match command {
        SharesCommand::List => list(client),
        SharesCommand::Enable {
            protocol,
            nfs_clients,
        } => {
            let mut body = json!({ "enabled": true });
            if let Some(clients) = nfs_clients {
                body["nfs_clients"] = json!(clients);
            }
            update(client, protocol, body)
        }
        SharesCommand::Disable { protocol } => {
            update(client, protocol, json!({ "enabled": false }))
        }
    }
}

fn list(client: &mut Client) -> Result<(), CliError> {
    let value = client.get_value(&api_path("/shares"))?;
    let items: Vec<ProtocolView> = list_from_value("shares list", value, &["items"])?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&items);
    }
    if items.is_empty() {
        printer.line("没有协议开关数据。");
        return Ok(());
    }
    for item in items {
        let state = if item.enabled { "启用" } else { "停用" };
        let mut line = format!("{:<7} {:<4} {:<4}", item.protocol, state, item.scheme);
        if let Some(clients) = &item.nfs_clients
            && !clients.is_empty()
        {
            line.push_str(&format!(" clients={clients}"));
        }
        if !item.pools.is_empty() {
            let urls: Vec<&str> = item.pools.iter().map(|pool| pool.url.as_str()).collect();
            line.push_str(&format!(" {}", urls.join(" ")));
        }
        printer.line(line);
    }
    Ok(())
}

fn update(
    client: &mut Client,
    protocol: Protocol,
    body: serde_json::Value,
) -> Result<(), CliError> {
    client.ensure_csrf()?;
    client.patch_value(&api_path(&format!("/shares/{}", protocol.as_str())), &body)?;
    let state = if body["enabled"].as_bool() == Some(true) {
        "已启用"
    } else {
        "已停用"
    };
    client
        .printer()
        .line(format!("{} 协议{state}", protocol.as_str()));
    Ok(())
}
