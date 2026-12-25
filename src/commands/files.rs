//! `ovocli files ...`：经 Core 的文件浏览与传输（§21.2：用户文件访问一律经 Helper）。
//!
//! 计划中的 Core API（后端未实现时 404，CLI 明确提示）：
//! - `GET    /api/v1/storage/pools/{uuid}/files?path=...`              列目录
//! - `POST   /api/v1/storage/pools/{uuid}/dirs`                        创建目录，体 `{"path":...}`
//! - `DELETE /api/v1/storage/pools/{uuid}/files?path=...`              删除（进回收站）
//! - `GET    /api/v1/storage/pools/{uuid}/files/content?path=...`      下载
//! - `PUT    /api/v1/storage/pools/{uuid}/files?path=...`              上传（`application/octet-stream`）
//!
//! 普通删除进入回收站，不需要二次认证；`purge` 永久删除仍必须完成一次
//! `reauth` 并把一次性票据随请求发送。

use std::fs::File;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use ovonas_common::rpc::OperationKind;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::client::{Client, pool_path, with_query};
use crate::commands::MutationOutcome;
use crate::commands::reauth;
use crate::error::CliError;
use crate::output::format_bytes;

/// `files` 子命令。
#[derive(Debug, Subcommand)]
pub enum FilesCommand {
    /// 列出池内目录。
    Ls {
        /// 存储池 UUID。
        pool: String,
        /// 池内逻辑路径。
        path: String,
    },
    /// 创建目录。
    Mkdir {
        /// 存储池 UUID。
        pool: String,
        /// 池内逻辑路径。
        path: String,
    },
    /// 删除文件或目录到回收站（不需要二次认证）。
    Rm {
        /// 存储池 UUID。
        pool: String,
        /// 池内逻辑路径。
        path: String,
    },
    /// 永久删除文件或目录（高危：先 sudo 二次认证）。
    Purge {
        /// 存储池 UUID。
        pool: String,
        /// 池内逻辑路径。
        path: String,
        /// 宿主机管理员用户名；默认取 $SUDO_USER / $USER。
        #[arg(long, value_name = "NAME")]
        user: Option<String>,
    },
    /// 下载文件。
    Download {
        /// 存储池 UUID。
        pool: String,
        /// 池内逻辑路径。
        path: String,
        /// 本地目标文件；已存在时报错，不覆盖。
        #[arg(short = 'o', long = "output", value_name = "FILE")]
        output: PathBuf,
    },
    /// 上传文件（已存在时由 Core 决定是否拒绝）。
    Upload {
        /// 存储池 UUID。
        pool: String,
        /// 池内逻辑路径。
        path: String,
        /// 本地源文件。
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        file: PathBuf,
    },
}

pub fn run(client: &mut Client, command: FilesCommand) -> Result<(), CliError> {
    match command {
        FilesCommand::Ls { pool, path } => list(client, &pool, &path),
        FilesCommand::Mkdir { pool, path } => mkdir(client, &pool, &path),
        FilesCommand::Rm { pool, path } => remove(client, &pool, &path),
        FilesCommand::Purge { pool, path, user } => purge(client, &pool, &path, user.as_deref()),
        FilesCommand::Download { pool, path, output } => download(client, &pool, &path, &output),
        FilesCommand::Upload { pool, path, file } => upload(client, &pool, &path, &file),
    }
}

/// 目录条目。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Entry {
    #[serde(default)]
    pub name: String,
    /// `file` / `dir` / `symlink`；缺失时按 `-` 展示。
    #[serde(default, alias = "type")]
    pub kind: Option<String>,
    #[serde(default, alias = "size")]
    pub size_bytes: u64,
    #[serde(default, alias = "mtime")]
    pub modified_at: Option<String>,
    #[serde(default)]
    pub etag: Option<String>,
}

impl Entry {
    fn is_dir(&self) -> bool {
        self.kind.as_deref().is_some_and(|kind| {
            kind.eq_ignore_ascii_case("dir") || kind.eq_ignore_ascii_case("directory")
        })
    }
}

/// 下载结果（JSON 输出）。
#[derive(Debug, Clone, Serialize)]
pub struct DownloadOutcome {
    pub pool: String,
    pub path: String,
    pub output: String,
    pub bytes: u64,
}

fn list(client: &mut Client, pool: &str, path: &str) -> Result<(), CliError> {
    let url = with_query(&pool_path(pool, "/files")?, &[("path", path)]);
    let value = client.get_value(&url)?;
    let entries: Vec<Entry> =
        super::list_from_value("files ls", value, &["entries", "items", "files"])?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&entries);
    }
    if entries.is_empty() {
        printer.line("目录为空。");
        return Ok(());
    }
    for entry in &entries {
        let suffix = if entry.is_dir() { "/" } else { "" };
        let mut line = format!(
            "{:<10} {:>10}  {}{suffix}",
            entry.kind.as_deref().unwrap_or("-"),
            if entry.is_dir() {
                "-".to_owned()
            } else {
                format_bytes(entry.size_bytes)
            },
            entry.name,
        );
        if let Some(modified) = &entry.modified_at {
            line.push_str(&format!("  {modified}"));
        }
        printer.line(line);
    }
    Ok(())
}

fn mkdir(client: &mut Client, pool: &str, path: &str) -> Result<(), CliError> {
    client.ensure_csrf()?;
    let response = client.post_value(&pool_path(pool, "/dirs")?, &json!({ "path": path }))?;
    emit_mutation(client, "files.mkdir", format!("{pool}:{path}"), response)
}

fn remove(client: &mut Client, pool: &str, path: &str) -> Result<(), CliError> {
    client.ensure_csrf()?;
    let path = path.trim_start_matches('/');
    let url = with_query(&pool_path(pool, "/files")?, &[("path", path)]);
    let response = client.delete_value(&url)?;
    emit_mutation(client, "file.trash", format!("{pool}:{path}"), response)
}

fn purge(client: &mut Client, pool: &str, path: &str, user: Option<&str>) -> Result<(), CliError> {
    // Core/Helper 使用相对路径；统一去掉首尾 /，保证票据摘要一致。
    let path = path.trim_matches('/');
    let target = format!("{pool}:{path}");
    let plan = json!({ "pool": pool, "path": path });
    client.ensure_csrf()?;
    let grant = reauth::authorize(client, OperationKind::FilePurge, &target, &plan, user)?;
    if !client.has_ticket() {
        return Err(CliError::Protocol(
            "未获得一次性授权票据，已中止永久删除".to_owned(),
        ));
    }
    let url = with_query(&pool_path(pool, "/files/purge")?, &[("path", path)]);
    let response = client.delete_value(&url)?;
    emit_mutation_with_grant(client, "file.purge", target, response, &grant)
}

fn download(client: &mut Client, pool: &str, path: &str, output: &Path) -> Result<(), CliError> {
    let url = with_query(&pool_path(pool, "/files/content")?, &[("path", path)]);
    let report = client.download(&url, output)?;
    let outcome = DownloadOutcome {
        pool: pool.to_owned(),
        path: path.to_owned(),
        output: report.destination.display().to_string(),
        bytes: report.bytes,
    };
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&outcome);
    }
    printer.line(format!(
        "已下载 {path} → {}（{}）",
        outcome.output,
        format_bytes(outcome.bytes)
    ));
    Ok(())
}

fn upload(client: &mut Client, pool: &str, path: &str, file: &Path) -> Result<(), CliError> {
    let metadata = std::fs::metadata(file).map_err(|error| {
        CliError::Config(format!("无法读取上传文件 {}：{error}", file.display()))
    })?;
    if !metadata.is_file() {
        return Err(CliError::Config(format!(
            "上传源不是普通文件：{}",
            file.display()
        )));
    }
    let handle = File::open(file).map_err(|error| {
        CliError::Config(format!("无法打开上传文件 {}：{error}", file.display()))
    })?;
    client.ensure_csrf()?;
    let url = with_query(&pool_path(pool, "/files")?, &[("path", path)]);
    let response = client.put_file_value(&url, handle, metadata.len())?;
    emit_mutation(client, "files.upload", format!("{pool}:{path}"), response)
}

fn emit_mutation(
    client: &Client,
    action: &str,
    target: String,
    response: Value,
) -> Result<(), CliError> {
    let outcome = MutationOutcome::new(action, target, response);
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&outcome);
    }
    match outcome.task_id() {
        Some(task) => printer.line(format!("已提交 {}：{task}", outcome.action)),
        None => printer.line(format!("已完成 {}：{}", outcome.action, outcome.target)),
    }
    Ok(())
}

fn emit_mutation_with_grant(
    client: &Client,
    action: &str,
    target: String,
    response: Value,
    grant: &reauth::Grant,
) -> Result<(), CliError> {
    let outcome = MutationOutcome::new(action, target, response);
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&outcome);
    }
    match outcome.task_id() {
        Some(task) => printer.line(format!("已提交 {}：{task}", outcome.action)),
        None => printer.line(format!("已完成 {}：{}", outcome.action, outcome.target)),
    }
    if let Some(expires_at) = &grant.expires_at {
        crate::output::Printer::hint(format!(
            "本次二次认证有效期至 {expires_at}，票据已随请求使用，不保存。"
        ));
    } else {
        crate::output::Printer::hint("本次二次认证票据已随请求使用，不保存。");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_entry_list_variants() {
        let value: Value = serde_json::from_str(
            r#"{"entries":[{"name":"docs","kind":"dir"},{"name":"a.txt","kind":"file","size_bytes":3}]}"#,
        )
        .expect("json");
        let entries: Vec<Entry> =
            super::super::list_from_value("files ls", value, &["entries", "items", "files"])
                .expect("list");
        assert!(entries[0].is_dir());
        assert_eq!(entries[1].size_bytes, 3);

        let value: Value = serde_json::from_str(r#"[{"name":"x","type":"file"}]"#).expect("json");
        let entries: Vec<Entry> =
            super::super::list_from_value("files ls", value, &["entries"]).expect("list");
        assert_eq!(entries[0].kind.as_deref(), Some("file"));
    }

    #[test]
    fn json_shapes_are_stable() {
        let entry = Entry {
            name: "a.txt".to_owned(),
            kind: Some("file".to_owned()),
            size_bytes: 3,
            modified_at: None,
            etag: None,
        };
        let value = serde_json::to_value(&entry).expect("json");
        assert_eq!(value["name"], "a.txt");
        assert_eq!(value["kind"], "file");
        assert_eq!(value["size_bytes"], 3);

        let outcome = DownloadOutcome {
            pool: "p".to_owned(),
            path: "/a".to_owned(),
            output: "/tmp/a".to_owned(),
            bytes: 3,
        };
        let value = serde_json::to_value(&outcome).expect("json");
        for key in ["pool", "path", "output", "bytes"] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
    }

    #[test]
    fn upload_rejects_missing_file_before_any_request() {
        let mut client = Client::new(
            crate::client::ClientOptions {
                server: "https://127.0.0.1:8443".to_owned(),
                insecure: false,
                cookie_file: None,
            },
            crate::output::Printer::new(true),
        )
        .expect("client");
        let error = upload(
            &mut client,
            "11111111-2222-3333-4444-555555555555",
            "/x",
            &PathBuf::from("/nonexistent/ovocli-upload"),
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("无法读取上传文件"));
        assert_eq!(error.exit_code(), crate::error::EXIT_USAGE);
    }
}
