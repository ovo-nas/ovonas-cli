//! `ovocli`：ovoNAS 统一命令行入口。
//!
//! 只通过 Core HTTP API 访问业务（§9 / §2.7），不得绕过 Core / Helper 的安全规则。
//! 高危操作由 `reauth` 每次提示 sudo 密码；本程序不保存任何长期凭据。

mod client;
mod commands;
mod error;
mod output;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use client::{Client, ClientOptions};
use error::CliError;
use output::Printer;

/// ovoNAS 统一 CLI。
#[derive(Debug, Parser)]
#[command(
    name = "ovocli",
    version,
    about = "ovoNAS 统一 CLI（只通过 Core API 访问业务）",
    long_about = None,
    after_help = "EXIT CODES:\n  0 成功  1 一般错误  2 参数错误  3 网络不可达\n  \
                  4 未认证  5 无权限  6 资源不存在  7 冲突  8 服务端错误  9 需要重新认证"
)]
struct Cli {
    /// Core 服务地址（默认本机 HTTPS）。
    #[arg(
        long,
        global = true,
        default_value = "https://127.0.0.1:8443",
        value_name = "URL"
    )]
    server: String,

    /// 允许自签证书（关闭证书校验，仅开发环境）。
    #[arg(long, global = true)]
    insecure: bool,

    /// 机器可读输出（JSON）。
    #[arg(long, global = true)]
    json: bool,

    /// 可选会话 Cookie 文件；默认不保存（仅开发用途）。
    #[arg(long, global = true, value_name = "PATH")]
    cookie_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// 查询 Core 健康状态（无需认证）。
    Status,
    /// 查询系统信息。
    System,
    /// 列出任务，或查看单个任务。
    Tasks {
        /// 任务 ID；省略则列出全部任务。
        id: Option<String>,
    },
    /// 为一次高危操作重新认证（每次调用都提示 sudo 密码）。
    Reauth {
        /// 操作类型，例如 storage.pool.create。
        op: String,
        /// 目标稳定标识，例如 /dev/disk/by-id/ata-...。
        target: String,
        /// 宿主机管理员用户名；默认取 $SUDO_USER / $USER。
        #[arg(long, value_name = "NAME")]
        user: Option<String>,
    },
    /// 登录并建立会话（默认不保存 Cookie）。
    Login {
        /// 用户名；省略则交互输入。
        #[arg(long, value_name = "NAME")]
        username: Option<String>,
    },
}

fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => {}
        Err(error) => {
            eprintln!("{}", error.render());
            std::process::exit(error.exit_code());
        }
    }
}

fn run(cli: Cli) -> Result<(), CliError> {
    let printer = Printer::new(cli.json);
    let options = ClientOptions {
        server: cli.server,
        insecure: cli.insecure,
        cookie_file: cli.cookie_file,
    };
    let mut client = Client::new(options, printer)?;
    match cli.command {
        Command::Status => commands::status::run(&mut client),
        Command::System => commands::system::run(&mut client),
        Command::Tasks { id } => commands::tasks::run(&mut client, id),
        Command::Reauth { op, target, user } => {
            commands::reauth::run(&mut client, &op, &target, user)
        }
        Command::Login { username } => commands::login::run(&mut client, username),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(args)
    }

    #[test]
    fn defaults_are_local_https_and_text_output() {
        let cli = parse(&["ovocli", "status"]).expect("parse");
        assert_eq!(cli.server, "https://127.0.0.1:8443");
        assert!(!cli.insecure);
        assert!(!cli.json);
        assert!(cli.cookie_file.is_none());
        assert!(matches!(cli.command, Command::Status));
    }

    #[test]
    fn global_flags_can_precede_or_follow_subcommand() {
        let cli = parse(&[
            "ovocli",
            "--json",
            "--insecure",
            "--server",
            "https://nas.local:8443",
            "tasks",
            "abc",
        ])
        .expect("parse");
        assert!(cli.json);
        assert!(cli.insecure);
        assert_eq!(cli.server, "https://nas.local:8443");
        match cli.command {
            Command::Tasks { id } => assert_eq!(id.as_deref(), Some("abc")),
            other => panic!("unexpected: {other:?}"),
        }

        let cli = parse(&["ovocli", "tasks", "--json"]).expect("parse");
        assert!(cli.json);
        assert!(matches!(cli.command, Command::Tasks { id: None }));
    }

    #[test]
    fn reauth_and_login_arguments_are_parsed() {
        let cli = parse(&[
            "ovocli",
            "reauth",
            "storage.pool.create",
            "/dev/disk/by-id/ata-demo",
            "--user",
            "alice",
        ])
        .expect("parse");
        match cli.command {
            Command::Reauth { op, target, user } => {
                assert_eq!(op, "storage.pool.create");
                assert_eq!(target, "/dev/disk/by-id/ata-demo");
                assert_eq!(user.as_deref(), Some("alice"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let cli = parse(&["ovocli", "login", "--username", "alice"]).expect("parse");
        match cli.command {
            Command::Login { username } => assert_eq!(username.as_deref(), Some("alice")),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn missing_subcommand_is_a_usage_error() {
        let error = parse(&["ovocli"]).expect_err("must fail");
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn unknown_subcommand_is_a_usage_error() {
        let error = parse(&["ovocli", "frobnicate"]).expect_err("must fail");
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn reauth_requires_op_and_target() {
        assert!(parse(&["ovocli", "reauth", "storage.pool.create"]).is_err());
    }
}
