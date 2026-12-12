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
use commands::apps::AppsCommand;
use commands::files::FilesCommand;
use commands::shares::SharesCommand;
use commands::storage::StorageCommand;
use commands::tasks::TasksCommand;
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
    /// 列出任务、查看任务详情，或等待任务到达终态。
    #[command(args_conflicts_with_subcommands = true)]
    Tasks {
        #[command(subcommand)]
        command: Option<TasksCommand>,
        /// 任务 ID；省略则列出全部任务。
        id: Option<String>,
    },
    /// 为一次高危操作重新认证（每次调用都提示 sudo 密码）。
    Reauth {
        /// 操作类型，例如 storage.pool.create。
        op: String,
        /// 目标稳定标识，例如 /dev/disk/by-id/ata-...。
        target: String,
        /// 操作计划（JSON 对象）；用于计算 operation_digest，默认 `{}`。
        #[arg(long, value_name = "JSON")]
        plan: Option<String>,
        /// 宿主机管理员用户名；默认取 $SUDO_USER / $USER。
        #[arg(long, value_name = "NAME")]
        user: Option<String>,
    },
    /// 登录并建立会话（默认不保存 Cookie）。
    Login {
        /// 用户名；省略则交互输入。
        #[arg(long, visible_alias = "username", value_name = "NAME")]
        user: Option<String>,
    },
    /// 存储设备与存储池（只读视图 + 高危变更操作）。
    Storage {
        #[command(subcommand)]
        command: StorageCommand,
    },
    /// 池内文件浏览与传输。
    Files {
        #[command(subcommand)]
        command: FilesCommand,
    },
    /// SMB / WebDAV / FTP 共享定义。
    Shares {
        #[command(subcommand)]
        command: SharesCommand,
    },
    /// 应用列表、搜索、安装、卸载与更新。
    Apps {
        #[command(subcommand)]
        command: AppsCommand,
    },
    /// 查看 Core 管理的系统服务。
    Services,
    /// 查看 ovoNAS 用户。
    Users,
    /// 查看审计事件。
    Audit {
        /// 返回条数（1..=500）。
        #[arg(long, default_value_t = 100, value_name = "N")]
        limit: u32,
    },
    /// 依赖检查结果（只展示，不自动安装）。
    Deps,
    /// 本地自检：Core 可达性、版本、Helper、配置路径。
    Doctor,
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
        Command::Tasks { command, id } => commands::tasks::run(&mut client, command, id),
        Command::Reauth {
            op,
            target,
            plan,
            user,
        } => commands::reauth::run(&mut client, &op, &target, plan.as_deref(), user),
        Command::Login { user } => commands::login::run(&mut client, user),
        Command::Storage { command } => commands::storage::run(&mut client, command),
        Command::Files { command } => commands::files::run(&mut client, command),
        Command::Shares { command } => commands::shares::run(&mut client, command),
        Command::Apps { command } => commands::apps::run(&mut client, command),
        Command::Services => commands::services::run(&mut client),
        Command::Users => commands::users::run(&mut client),
        Command::Audit { limit } => commands::audit::run(&mut client, limit),
        Command::Deps => commands::deps::run(&mut client),
        Command::Doctor => commands::doctor::run(&mut client),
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
            Command::Tasks { id, command } => {
                assert_eq!(id.as_deref(), Some("abc"));
                assert!(command.is_none());
            }
            other => panic!("unexpected: {other:?}"),
        }

        let cli = parse(&["ovocli", "tasks", "--json"]).expect("parse");
        assert!(cli.json);
        assert!(matches!(
            cli.command,
            Command::Tasks {
                id: None,
                command: None
            }
        ));
    }

    #[test]
    fn tasks_subcommands_are_parsed() {
        let cli = parse(&["ovocli", "tasks", "wait", "t1", "--timeout", "5"]).expect("parse");
        match cli.command {
            Command::Tasks {
                command: Some(TasksCommand::Wait { id, timeout }),
                ..
            } => {
                assert_eq!(id, "t1");
                assert_eq!(timeout, 5);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let cli = parse(&["ovocli", "tasks", "list"]).expect("parse");
        assert!(matches!(
            cli.command,
            Command::Tasks {
                command: Some(TasksCommand::List),
                ..
            }
        ));

        let cli = parse(&["ovocli", "tasks", "show", "t2"]).expect("parse");
        assert!(matches!(
            cli.command,
            Command::Tasks {
                command: Some(TasksCommand::Show { .. }),
                ..
            }
        ));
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
            Command::Reauth {
                op,
                target,
                plan,
                user,
            } => {
                assert_eq!(op, "storage.pool.create");
                assert_eq!(target, "/dev/disk/by-id/ata-demo");
                assert!(plan.is_none());
                assert_eq!(user.as_deref(), Some("alice"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let cli = parse(&["ovocli", "login", "--user", "alice"]).expect("parse");
        match cli.command {
            Command::Login { user } => assert_eq!(user.as_deref(), Some("alice")),
            other => panic!("unexpected: {other:?}"),
        }

        // 兼容旧拼写。
        let cli = parse(&["ovocli", "login", "--username", "alice"]).expect("parse");
        match cli.command {
            Command::Login { user } => assert_eq!(user.as_deref(), Some("alice")),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn storage_and_files_subcommands_are_parsed() {
        let cli = parse(&["ovocli", "storage", "devices"]).expect("parse");
        assert!(matches!(
            cli.command,
            Command::Storage {
                command: StorageCommand::Devices
            }
        ));

        let cli = parse(&["ovocli", "storage", "pool", "p1"]).expect("parse");
        match cli.command {
            Command::Storage {
                command: StorageCommand::Pool { id },
            } => assert_eq!(id, "p1"),
            other => panic!("unexpected: {other:?}"),
        }

        let cli = parse(&[
            "ovocli",
            "storage",
            "plan",
            "--name",
            "data",
            "--fs",
            "btrfs",
            "--device",
            "/dev/disk/by-id/ata-a",
            "--device",
            "/dev/disk/by-id/ata-b",
            "--mount",
            "/mnt/data",
            "--data-profile",
            "raid1",
        ])
        .expect("parse");
        assert!(matches!(
            cli.command,
            Command::Storage {
                command: StorageCommand::Plan(_)
            }
        ));

        let cli = parse(&[
            "ovocli",
            "storage",
            "create",
            "--plan-file",
            "-",
            "--yes",
            "--wait",
        ])
        .expect("parse");
        assert!(matches!(
            cli.command,
            Command::Storage {
                command: StorageCommand::Create(_)
            }
        ));

        let cli =
            parse(&["ovocli", "storage", "destroy", "p1", "--confirm", "data"]).expect("parse");
        assert!(matches!(
            cli.command,
            Command::Storage {
                command: StorageCommand::Destroy(_)
            }
        ));

        for action in ["mount", "unmount", "scrub"] {
            let cli = parse(&["ovocli", "storage", action, "p1"]).expect("parse");
            assert!(matches!(cli.command, Command::Storage { .. }));
        }

        let cli = parse(&["ovocli", "storage", "forget", "p1"]).expect("parse");
        assert!(matches!(
            cli.command,
            Command::Storage {
                command: StorageCommand::Forget { .. }
            }
        ));

        let cli = parse(&[
            "ovocli",
            "storage",
            "wipe",
            "/dev/disk/by-id/ata-a",
            "--level",
            "full-zero",
            "--confirm",
            "/dev/disk/by-id/ata-a",
        ])
        .expect("parse");
        assert!(matches!(
            cli.command,
            Command::Storage {
                command: StorageCommand::Wipe(_)
            }
        ));

        let cli = parse(&[
            "ovocli",
            "files",
            "download",
            "p1",
            "/dir/a.txt",
            "-o",
            "/tmp/a.txt",
        ])
        .expect("parse");
        match cli.command {
            Command::Files {
                command: FilesCommand::Download { pool, path, output },
            } => {
                assert_eq!(pool, "p1");
                assert_eq!(path, "/dir/a.txt");
                assert_eq!(output, PathBuf::from("/tmp/a.txt"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let cli = parse(&["ovocli", "files", "upload", "p1", "/a", "-f", "/tmp/a"]).expect("parse");
        match cli.command {
            Command::Files {
                command: FilesCommand::Upload { file, .. },
            } => assert_eq!(file, PathBuf::from("/tmp/a")),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn apps_and_admin_subcommands_are_parsed() {
        let cli =
            parse(&["ovocli", "apps", "install", "jellyfin", "--user", "alice"]).expect("parse");
        match cli.command {
            Command::Apps {
                command: AppsCommand::Install { id, user },
            } => {
                assert_eq!(id, "jellyfin");
                assert_eq!(user.as_deref(), Some("alice"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let cli = parse(&["ovocli", "audit", "--limit", "10"]).expect("parse");
        match cli.command {
            Command::Audit { limit } => assert_eq!(limit, 10),
            other => panic!("unexpected: {other:?}"),
        }

        let cli = parse(&["ovocli", "doctor"]).expect("parse");
        assert!(matches!(cli.command, Command::Doctor));
        let cli = parse(&["ovocli", "deps"]).expect("parse");
        assert!(matches!(cli.command, Command::Deps));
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

    #[test]
    fn nested_subcommand_requires_an_action() {
        assert!(parse(&["ovocli", "storage"]).is_err());
        assert!(parse(&["ovocli", "files"]).is_err());
        assert!(parse(&["ovocli", "apps"]).is_err());
    }
}
