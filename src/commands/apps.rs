//! `ovocli apps ...`：应用列表、搜索与生命周期操作。
//!
//! 计划中的 Core API（后端未实现时 404，CLI 明确提示）：
//! - `GET  /api/v1/apps`
//! - `GET  /api/v1/apps/search?q=...`
//! - `POST /api/v1/apps/{id}/install`
//! - `POST /api/v1/apps/{id}/remove`
//! - `POST /api/v1/apps/{id}/update`
//!
//! 安装、更新、卸载都属于高危操作（§21.1），三者都先 `reauth`，再把一次性票据
//! 随请求发送；CLI 不缓存任何长期凭据。

use clap::Subcommand;
use ovonas_common::app::{app_action_target, app_deploy_plan, app_uninstall_plan};
use ovonas_common::rpc::OperationKind;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::client::{Client, api_path, app_path};
use crate::commands::{MutationOutcome, emit_mutation, reauth};
use crate::error::CliError;

/// `apps` 子命令。
#[derive(Debug, Subcommand)]
pub enum AppsCommand {
    /// 列出可用/已安装应用。
    List,
    /// 搜索应用。
    Search {
        /// 搜索关键词。
        query: String,
    },
    /// 安装应用（高危：先 sudo 二次认证）。
    Install {
        /// 应用 ID。
        id: String,
        /// 已弃用（保留兼容）：Core 固定校验当前会话用户。
        #[arg(long, value_name = "NAME")]
        user: Option<String>,
    },
    /// 卸载应用（高危：先 sudo 二次认证）。
    Remove {
        /// 应用 ID。
        id: String,
        /// 已弃用（保留兼容）：Core 固定校验当前会话用户。
        #[arg(long, value_name = "NAME")]
        user: Option<String>,
    },
    /// 更新应用（高危：先 sudo 二次认证）。
    Update {
        /// 应用 ID。
        id: String,
        /// 已弃用（保留兼容）：Core 固定校验当前会话用户。
        #[arg(long, value_name = "NAME")]
        user: Option<String>,
    },
}

pub fn run(client: &mut Client, command: AppsCommand) -> Result<(), CliError> {
    match command {
        AppsCommand::List => list(client),
        AppsCommand::Search { query } => search(client, &query),
        AppsCommand::Install { id, user } => mutate(client, Action::Install, &id, user.as_deref()),
        AppsCommand::Remove { id, user } => mutate(client, Action::Remove, &id, user.as_deref()),
        AppsCommand::Update { id, user } => mutate(client, Action::Update, &id, user.as_deref()),
    }
}

/// 应用视图。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct App {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub installed: bool,
    #[serde(default)]
    pub update_available: bool,
}

impl App {
    fn label(&self) -> &str {
        if self.id.is_empty() {
            &self.name
        } else {
            &self.id
        }
    }
}

fn list(client: &mut Client) -> Result<(), CliError> {
    let value = client.get_value(&api_path("/apps"))?;
    print_apps(client, value, "apps list")
}

fn search(client: &mut Client, query: &str) -> Result<(), CliError> {
    let keyword = query.trim().to_lowercase();
    if keyword.is_empty() {
        return Err(CliError::Config("搜索关键词不能为空".to_owned()));
    }
    let value = client.get_value(&api_path("/apps"))?;
    let apps: Vec<App> = super::list_from_value("apps list", value, &["apps", "items"])?;
    let filtered: Vec<App> = apps
        .into_iter()
        .filter(|app| {
            [
                &app.id,
                &app.name,
                app.description.as_deref().unwrap_or(""),
                app.category.as_deref().unwrap_or(""),
            ]
            .iter()
            .any(|field| field.to_lowercase().contains(&keyword))
        })
        .collect();
    print_app_list(client, &filtered)
}

fn print_apps(client: &mut Client, value: Value, what: &str) -> Result<(), CliError> {
    let apps: Vec<App> = super::list_from_value(what, value, &["apps", "items"])?;
    print_app_list(client, &apps)
}

fn print_app_list(client: &mut Client, apps: &[App]) -> Result<(), CliError> {
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&apps);
    }
    if apps.is_empty() {
        printer.line("没有匹配的应用。");
        return Ok(());
    }
    for app in apps {
        let mut line = format!(
            "{:<28} {:<12} {:<10}",
            app.label(),
            app.version.as_deref().unwrap_or("-"),
            app.status.as_deref().unwrap_or(if app.installed {
                "installed"
            } else {
                "available"
            }),
        );
        if app.update_available {
            line.push_str("  [有更新]");
        }
        printer.line(line);
        if let Some(description) = &app.description {
            printer.line(format!("    {description}"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum Action {
    Install,
    Remove,
    Update,
}

impl Action {
    fn operation(self) -> OperationKind {
        match self {
            Self::Install => OperationKind::AppInstall,
            Self::Remove => OperationKind::AppUninstall,
            Self::Update => OperationKind::AppUpdate,
        }
    }

    fn endpoint(self) -> &'static str {
        match self {
            Self::Install => "/install",
            Self::Remove => "/uninstall",
            Self::Update => "/update",
        }
    }

    fn action_name(self) -> &'static str {
        match self {
            Self::Install => "app.install",
            Self::Remove => "app.uninstall",
            Self::Update => "app.update",
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
struct AppDetail {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    commit: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    compose_sha256: Option<String>,
}

fn mutate(
    client: &mut Client,
    action: Action,
    id: &str,
    user: Option<&str>,
) -> Result<(), CliError> {
    let app_id = id.trim();
    if app_id.is_empty() {
        return Err(CliError::Config("应用 ID 不能为空".to_owned()));
    }
    // 先读取当前 Catalog 详情，票据摘要必须绑定真实 Compose 内容哈希。
    let detail_value = client.get_value(&app_path(app_id, "")?)?;
    let detail: AppDetail = serde_json::from_value(detail_value)
        .map_err(|error| CliError::Protocol(format!("应用详情响应不符合预期：{error}")))?;
    let target = app_action_target(app_id);
    let plan = match action {
        Action::Install | Action::Update => {
            let compose_sha256 = detail.compose_sha256.clone().ok_or_else(|| {
                CliError::Protocol("应用详情缺少 compose_sha256，无法部署".to_owned())
            })?;
            let action_name = if matches!(action, Action::Install) {
                "install"
            } else {
                "update"
            };
            app_deploy_plan(
                action_name,
                app_id,
                detail.version.as_deref(),
                detail.repository.as_deref(),
                detail.commit.as_deref(),
                &compose_sha256,
            )
        }
        Action::Remove => {
            let project = detail.project.clone().ok_or_else(|| {
                CliError::Protocol("应用详情缺少固定 Compose 项目名，无法卸载".to_owned())
            })?;
            app_uninstall_plan(app_id, &project)
        }
    };
    // 先补齐 CSRF，避免票据被消耗在 `/auth/session` 这个前置 GET 上。
    client.ensure_csrf()?;
    let grant = reauth::authorize(client, action.operation(), &target, &plan, user)?;
    if !client.has_ticket() {
        return Err(CliError::Protocol(
            "未获得一次性授权票据，已中止应用操作".to_owned(),
        ));
    }
    let response = client.post_value(&app_path(app_id, action.endpoint())?, &json!({}))?;
    let outcome = MutationOutcome::new(action.action_name(), target, response);
    emit_mutation(client, &outcome)?;
    if !client.printer().is_json() {
        match &grant.expires_at {
            Some(expires_at) => crate::output::Printer::hint(format!(
                "本次二次认证有效期至 {expires_at}，票据已随请求使用，不保存。"
            )),
            None => crate::output::Printer::hint("本次二次认证票据已随请求使用，不保存。"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP_JSON: &str = r#"{
        "id":"jellyfin","name":"Jellyfin","version":"10.9.0",
        "status":"installed","description":"媒体服务器","category":"media",
        "installed":true,"update_available":false
    }"#;

    #[test]
    fn parses_wrapped_and_bare_app_lists() {
        let value: Value =
            serde_json::from_str(&format!(r#"{{"apps":[{APP_JSON}]}}"#)).expect("json");
        let apps: Vec<App> =
            super::super::list_from_value("apps list", value, &["apps", "items"]).expect("list");
        assert_eq!(apps[0].label(), "jellyfin");
        assert!(apps[0].installed);

        let value: Value = serde_json::from_str(&format!("[{APP_JSON}]")).expect("json");
        let apps: Vec<App> =
            super::super::list_from_value("apps list", value, &["apps"]).expect("list");
        assert_eq!(apps[0].version.as_deref(), Some("10.9.0"));
    }

    #[test]
    fn tolerates_missing_fields() {
        let app: App = serde_json::from_str(r#"{"id":"x"}"#).expect("app");
        assert!(!app.installed);
        assert!(app.description.is_none());
        assert_eq!(app.label(), "x");
    }

    #[test]
    fn json_shape_is_stable() {
        let app: App = serde_json::from_str(APP_JSON).expect("app");
        let value = serde_json::to_value(&app).expect("json");
        for key in [
            "id",
            "name",
            "version",
            "status",
            "description",
            "category",
            "installed",
            "update_available",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["id"], "jellyfin");
    }

    #[test]
    fn action_mapping_is_stable() {
        assert_eq!(Action::Install.operation(), OperationKind::AppInstall);
        assert_eq!(Action::Remove.operation(), OperationKind::AppUninstall);
        assert_eq!(Action::Update.operation(), OperationKind::AppUpdate);
        assert_eq!(Action::Install.endpoint(), "/install");
        assert_eq!(Action::Remove.endpoint(), "/uninstall");
        assert_eq!(Action::Remove.action_name(), "app.uninstall");
    }
}
