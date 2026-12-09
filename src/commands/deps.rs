//! `ovocli deps`：依赖检查结果（`GET /api/v1/dependencies`）。
//!
//! 只展示检测结果与发行版安装命令，**不自动安装**任何软件包（§10）。
//! 后端未实现时 404 会明确提示。

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::{Client, api_path};
use crate::error::CliError;

/// 依赖项视图。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Dependency {
    #[serde(default, alias = "id")]
    pub name: String,
    /// `required` / `optional` / `recommended` / `conflict`。
    #[serde(default, alias = "kind")]
    pub level: Option<String>,
    /// `ok` / `missing` / `outdated` / `unknown`。
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub features: Vec<String>,
    /// 发行版对应的安装命令（仅展示，不执行）。
    #[serde(default, alias = "install_hint")]
    pub install: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
}

impl Dependency {
    fn is_missing(&self) -> bool {
        self.status
            .as_deref()
            .is_some_and(|status| status.eq_ignore_ascii_case("missing"))
    }
}

pub fn run(client: &mut Client) -> Result<(), CliError> {
    let value: Value = client.get_value(&api_path("/dependencies"))?;
    let dependencies: Vec<Dependency> =
        super::list_from_value("dependencies", value, &["dependencies", "items", "checks"])?;
    let printer = client.printer();
    if printer.is_json() {
        return printer.emit(&dependencies);
    }
    if dependencies.is_empty() {
        printer.line("没有依赖检查结果。");
        return Ok(());
    }
    let missing = dependencies.iter().filter(|dep| dep.is_missing()).count();
    for dep in &dependencies {
        let mut line = format!(
            "{:<24} {:<12} {:<10} {:<10}",
            dep.name,
            dep.level.as_deref().unwrap_or("-"),
            dep.status.as_deref().unwrap_or("-"),
            dep.version.as_deref().unwrap_or("-"),
        );
        if !dep.features.is_empty() {
            line.push_str(&format!(" 影响：{}", dep.features.join(", ")));
        }
        printer.line(line);
        if dep.is_missing() {
            if let Some(install) = &dep.install {
                printer.line(format!("    安装：{install}"));
            }
            if let Some(detail) = &dep.detail {
                printer.line(format!("    {detail}"));
            }
        }
    }
    if missing > 0 {
        crate::output::Printer::hint(format!(
            "有 {missing} 个依赖缺失；ovoNAS 不会自动安装软件包，请按上面的命令手动安装。"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEP_JSON: &str = r#"{
        "name":"btrfs-progs","level":"required","status":"missing",
        "version":null,"features":["storage.btrfs"],
        "install":"pacman -S btrfs-progs","detail":"Btrfs 功能已禁用"
    }"#;

    #[test]
    fn parses_dependency_lists() {
        let value: Value =
            serde_json::from_str(&format!(r#"{{"dependencies":[{DEP_JSON}]}}"#)).expect("json");
        let deps: Vec<Dependency> = super::super::list_from_value(
            "dependencies",
            value,
            &["dependencies", "items", "checks"],
        )
        .expect("list");
        assert_eq!(deps[0].name, "btrfs-progs");
        assert!(deps[0].is_missing());
        assert_eq!(deps[0].features, vec!["storage.btrfs"]);

        let value: Value = serde_json::from_str(&format!("[{DEP_JSON}]")).expect("json");
        let deps: Vec<Dependency> =
            super::super::list_from_value("dependencies", value, &["dependencies"]).expect("list");
        assert_eq!(deps[0].install.as_deref(), Some("pacman -S btrfs-progs"));
    }

    #[test]
    fn json_shape_is_stable() {
        let dep: Dependency = serde_json::from_str(DEP_JSON).expect("dep");
        let value = serde_json::to_value(&dep).expect("json");
        for key in [
            "name", "level", "status", "version", "features", "install", "detail",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["status"], "missing");
    }

    #[test]
    fn aliases_are_accepted() {
        let dep: Dependency = serde_json::from_str(
            r#"{"id":"docker","kind":"optional","install_hint":"apt install docker.io"}"#,
        )
        .expect("dep");
        assert_eq!(dep.name, "docker");
        assert_eq!(dep.level.as_deref(), Some("optional"));
        assert_eq!(dep.install.as_deref(), Some("apt install docker.io"));
    }
}
