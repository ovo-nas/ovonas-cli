//! `ovocli deps`：依赖检查结果（`GET /api/v1/dependencies`）。
//!
//! 字段与 Core `DependencyItemView` 对齐：`capability` / `program` / `class` /
//! `present` / `version` / `path` / `note`，顶层可带 `install_command`。
//! 只展示检测结果与发行版安装命令，**不自动安装**任何软件包（§10）。

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::{Client, api_path};
use crate::error::CliError;

/// 依赖项视图。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Dependency {
    #[serde(default, alias = "program", alias = "id")]
    pub name: String,
    /// `required` / `optional` / `recommended` / `conflict`。
    #[serde(default, alias = "class", alias = "kind")]
    pub level: Option<String>,
    #[serde(default)]
    pub present: bool,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub capability: Option<String>,
}

impl Dependency {
    fn is_missing(&self) -> bool {
        !self.present
    }
}

pub fn run(client: &mut Client) -> Result<(), CliError> {
    let value: Value = client.get_value(&api_path("/dependencies"))?;
    let install_command = value
        .get("install_command")
        .and_then(Value::as_str)
        .map(str::to_owned);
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
            "{:<24} {:<12} {:<10} {:<12}",
            dep.name,
            dep.level.as_deref().unwrap_or("-"),
            if dep.present { "ok" } else { "missing" },
            dep.version.as_deref().unwrap_or("-"),
        );
        if let Some(capability) = &dep.capability {
            line.push_str(&format!(" ({capability})"));
        }
        printer.line(line);
        if dep.is_missing() {
            if let Some(note) = &dep.note {
                printer.line(format!("    {note}"));
            }
        } else if let Some(path) = &dep.path {
            printer.line(format!("    {path}"));
        }
    }
    if missing > 0 {
        if let Some(command) = &install_command {
            printer.line(format!("安装提示：{command}"));
        }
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
        "capability":"storage.btrfs","program":"mkfs.btrfs","class":"required",
        "present":false,"version":null,"path":null,"note":"Btrfs 功能已禁用"
    }"#;

    #[test]
    fn parses_dependency_lists() {
        let value: Value = serde_json::from_str(&format!(
            r#"{{"items":[{DEP_JSON}],"install_command":"sudo apt install -y btrfs-progs"}}"#
        ))
        .expect("json");
        let deps: Vec<Dependency> = super::super::list_from_value(
            "dependencies",
            value,
            &["dependencies", "items", "checks"],
        )
        .expect("list");
        assert_eq!(deps[0].name, "mkfs.btrfs");
        assert!(deps[0].is_missing());
        assert_eq!(deps[0].capability.as_deref(), Some("storage.btrfs"));

        let value: Value = serde_json::from_str(&format!("[{DEP_JSON}]")).expect("json");
        let deps: Vec<Dependency> =
            super::super::list_from_value("dependencies", value, &["dependencies"]).expect("list");
        assert_eq!(deps[0].level.as_deref(), Some("required"));
    }

    #[test]
    fn json_shape_is_stable() {
        let dep: Dependency = serde_json::from_str(DEP_JSON).expect("dep");
        let value = serde_json::to_value(&dep).expect("json");
        for key in [
            "name",
            "level",
            "present",
            "version",
            "path",
            "note",
            "capability",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["present"], false);
    }

    #[test]
    fn aliases_are_accepted() {
        let dep: Dependency = serde_json::from_str(
            r#"{"program":"podman","class":"optional","present":true,"version":"5.0"}"#,
        )
        .expect("dep");
        assert_eq!(dep.name, "podman");
        assert_eq!(dep.level.as_deref(), Some("optional"));
        assert!(dep.present);
    }
}
