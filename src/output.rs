//! 输出格式：人类可读文本或 `--json` 机器可读输出。
//!
//! 约定：JSON 模式下**只输出一个 JSON 文档**到 stdout，日志/提示走 stderr，
//! 方便脚本 `ovocli --json ... | jq`。

use serde::Serialize;

use crate::error::CliError;

/// 输出器。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Printer {
    json: bool,
}

impl Printer {
    #[must_use]
    pub fn new(json: bool) -> Self {
        Self { json }
    }

    #[must_use]
    pub fn is_json(self) -> bool {
        self.json
    }

    /// JSON 模式下打印一个文档；文本模式下不做任何事（由调用方打印人类可读内容）。
    pub fn emit<T: Serialize>(self, value: &T) -> Result<(), CliError> {
        if !self.json {
            return Ok(());
        }
        let text = serde_json::to_string_pretty(value)
            .map_err(|error| CliError::Protocol(format!("无法序列化输出：{error}")))?;
        println!("{text}");
        Ok(())
    }

    /// 打印一行文本（JSON 模式下丢弃，避免污染机器可读输出）。
    pub fn line(self, text: impl AsRef<str>) {
        if !self.json {
            println!("{}", text.as_ref());
        }
    }

    /// 打印 `标签：值`。
    pub fn field(self, label: &str, value: impl std::fmt::Display) {
        if !self.json {
            println!("{label}：{value}");
        }
    }

    /// 给用户的提示，始终写 stderr（不影响 JSON 输出）。
    pub fn hint(text: impl AsRef<str>) {
        eprintln!("{}", text.as_ref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_mode_flag_is_preserved() {
        assert!(Printer::new(true).is_json());
        assert!(!Printer::new(false).is_json());
    }

    #[test]
    fn emit_is_noop_in_text_mode() {
        #[derive(Serialize)]
        struct Demo {
            value: u8,
        }
        assert!(Printer::new(false).emit(&Demo { value: 1 }).is_ok());
        assert!(Printer::new(true).emit(&Demo { value: 1 }).is_ok());
    }
}
