//! CLI 错误模型与退出码映射。
//!
//! 退出码是对脚本稳定的契约（见 `ovocli --help` 的 EXIT CODES 段）：
//! 0 成功、1 一般错误、2 参数错误、3 网络不可达、4 未认证、5 无权限、
//! 6 资源不存在、7 冲突、8 服务端错误、9 需要重新认证。
//!
//! 错误信息里**绝不**包含密码或 Cookie。

use ovonas_common::error::{Problem, codes};

pub const EXIT_ERROR: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_NETWORK: i32 = 3;
pub const EXIT_UNAUTHENTICATED: i32 = 4;
pub const EXIT_FORBIDDEN: i32 = 5;
pub const EXIT_NOT_FOUND: i32 = 6;
pub const EXIT_CONFLICT: i32 = 7;
pub const EXIT_SERVER: i32 = 8;
pub const EXIT_REAUTH_REQUIRED: i32 = 9;

/// CLI 错误。
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("无法连接 {server}：{detail}")]
    Network { server: String, detail: String },

    #[error("请求超时：{0}")]
    Timeout(String),

    #[error("HTTP {status}")]
    Http {
        status: u16,
        problem: Option<Problem>,
        body: String,
    },

    #[error("响应不符合预期：{0}")]
    Protocol(String),

    #[error("{0}")]
    Config(String),

    #[error("输入失败：{0}")]
    Prompt(String),

    /// 需要先登录（或会话已过期）的本地前置检查。
    #[error("未认证：{0}")]
    Unauthenticated(String),

    /// `doctor` 自检发现失败项；报告已经打印，这里只负责退出码。
    #[error("自检未通过：{0}")]
    SelfCheck(String),

    /// 计划存在阻塞项 / 目标状态冲突（退出码 7）。
    #[error("操作被拒绝：{0}")]
    Conflict(String),

    /// 任务到达非 `succeeded` 的终态；退出码按任务错误码映射。
    #[error("任务 {id} 未成功（{status}）：{message}")]
    TaskFailed {
        id: String,
        status: String,
        code: Option<String>,
        message: String,
    },
}

impl CliError {
    /// 进程退出码。
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Network { .. } | Self::Timeout(_) => EXIT_NETWORK,
            Self::Http {
                status, problem, ..
            } => exit_code_for_http(*status, problem.as_ref()),
            Self::Protocol(_) | Self::SelfCheck(_) => EXIT_ERROR,
            Self::Config(_) => EXIT_USAGE,
            Self::Prompt(_) => EXIT_ERROR,
            Self::Unauthenticated(_) => EXIT_UNAUTHENTICATED,
            Self::Conflict(_) => EXIT_CONFLICT,
            Self::TaskFailed { code, .. } => exit_code_for_task(code.as_deref()),
        }
    }

    /// 服务端是否只是“没有这个 API”（通常意味着 Core 版本较旧或接口尚未实现）。
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Http { status: 404, .. })
    }

    /// 面向终端的一行描述。
    #[must_use]
    pub fn render(&self) -> String {
        let mut text = match self {
            Self::Http {
                problem: Some(problem),
                ..
            } => {
                let mut text = format!("[{}] {}", problem.code, problem.message);
                if let Some(detail) = &problem.detail {
                    text.push('：');
                    text.push_str(detail);
                }
                if let Some(trace) = &problem.trace_id {
                    text.push_str(&format!("（trace {trace}）"));
                }
                text
            }
            Self::Http { status, body, .. } => {
                format!("HTTP {status}：{}", truncate_body(body))
            }
            other => other.to_string(),
        };
        if self.is_not_found() {
            text.push_str(
                "\n提示：后端未实现该接口（计划中的 API，或当前 Core 版本不含它）；\
                 请确认服务端版本，CLI 不会伪造结果。",
            );
        }
        text
    }
}

/// 任务错误码 → 退出码；未知/缺失错误码按一般错误处理。
#[must_use]
pub fn exit_code_for_task(code: Option<&str>) -> i32 {
    match code {
        Some(code) if code == codes::CONFLICT => EXIT_CONFLICT,
        Some(code) if code == codes::NOT_FOUND || code == codes::TASK_NOT_FOUND => EXIT_NOT_FOUND,
        Some(code)
            if code == codes::FORBIDDEN
                || code == codes::STORAGE_DEVICE_PROTECTED
                || code == codes::LOCKED =>
        {
            EXIT_FORBIDDEN
        }
        Some(code) if code == codes::REAUTH_REQUIRED => EXIT_REAUTH_REQUIRED,
        Some(code) if code == codes::VALIDATION => EXIT_USAGE,
        _ => EXIT_ERROR,
    }
}

/// HTTP 状态码 → 退出码；`auth.reauth_required` 优先级最高。
#[must_use]
pub fn exit_code_for_http(status: u16, problem: Option<&Problem>) -> i32 {
    if problem.is_some_and(|problem| problem.code == codes::REAUTH_REQUIRED) {
        return EXIT_REAUTH_REQUIRED;
    }
    match status {
        401 => EXIT_UNAUTHENTICATED,
        403 => EXIT_FORBIDDEN,
        404 => EXIT_NOT_FOUND,
        409 => EXIT_CONFLICT,
        400..=499 => EXIT_ERROR,
        500..=599 => EXIT_SERVER,
        _ => EXIT_ERROR,
    }
}

fn truncate_body(body: &str) -> String {
    let compact: String = body
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(400)
        .collect();
    if compact.trim().is_empty() {
        "（空响应）".to_owned()
    } else {
        compact.trim().to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_problem(code: &str) -> Problem {
        Problem::new(code, "需要重新认证")
    }

    #[test]
    fn http_status_maps_to_stable_exit_codes() {
        assert_eq!(exit_code_for_http(200, None), EXIT_ERROR);
        assert_eq!(exit_code_for_http(401, None), EXIT_UNAUTHENTICATED);
        assert_eq!(exit_code_for_http(403, None), EXIT_FORBIDDEN);
        assert_eq!(exit_code_for_http(404, None), EXIT_NOT_FOUND);
        assert_eq!(exit_code_for_http(409, None), EXIT_CONFLICT);
        assert_eq!(exit_code_for_http(422, None), EXIT_ERROR);
        assert_eq!(exit_code_for_http(500, None), EXIT_SERVER);
        assert_eq!(exit_code_for_http(503, None), EXIT_SERVER);
    }

    #[test]
    fn reauth_problem_overrides_status() {
        let problem = sample_problem(codes::REAUTH_REQUIRED);
        assert_eq!(
            exit_code_for_http(403, Some(&problem)),
            EXIT_REAUTH_REQUIRED
        );
        // 其他错误码不覆盖状态码。
        let problem = sample_problem(codes::FORBIDDEN);
        assert_eq!(exit_code_for_http(403, Some(&problem)), EXIT_FORBIDDEN);
    }

    #[test]
    fn network_and_config_errors_have_distinct_codes() {
        let error = CliError::Network {
            server: "https://127.0.0.1:8443".to_owned(),
            detail: "connection refused".to_owned(),
        };
        assert_eq!(error.exit_code(), EXIT_NETWORK);
        assert!(error.render().contains("connection refused"));

        let error = CliError::Config("--server 不合法".to_owned());
        assert_eq!(error.exit_code(), EXIT_USAGE);

        let error = CliError::Timeout("30s".to_owned());
        assert_eq!(error.exit_code(), EXIT_NETWORK);
    }

    #[test]
    fn problem_rendering_includes_code_and_trace() {
        let problem = Problem::new(codes::STORAGE_DEVICE_PROTECTED, "设备受保护")
            .with_detail("主系统磁盘")
            .with_trace("abc123");
        let error = CliError::Http {
            status: 403,
            problem: Some(problem),
            body: String::new(),
        };
        let rendered = error.render();
        assert!(rendered.contains(codes::STORAGE_DEVICE_PROTECTED));
        assert!(rendered.contains("主系统磁盘"));
        assert!(rendered.contains("abc123"));
        assert_eq!(error.exit_code(), EXIT_FORBIDDEN);
    }

    #[test]
    fn not_found_rendering_explains_unimplemented_api() {
        let error = CliError::Http {
            status: 404,
            problem: Some(Problem::new(codes::NOT_FOUND, "未知 API 路径")),
            body: String::new(),
        };
        assert!(error.is_not_found());
        let rendered = error.render();
        assert!(rendered.contains("后端未实现"), "{rendered}");
        assert_eq!(error.exit_code(), EXIT_NOT_FOUND);

        let error = CliError::Http {
            status: 500,
            problem: None,
            body: "boom".to_owned(),
        };
        assert!(!error.is_not_found());
        assert!(!error.render().contains("后端未实现"));
    }

    #[test]
    fn conflict_and_task_failures_have_stable_codes() {
        assert_eq!(
            CliError::Conflict("计划存在阻塞项".to_owned()).exit_code(),
            EXIT_CONFLICT
        );

        let failed = CliError::TaskFailed {
            id: "t1".to_owned(),
            status: "failed".to_owned(),
            code: Some(codes::STORAGE_DEVICE_PROTECTED.to_owned()),
            message: "设备受保护".to_owned(),
        };
        assert_eq!(failed.exit_code(), EXIT_FORBIDDEN);
        assert!(failed.render().contains("设备受保护"));

        let cancelled = CliError::TaskFailed {
            id: "t2".to_owned(),
            status: "cancelled".to_owned(),
            code: None,
            message: "已取消".to_owned(),
        };
        assert_eq!(cancelled.exit_code(), EXIT_ERROR);
    }

    #[test]
    fn task_error_codes_map_to_exit_codes() {
        assert_eq!(exit_code_for_task(None), EXIT_ERROR);
        assert_eq!(exit_code_for_task(Some(codes::CONFLICT)), EXIT_CONFLICT);
        assert_eq!(exit_code_for_task(Some(codes::NOT_FOUND)), EXIT_NOT_FOUND);
        assert_eq!(
            exit_code_for_task(Some(codes::TASK_NOT_FOUND)),
            EXIT_NOT_FOUND
        );
        assert_eq!(exit_code_for_task(Some(codes::FORBIDDEN)), EXIT_FORBIDDEN);
        assert_eq!(
            exit_code_for_task(Some(codes::STORAGE_DEVICE_PROTECTED)),
            EXIT_FORBIDDEN
        );
        assert_eq!(
            exit_code_for_task(Some(codes::REAUTH_REQUIRED)),
            EXIT_REAUTH_REQUIRED
        );
        assert_eq!(exit_code_for_task(Some(codes::VALIDATION)), EXIT_USAGE);
        assert_eq!(exit_code_for_task(Some("unknown.code")), EXIT_ERROR);
    }

    #[test]
    fn unauthenticated_and_self_check_have_stable_codes() {
        assert_eq!(
            CliError::Unauthenticated("请先登录".to_owned()).exit_code(),
            EXIT_UNAUTHENTICATED
        );
        assert_eq!(
            CliError::SelfCheck("1 项失败".to_owned()).exit_code(),
            EXIT_ERROR
        );
    }

    #[test]
    fn plain_body_is_truncated_and_never_multiline() {
        let body = format!("{}\n{}", "x".repeat(500), "y".repeat(500));
        let error = CliError::Http {
            status: 500,
            problem: None,
            body,
        };
        let rendered = error.render();
        assert!(!rendered.contains('\n'));
        assert!(rendered.chars().count() < 600);
    }
}
