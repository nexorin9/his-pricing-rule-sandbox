//! HTTP API 统一错误语义。
//!
//! ## 设计原则
//!
//! - **错误归一**：把 `VerifierError` / `StackError` / `InterpreterError` / `DbError` /
//!   `serde_json::Error` 等内部错误收口到 [`ApiError`] 的 7 个语义变体。
//! - **HTTP 状态码 + 错误码双轨**：响应 JSON 同时含 `error_code`（业务侧分类，便于客户端分桶）
//!   与 HTTP `StatusCode`（axum / 中间件路由）。错误码字符串与 `spec.md` 的闭维度对齐。
//! - **错误信息中文可读**：`Display` 实现里都带业务上下文（rule_id / version / insn_index 等），
//!   便于直接复制到工单 / 飞检材料。
//!
//! ## HTTP 状态码映射
//!
//! | 变体                | 状态码                  | 业务含义                          |
//! |---------------------|-------------------------|-----------------------------------|
//! | `BadRequest`        | 400 Bad Request         | 请求体格式非法（JSON / hex 解析失败） |
//! | `NotFound`          | 404 Not Found           | 规则 / 资源不存在                  |
//! | `InvalidRule`       | 422 Unprocessable Entity| 字节码层拒收（长度不对齐 / 未知 opcode） |
//! | `VerifierReject`    | 422 Unprocessable Entity| 装载期校验拒收（EXIT 收尾 / imm 越界 / 控制流） |
//! | `FieldNotAllowed`   | 422 Unprocessable Entity| 字段白名单未声明                  |
//! | `HelperTimeout`     | 504 Gateway Timeout     | helper 调度超时                   |
//! | `VersionConflict`   | 409 Conflict            | 状态机非法转换（已 Published / Retired 仍调 dryrun） |
//! | `Internal`          | 500 Internal Server Error| 数据库 / 解释器 / 其他未分类异常     |

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use thiserror::Error;

use crate::engine::interpreter::InterpreterError;
use crate::engine::stack::StackError;
use crate::engine::verifier::VerifierError;
use crate::store::db::DbError;

/// API 统一错误。`From` 实现把内部错误归一为业务侧分类。
#[derive(Debug, Error)]
pub enum ApiError {
    /// 请求体格式非法（JSON 反序列化失败、hex 解码失败、参数缺失）。
    #[error("请求格式非法：{0}")]
    BadRequest(String),

    /// 资源不存在（rule_id@version 未在 store 中）。
    #[error("资源不存在：{0}")]
    NotFound(String),

    /// 字节码层拒收（长度不对齐 / 未知 opcode / 立即数越界）。
    #[error("字节码非法：{0}")]
    InvalidRule(String),

    /// 装载期 verifier 拒收（EXIT 收尾 / 控制流 / 指令数上限）。
    #[error("verifier 拒收：{0}")]
    VerifierReject(String),

    /// 字段白名单未声明该字段 ID。
    #[error("字段访问越权：{0}")]
    FieldNotAllowed(String),

    /// helper 调度超时（task 20 实现后真正落地）。
    #[error("helper 超时：{0}")]
    HelperTimeout(String),

    /// 状态机非法转换（如已 Published 仍调 dryrun、Retired 直接复活）。
    #[error("状态冲突：{0}")]
    VersionConflict(String),

    /// 500 兜底：DB / 解释器 / 其他未分类异常。
    #[error("服务器内部异常：{0}")]
    Internal(String),
}

impl ApiError {
    /// HTTP 状态码。
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::InvalidRule(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::VerifierReject(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::FieldNotAllowed(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::HelperTimeout(_) => StatusCode::GATEWAY_TIMEOUT,
            Self::VersionConflict(_) => StatusCode::CONFLICT,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// 业务侧错误码（稳定字符串，便于客户端分桶）。
    ///
    /// 与 HTTP 状态码解耦：例如 422 可能有三种 error_code（invalid_rule /
    /// verifier_reject / field_not_allowed），客户端按 error_code 决定 UI 提示文案。
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "bad_request",
            Self::NotFound(_) => "not_found",
            Self::InvalidRule(_) => "invalid_rule",
            Self::VerifierReject(_) => "verifier_reject",
            Self::FieldNotAllowed(_) => "field_not_allowed",
            Self::HelperTimeout(_) => "helper_timeout",
            Self::VersionConflict(_) => "version_conflict",
            Self::Internal(_) => "internal_error",
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        // 业务侧响应体：error_code（分类）+ error（中文可读错误描述）
        // **不**返回内部错误结构（避免泄漏 schema / SQL 等实现细节）
        let body = Json(json!({
            "error_code": self.error_code(),
            "error": self.to_string(),
        }));
        (self.status_code(), body).into_response()
    }
}

// ---- From 实现：把内部错误归一为 ApiError ----

impl From<VerifierError> for ApiError {
    fn from(e: VerifierError) -> Self {
        match &e {
            VerifierError::FieldNotAllowed { .. } => Self::FieldNotAllowed(e.to_string()),
            // 其余 verifier 错误（未 EXIT / 长度不对齐 / imm 越界 / 指令超限 / 字节码层）
            // 归为 verifier_reject；进一步细分留给客户端按 error_code + Display 自行判断
            _ => Self::VerifierReject(e.to_string()),
        }
    }
}

impl From<StackError> for ApiError {
    fn from(e: StackError) -> Self {
        // 栈深 / 死循环 / 指令超限视为 verifier_reject（与 verifier.rs::check_prog_len 同源）
        Self::VerifierReject(format!("栈深校验拒收：{e}"))
    }
}

impl From<InterpreterError> for ApiError {
    fn from(e: InterpreterError) -> Self {
        // 解释器运行期错误归 500：通常意味着"verifier 已通过的字节码在执行期兜底拒收"，
        // 是规则装载流水线漏检 / helper 注册表不一致的硬错误，运维需介入。
        Self::Internal(format!("沙箱执行中止：{e}"))
    }
}

impl From<DbError> for ApiError {
    fn from(e: DbError) -> Self {
        // DB 错误默认归 500；不区分 DbError 内部变体（运维层排查时看 Display 即可）
        Self::Internal(format!("持久化层异常：{e}"))
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self {
        Self::BadRequest(format!("请求体 JSON 解析失败：{e}"))
    }
}

impl From<hex::FromHexError> for ApiError {
    fn from(e: hex::FromHexError) -> Self {
        Self::BadRequest(format!("source_hex 解码失败：{e}"))
    }
}

/// API 结果别名。统一返回 `Result<T, ApiError>`。
pub type ApiResult<T> = Result<T, ApiError>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::verifier::VerifierError;

    #[test]
    fn status_code_mapping_matches_spec() {
        assert_eq!(
            ApiError::BadRequest("x".into()).status_code(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            ApiError::NotFound("x".into()).status_code(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            ApiError::InvalidRule("x".into()).status_code(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            ApiError::VerifierReject("x".into()).status_code(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            ApiError::FieldNotAllowed("x".into()).status_code(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            ApiError::HelperTimeout("x".into()).status_code(),
            StatusCode::GATEWAY_TIMEOUT
        );
        assert_eq!(
            ApiError::VersionConflict("x".into()).status_code(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            ApiError::Internal("x".into()).status_code(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn error_code_is_stable_string() {
        assert_eq!(ApiError::BadRequest("x".into()).error_code(), "bad_request");
        assert_eq!(ApiError::NotFound("x".into()).error_code(), "not_found");
        assert_eq!(
            ApiError::InvalidRule("x".into()).error_code(),
            "invalid_rule"
        );
        assert_eq!(
            ApiError::VerifierReject("x".into()).error_code(),
            "verifier_reject"
        );
        assert_eq!(
            ApiError::FieldNotAllowed("x".into()).error_code(),
            "field_not_allowed"
        );
        assert_eq!(
            ApiError::HelperTimeout("x".into()).error_code(),
            "helper_timeout"
        );
        assert_eq!(
            ApiError::VersionConflict("x".into()).error_code(),
            "version_conflict"
        );
        assert_eq!(ApiError::Internal("x".into()).error_code(), "internal_error");
    }

    #[test]
    fn display_is_chinese_human_readable() {
        let e = ApiError::NotFound("rule 7@v3".into());
        let s = format!("{e}");
        assert!(s.contains("资源不存在"));
        assert!(s.contains("rule 7@v3"));
    }

    #[test]
    fn from_verifier_error_field_not_allowed_maps_to_field_not_allowed() {
        let v = VerifierError::FieldNotAllowed {
            insn_index: 0,
            opc: 0x20,
            field_id: 99,
            allowed: vec![2, 3, 4],
            hint: "hint".into(),
        };
        let e: ApiError = v.into();
        assert_eq!(e.error_code(), "field_not_allowed");
        assert_eq!(e.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
        let s = format!("{e}");
        assert!(s.contains("字段访问越权"));
        assert!(s.contains("99"));
    }

    #[test]
    fn from_verifier_error_other_variants_map_to_verifier_reject() {
        let v = VerifierError::MissingExit { last_opc: 0x20 };
        let e: ApiError = v.into();
        assert_eq!(e.error_code(), "verifier_reject");

        let v = VerifierError::EmptyProgram;
        let e: ApiError = v.into();
        assert_eq!(e.error_code(), "verifier_reject");

        let v = VerifierError::ImmOutOfRange {
            insn_index: 1,
            opc_name: "OP_MUL_PERCENT",
            actual: 200,
            expected: "1..=100",
        };
        let e: ApiError = v.into();
        assert_eq!(e.error_code(), "verifier_reject");
    }

    #[test]
    fn from_stack_error_maps_to_verifier_reject() {
        use crate::engine::stack::StackError;
        let s = StackError::InfiniteLoop {
            from_pc: 0,
            to_pc: 0,
        };
        let e: ApiError = s.into();
        assert_eq!(e.error_code(), "verifier_reject");
        let msg = format!("{e}");
        assert!(msg.contains("栈深校验拒收"));
    }

    #[test]
    fn from_interpreter_error_maps_to_internal() {
        let v = InterpreterError::MissingExit;
        let e: ApiError = v.into();
        assert_eq!(e.error_code(), "internal_error");
        let msg = format!("{e}");
        assert!(msg.contains("沙箱执行中止"));
    }

    #[test]
    fn from_db_error_maps_to_internal() {
        let d = DbError::CorruptSchema { found: 999 };
        let e: ApiError = d.into();
        assert_eq!(e.error_code(), "internal_error");
        let msg = format!("{e}");
        assert!(msg.contains("持久化层异常"));
    }

    #[test]
    fn from_serde_json_error_maps_to_bad_request() {
        let bad = serde_json::from_str::<serde_json::Value>("not json");
        let e: ApiError = bad.unwrap_err().into();
        assert_eq!(e.error_code(), "bad_request");
        let msg = format!("{e}");
        assert!(msg.contains("请求体 JSON 解析失败"));
    }

    #[test]
    fn from_hex_error_maps_to_bad_request() {
        let bad = hex::decode("not_hex_ZZ");
        let e: ApiError = bad.unwrap_err().into();
        assert_eq!(e.error_code(), "bad_request");
        let msg = format!("{e}");
        assert!(msg.contains("source_hex 解码失败"));
    }

    #[tokio::test]
    async fn error_response_body_has_error_code_and_message() {
        use axum::body::to_bytes;
        use axum::http::Request;
        use tower::ServiceExt;

        // 构造一个会返回 ApiError 的 dummy handler 验证响应体形状
        async fn dummy() -> ApiResult<()> {
            Err(ApiError::NotFound("rule PR-2026@v3".into()))
        }
        let app = axum::Router::new().route("/x", axum::routing::get(dummy));
        let resp = app
            .oneshot(Request::builder().uri("/x").body(String::new()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body_bytes = to_bytes(resp.into_body(), 1024).await.unwrap();
        let body_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body_json["error_code"], "not_found");
        assert!(body_json["error"].as_str().unwrap().contains("PR-2026@v3"));
    }
}