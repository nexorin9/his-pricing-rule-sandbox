//! 内网 `X-Internal-Token` Bearer 鉴权中间件。
//!
//! ## 设计原则
//!
//! - **白名单端点**：`/healthz` 等公开健康检查不需要鉴权。
//! - **单 token 等值比较**：`X-Internal-Token` 头与 [`Config::internal_token`]
//!   逐字节比较；不一致 → 401 Unauthorized。
//! - **缺失头同样拒收**：不静默放行（避免「漏传 token」与「传错 token」歧义）。
//! - **错误信息仅含「未授权」**：不区分"缺失头"与"错误 token"，避免攻击者侧信道。
//!
//! ## 与 axum 0.7 的中间件写法
//!
//! axum 0.7 推荐用 `axum::middleware::from_fn_with_state` 注入共享状态；
//! 这里 [`require_internal_token`] 是 `from_fn_with_state` 的入口函数，
//! 由调用方在 router 层一次性 wrap。

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use thiserror::Error;

use crate::config::Config;

/// 鉴权失败响应。
///
/// 中间件层不直接返回 [`ApiError`]（避免 api ↔ auth 循环依赖），单独定义 [`AuthError`]。
#[derive(Debug, Error)]
pub enum AuthError {
    /// `X-Internal-Token` 缺失或与配置不一致。
    #[error("未授权：缺少或非法的 X-Internal-Token")]
    Unauthorized,
}

impl AuthError {
    /// HTTP 状态码：固定 401 Unauthorized。
    pub fn status_code(&self) -> StatusCode {
        match self {
            AuthError::Unauthorized => StatusCode::UNAUTHORIZED,
        }
    }

    /// 业务错误码：固定 `unauthorized`，便于客户端分桶。
    pub fn error_code(&self) -> &'static str {
        match self {
            AuthError::Unauthorized => "unauthorized",
        }
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let body = Json(json!({
            "error": self.error_code(),
            "message": self.to_string(),
        }));
        (self.status_code(), body).into_response()
    }
}

/// 内网鉴权中间件。
///
/// 校验 `X-Internal-Token` 头与 [`Config::internal_token`] 等值；
/// 不一致或缺失 → 返回 [`AuthError::Unauthorized`]（401）。
///
/// `Config` 通过 `State<Config>` 注入；调用方在 router 层用
/// `axum::middleware::from_fn_with_state(require_internal_token, config.clone())`。
pub async fn require_internal_token(
    State(config): State<Config>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Result<Response, AuthError> {
    let provided = headers
        .get("X-Internal-Token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if provided.is_empty() || provided != config.internal_token {
        return Err(AuthError::Unauthorized);
    }
    Ok(next.run(request).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use axum::routing::get;
    use axum::Router;
    use std::time::Duration;
    use tower::ServiceExt;

    fn test_config(token: &str) -> Config {
        Config {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            db_path: std::path::PathBuf::from("./data/test.db"),
            rule_dir: std::path::PathBuf::from("./rules"),
            helper_timeout: Duration::from_millis(200),
            max_insns: 1000,
            max_call_depth: 8,
            internal_token: token.into(),
            rust_log: "info".into(),
        }
    }

    fn build_app(config: Config) -> Router {
        Router::new()
            .route(
                "/protected",
                get(|| async { (StatusCode::OK, "secret") }),
            )
            .layer(axum::middleware::from_fn_with_state(
                config.clone(),
                require_internal_token,
            ))
            .with_state(config)
    }

    #[tokio::test]
    async fn missing_token_returns_401() {
        let app = build_app(test_config("correct-token"));
        let resp = app
            .oneshot(HttpRequest::builder().uri("/protected").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn wrong_token_returns_401() {
        let app = build_app(test_config("correct-token"));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/protected")
                    .header("X-Internal-Token", "wrong-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn correct_token_returns_200() {
        let app = build_app(test_config("correct-token"));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/protected")
                    .header("X-Internal-Token", "correct-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(&body_bytes[..], b"secret");
    }

    #[tokio::test]
    async fn empty_token_header_is_rejected() {
        let app = build_app(test_config("correct-token"));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/protected")
                    .header("X-Internal-Token", "")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn auth_error_status_and_code_are_stable() {
        let err = AuthError::Unauthorized;
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
        assert_eq!(err.error_code(), "unauthorized");
    }
}