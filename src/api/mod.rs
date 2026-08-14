//! HTTP API 模块入口。
//!
//! ## 子模块
//!
//! - [`error`]：统一错误语义（`ApiError` + `IntoResponse`），所有内部错误（verifier /
//!   interpreter / stack / db / serde_json / hex）通过 `From` 归一到 7 个业务变体。
//! - [`state`]：`AppState`（DB 连接 + helper 注册表 + 步数预算），注入到 axum `State`。
//! - [`load`]：装载（`POST /rules`）与试运行（`POST /rules/{rule_id}/dryrun`）两条端点。
//! - [`execute`]：`POST /execute` 端点（task 25）。走 ChargeApplyService + 幂等缓存 +
//!   写 audit_traces。同一 `request_id` 重试直接命中缓存、不重跑沙箱。
//!
//! ## 后续接入
//!
//! - task 26：`GET /rules/{id}` 与 `GET /audit/{id}` → `src/api/query.rs`
//! - task 27：`POST /rules/{id}/publish` 与 `POST /rules/{id}/rollback` → `src/api/publish.rs`
//! - task 28：`src/api/auth.rs`（X-Internal-Token 中间件）+ `src/main.rs` 启动 axum
//!
//! ## 与 CLAUDE.md 的对齐
//!
//! - **HTTP 状态码与业务 error_code 双轨**：参考 `claosMd` Phase 4 自检「HTTP 集成测试：装→
//!   试→发→执→回退→审 闭环」的要求，本 task 14 覆盖"装→试"两段；task 25 落地"执"；
//!   余下"发→回退→审"由 task 26–27 串接。
//! - **不写 README 演示腔**：API 响应结构只含业务字段（`rule_id` / `version` / `status` /
//!   `bytecode_hash` / `insn_count` / `allow_fields` / 试运行结果），不含"演示步骤"等
//!   README 营销字段。
//! - **错误信息中文可读 + 内含定位**（rule_id / version / 字段 ID / insn_index）：直接复制
//!   到工单 / 飞检材料无需二次加工。

pub mod auth;
pub mod error;
pub mod execute;
pub mod load;
pub mod publish;
pub mod query;
pub mod state;

pub use auth::{require_internal_token, AuthError};
pub use error::{ApiError, ApiResult};
pub use execute::{execute_handler, ExecuteContext, ExecuteRequest, ExecuteResponse};
pub use load::{dryrun_handler, load_handler, DryrunRequest, DryrunResponse, LoadRequest, LoadResponse};
pub use publish::{
    publish_handler, rollback_handler, PublishRequest, PublishResponse, RollbackRequest,
    RollbackResponse,
};
pub use query::{
    query_audit_handler, query_rules_handler, QueryAuditQuery, QueryRulesQuery,
    QueryRulesResponse, RuleVersionInfo,
};
pub use state::AppState;

// 后续 task 在此处追加导出
// pub use auth::require_internal_token;                                    // task 28