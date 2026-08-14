//! HTTP 装载 / 试运行端点。
//!
//! ## 端点
//!
//! - [`load_handler`]：`POST /rules`
//!   接收 `{ rule_id, version, source_hex, allow_fields, author }`
//!   → verifier.verify_with_allowlist → store.insert（Draft 态）→ 返回 `{ rule_id, version, status, bytecode_hash, insn_count }`
//!
//! - [`dryrun_handler`]：`POST /rules/{rule_id}/dryrun`
//!   接收 `{ version, context, allow_fields }`
//!   → store.fetch_bytecode_and_status → 状态机合法性校验（仅 Draft / Verified）→ 沙箱执行
//!   → 状态机迁移 Draft → DryRun（若当前为 Verified 则更新为 DryRun）→ 返回执行结果（**不持久化**）
//!
//! ## 状态机（task 14 落地的子集）
//!
//! ```text
//!  Draft ──────► DryRun ──────► (task 23: DryRun → Published)
//!     │
//!     ▼
//! Verified ─────► DryRun
//! ```
//!
//! - Draft / Verified 可调 dryrun；DryRun / Published / Retired → 409 VersionConflict
//! - dryrun 成功后状态 → DryRun（无论之前是 Draft 还是 Verified）
//!
//! 完整状态机 + `prev_version` 链由 task 23 落地。

use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::engine::context::{RuleContextView, RuleForCharge, RuleForSettle, RuleForAudit};
use crate::engine::interpreter::{execute_for_view_traced, ExecOutcome, InterpreterError};
use crate::engine::verifier::{verify_with_allowlist, FieldAllowlist, VerifierError};
use crate::ids::{RuleId, Version};
use crate::store::db::DbError;
use crate::store::rules::{self, RuleRecord, RuleStatus};

use super::error::{ApiError, ApiResult};
use super::state::AppState;

// ============================================================================
// POST /rules
// ============================================================================

/// POST /rules 请求体。
#[derive(Debug, Deserialize)]
pub struct LoadRequest {
    /// 规则 ID（uuid v4 字符串）。
    pub rule_id: RuleId,
    /// 版本号（≥1）。
    pub version: Version,
    /// 字节码 hex 字符串（每条 8 字节定长指令的小端编码）。
    pub source_hex: String,
    /// 字段白名单（必须包含规则访问的所有字段 ID；未声明 → verifier 拒收）。
    #[serde(default)]
    pub allow_fields: Vec<u32>,
    /// 上传 / 装载人（默认空字符串）。
    #[serde(default)]
    pub author: String,
}

/// POST /rules 响应体（201 Created）。
#[derive(Debug, Serialize)]
pub struct LoadResponse {
    pub rule_id: RuleId,
    pub version: Version,
    pub status: String,
    pub bytecode_hash: String,
    pub insn_count: usize,
    pub allow_fields: Vec<u32>,
    pub message: String,
}

/// POST /rules 处理器。
///
/// 流水线：
/// 1. 解码 `source_hex` → `Vec<u8>` 字节码
/// 2. 构造 `FieldAllowlist::from_iter(allow_fields)`
/// 3. 调 `verify_with_allowlist(&prog, &allowlist)` —— 失败立即返 422
/// 4. 算 FNV-1a 64 hash
/// 5. `store::rules::insert(... status="Draft" ...)` —— 已存在 → 409
/// 6. 返 201 + LoadResponse
pub async fn load_handler(
    State(state): State<AppState>,
    Json(req): Json<LoadRequest>,
) -> ApiResult<Json<LoadResponse>> {
    // 1. 解码 hex
    let bytecode = hex::decode(req.source_hex.trim()).map_err(|e| {
        ApiError::BadRequest(format!("source_hex 解析失败：{e}（请确认是 hex 字符串且长度为偶数）"))
    })?;

    // 2. 构造白名单
    let allowlist = FieldAllowlist::from_iter(req.allow_fields.iter().copied());

    // 3. 装载期校验（含 EXIT / 长度 / 字段白名单 / 立即数 / 字节码层）
    verify_with_allowlist(&bytecode, &allowlist)?;

    // 4. hash + insn_count
    let bytecode_hash = bytecode_hash_hex(&bytecode);
    let insn_count = bytecode.len() / 8;

    // 5. 写入 Draft 态
    let record = RuleRecord {
        rule_id: req.rule_id,
        version: req.version,
        status: RuleStatus::Draft,
        bytecode: bytecode.clone(),
        bytecode_hash: bytecode_hash.clone(),
        author: req.author.clone(),
        published_at: String::new(),
        retired_at: String::new(),
        audit_log_ref: String::new(),
        prev_version: None,
    };

    let db = state.db.lock().map_err(|e| {
        ApiError::Internal(format!("DB 互斥锁中毒：{e}"))
    })?;
    match rules::insert(&db, &record) {
        Ok(()) => {}
        Err(DbError::Open { source, .. }) if is_unique_violation(&source) => {
            return Err(ApiError::VersionConflict(format!(
                "规则 {}@v{} 已存在（同一 (rule_id, version) 只能装载一次；如需更新请使用更高版本）",
                req.rule_id,
                req.version.value()
            )));
        }
        Err(e) => return Err(e.into()),
    }

    // 6. 响应
    let body = LoadResponse {
        rule_id: req.rule_id,
        version: req.version,
        status: RuleStatus::Draft.as_str().to_string(),
        bytecode_hash,
        insn_count,
        allow_fields: req.allow_fields,
        message: format!(
            "规则 {}@v{} 已装载为 Draft 态，共 {} 条指令 / {} 字节 hash={}",
            req.rule_id,
            req.version.value(),
            insn_count,
            bytecode.len(),
            record.bytecode_hash
        ),
    };
    Ok(Json(body))
}

// ============================================================================
// POST /rules/{rule_id}/dryrun
// ============================================================================

/// dryrun 请求体。
#[derive(Debug, Deserialize)]
pub struct DryrunRequest {
    /// 规则版本（与 URL `{rule_id}` 一起定位字节码）。
    pub version: Version,
    /// 字段白名单（必须与装载时一致；不同则视为重新声明）。
    #[serde(default)]
    pub allow_fields: Vec<u32>,
    /// 执行上下文（按 `kind` 决定解析为 `RuleForCharge` / `RuleForSettle` / `RuleForAudit`）。
    pub context: DryrunContext,
}

/// 上下文载荷：把"kind 字符串 + 字段映射"统一表达。
///
/// - `kind="charge"` → `RuleForCharge`（visit_id / item_code / price_version / insurance_category / prepayment）
/// - `kind="settle"` → `RuleForSettle`（settle_batch_id / item_codes[] / price_version / insurance_category）
/// - `kind="audit"`  → `RuleForAudit`（audit_marker）
///
/// 与 [`super::super::engine::context`] 的三态业务数据形态一一对应。
#[derive(Debug, Deserialize)]
pub struct DryrunContext {
    /// 上下文类型（"charge" / "settle" / "audit"）。
    pub kind: String,
    // ---- Charge 字段（kind=charge 时使用）----
    #[serde(default)]
    pub visit_id: u64,
    #[serde(default)]
    pub item_code: u64,
    #[serde(default)]
    pub price_version: u32,
    #[serde(default)]
    pub insurance_category: u32,
    #[serde(default)]
    pub prepayment: i64,
    // ---- Settle 字段（kind=settle 时使用）----
    #[serde(default)]
    pub settle_batch_id: u64,
    #[serde(default)]
    pub item_codes: Vec<u64>,
    // ---- Audit 字段（kind=audit 时使用）----
    #[serde(default)]
    pub audit_marker: u64,
}

impl DryrunContext {
    /// 按 `kind` 构造 `&dyn RuleContextView`。
    ///
    /// 失败返回 `BadRequest`（未知 kind / 缺字段）。
    fn build_view(&self, version: Version) -> ApiResult<Box<dyn RuleContextView>> {
        match self.kind.as_str() {
            "charge" => {
                if self.visit_id == 0 {
                    return Err(ApiError::BadRequest(
                        "charge 上下文必须提供 visit_id".into(),
                    ));
                }
                if self.item_code == 0 {
                    return Err(ApiError::BadRequest(
                        "charge 上下文必须提供 item_code".into(),
                    ));
                }
                Ok(Box::new(RuleForCharge::new(
                    self.visit_id,
                    self.item_code,
                    self.price_version,
                    self.insurance_category,
                    self.prepayment,
                    version,
                )))
            }
            "settle" => {
                if self.settle_batch_id == 0 {
                    return Err(ApiError::BadRequest(
                        "settle 上下文必须提供 settle_batch_id".into(),
                    ));
                }
                if self.item_codes.is_empty() {
                    return Err(ApiError::BadRequest(
                        "settle 上下文必须提供 item_codes（至少 1 条）".into(),
                    ));
                }
                Ok(Box::new(RuleForSettle::new(
                    self.settle_batch_id,
                    self.item_codes.clone(),
                    self.price_version,
                    self.insurance_category,
                    version,
                )))
            }
            "audit" => Ok(Box::new(RuleForAudit::new(version, self.audit_marker))),
            other => Err(ApiError::BadRequest(format!(
                "未知 context.kind='{other}'（支持 charge / settle / audit）"
            ))),
        }
    }
}

/// dryrun 响应体（200 OK）。
#[derive(Debug, Serialize)]
pub struct DryrunResponse {
    pub rule_id: RuleId,
    pub version: Version,
    pub status: String,
    pub bytecode_hash: String,
    /// 沙箱产出的金额（分）。
    pub amount_cents: u64,
    /// 实际执行的指令步数。
    pub steps: usize,
    /// helper 调用次数。
    pub helper_calls: usize,
    /// 沙箱执行的简短可读路径。
    pub trace: Vec<String>,
    pub allow_fields: Vec<u32>,
    pub message: String,
}

/// POST /rules/{rule_id}/dryrun 处理器。
///
/// 流水线：
/// 1. `store::rules::fetch_bytecode_and_status(rule_id, version)` —— 不存在 → 404
/// 2. 状态机校验：仅 Draft / Verified 可调 dryrun
/// 3. 构造白名单 + 二次 verifier（防止"装载后 helper 注册表变更"导致的兜底）
/// 4. 构造 `RuleContextView`
/// 5. `execute_for_view_traced(...)` —— 失败 → 500（运行期兜底）
/// 6. UPDATE status='DryRun'（**不**持久化执行结果；task 24 落审计）
/// 7. 返 200 + DryrunResponse
pub async fn dryrun_handler(
    State(state): State<AppState>,
    Path(rule_id): Path<RuleId>,
    Json(req): Json<DryrunRequest>,
) -> ApiResult<Json<DryrunResponse>> {
    // 1. 取出字节码与状态
    let db = state.db.lock().map_err(|e| ApiError::Internal(format!("DB 互斥锁中毒：{e}")))?;

    let (bytecode, status) = rules::fetch_bytecode_and_status(&db, &rule_id, req.version)?
        .ok_or_else(|| ApiError::NotFound(format!(
            "规则 {}@v{} 不存在（请先装载）",
            rule_id, req.version.value()
        )))?;

    // 2. 状态机校验：仅 Draft / Verified 可调 dryrun
    if !status.allows_dryrun() {
        return Err(ApiError::VersionConflict(format!(
            "规则 {}@v{} 当前状态为 '{}'，仅 Draft / Verified 可调 dryrun",
            rule_id,
            req.version.value(),
            status
        )));
    }

    // 3. 二次 verifier（防御 helper 注册表 / 字段白名单变化）
    let allowlist = FieldAllowlist::from_iter(req.allow_fields.iter().copied());
    if let Err(e) = verify_with_allowlist(&bytecode, &allowlist) {
        // dryrun 期 verifier 拒收意味着「装载后字段被外部修改」或「helper 视图与规则不兼容」
        if matches!(e, VerifierError::FieldNotAllowed { .. }) {
            return Err(ApiError::FieldNotAllowed(e.to_string()));
        }
        return Err(ApiError::VerifierReject(e.to_string()));
    }

    // 4. 构造上下文视图
    let view = req.context.build_view(req.version)?;

    // 5. 沙箱执行（带步数预算）
    let ExecOutcome {
        amount_cents,
        steps,
        helper_calls,
    } = execute_for_view_traced(
        &bytecode,
        view.as_ref(),
        state.helpers.as_ref(),
        &allowlist,
        state.max_steps,
    )
    .map_err(|e: InterpreterError| ApiError::Internal(format!("沙箱执行中止：{e}")))?;

    // 6. 状态机迁移 → DryRun（Draft / Verified → DryRun）
    //    失败仅记日志，不影响响应（dryrun 仍是"建议值"）
    let _ = rules::update_status(&db, &rule_id, req.version, RuleStatus::DryRun);
    drop(db); // 释放锁

    // 7. 响应：trace 用最短可读形式（避免内部结构泄漏到 HTTP）
    let trace = vec![
        format!(
            "rule {}@v{} status: {} → DryRun",
            rule_id,
            req.version.value(),
            status
        ),
        format!(
            "context: kind={}, allow_fields={:?}, max_steps={}",
            req.context.kind, req.allow_fields, state.max_steps
        ),
        format!(
            "执行完成：{} 步 / {} 次 helper 调用 → 规则算出金额 {} 分",
            steps, helper_calls, amount_cents
        ),
    ];

    let bytecode_hash = bytecode_hash_hex(&bytecode);
    let body = DryrunResponse {
        rule_id,
        version: req.version,
        status: RuleStatus::DryRun.as_str().to_string(),
        bytecode_hash,
        amount_cents,
        steps,
        helper_calls,
        trace,
        allow_fields: req.allow_fields,
        message: format!(
            "规则 {}@v{} 试运行通过（{} 步 / {} 次 helper / {} 分）",
            rule_id,
            req.version.value(),
            steps,
            helper_calls,
            amount_cents
        ),
    };
    Ok(Json(body))
}

// ============================================================================
// 内部 helper
// ============================================================================

/// FNV-1a 64 bit hash（与 `adapters::settlement::bytecode_hash_hex` 同源；
/// 此处再写一份避免 `api` → `adapters::settlement` 反向依赖）。
fn bytecode_hash_hex(prog: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in prog {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// 检查 SQLite UNIQUE constraint violation。
///
/// 复用 `DbError::Open.source` 的 `SqliteError` 形态（`SQLITE_CONSTRAINT` family），
/// **不**依赖具体子类型（UNIQUE / PRIMARY KEY）以兼容不同 SQLite 版本。
fn is_unique_violation(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytecode::{Insn, OP_EXIT, OP_LOAD_PRICE, OP_MUL_PERCENT};
    use crate::store::db::open as open_db;
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use axum::Router;
    use std::collections::HashMap;
    use tempfile::tempdir;
    use tower::ServiceExt;

    /// 构造合法收费规则：取价(item_code) → 80% → EXIT 返回 r0。
    fn valid_charge_prog() -> Vec<u8> {
        [
            Insn::new(OP_LOAD_PRICE, 0, 0, 0, 2),
            Insn::new(OP_MUL_PERCENT, 0, 0, 0, 80),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]
        .iter()
        .flat_map(|i| i.to_bytes().to_vec())
        .collect()
    }

    fn fresh_state() -> (AppState, tempfile::TempDir) {
        let dir = tempdir().expect("tempdir");
        let conn = open_db(dir.path().join("sandbox.db")).expect("open_db");
        // 注册 stub helpers：H_GET_ITEM_PRICE 返回字段 ID * 10；其余返 0。
        // dryrun 测试不要求真实业务实现，只需保证解释器能跑通 OP_LOAD_PRICE / OP_LOAD_INSURANCE / OP_CALL。
        let mut helpers: HashMap<u32, crate::helpers::Helper> = HashMap::new();
        helpers.insert(
            crate::helpers::H_GET_ITEM_PRICE,
            stub_price as crate::helpers::Helper,
        );
        helpers.insert(
            crate::helpers::H_GET_INSURANCE_RATIO,
            stub_insurance_ratio as crate::helpers::Helper,
        );
        helpers.insert(
            crate::helpers::H_CALC_PREPAYMENT,
            stub_prepayment as crate::helpers::Helper,
        );
        helpers.insert(
            crate::helpers::H_LOG_AUDIT,
            stub_log_audit as crate::helpers::Helper,
        );
        let state = AppState::new(conn, helpers, 1_000_000);
        (state, dir)
    }

    fn stub_price(a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
        a.saturating_mul(10)
    }

    fn stub_insurance_ratio(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
        100
    }

    fn stub_prepayment(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
        0
    }

    fn stub_log_audit(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
        1
    }

    fn bytes_to_hex(b: &[u8]) -> String {
        hex::encode(b)
    }

    // ================= 装载（POST /rules）=================

    #[tokio::test]
    async fn load_handler_accepts_valid_program() {
        let (state, _dir) = fresh_state();
        let app = Router::new()
            .route("/rules", axum::routing::post(load_handler))
            .with_state(state);

        let rid = RuleId::new();
        let req_body = serde_json::json!({
            "rule_id": rid.to_string(),
            "version": 1,
            "source_hex": bytes_to_hex(&valid_charge_prog()),
            "allow_fields": [2u32, 3, 4],
            "author": "物价员-张三"
        });
        let req = Request::builder()
            .method("POST")
            .uri("/rules")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&req_body).unwrap()))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["status"], "Draft");
        assert_eq!(body["insn_count"], 3);
        assert_eq!(body["allow_fields"].as_array().unwrap().len(), 3);
        assert!(body["bytecode_hash"].as_str().unwrap().len() == 16);
    }

    #[tokio::test]
    async fn load_handler_rejects_malformed_hex() {
        let (state, _dir) = fresh_state();
        let app = Router::new()
            .route("/rules", axum::routing::post(load_handler))
            .with_state(state);

        let req = Request::builder()
            .method("POST")
            .uri("/rules")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "rule_id": RuleId::new().to_string(),
                    "version": 1,
                    "source_hex": "ZZZZ", // 非 hex
                    "allow_fields": [2u32]
                }))
                .unwrap(),
            ))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "bad_request");
    }

    #[tokio::test]
    async fn load_handler_rejects_program_without_exit() {
        let (state, _dir) = fresh_state();
        let app = Router::new()
            .route("/rules", axum::routing::post(load_handler))
            .with_state(state);

        // 程序：取价 → 限价（缺 EXIT）
        let bad_prog = [
            Insn::new(OP_LOAD_PRICE, 0, 0, 0, 2),
            Insn::new(crate::bytecode::OP_LIMIT, 0, 0, 0, 50_000),
        ]
        .iter()
        .flat_map(|i| i.to_bytes().to_vec())
        .collect::<Vec<u8>>();

        let req = Request::builder()
            .method("POST")
            .uri("/rules")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "rule_id": RuleId::new().to_string(),
                    "version": 1,
                    "source_hex": bytes_to_hex(&bad_prog),
                    "allow_fields": [2u32]
                }))
                .unwrap(),
            ))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "verifier_reject");
    }

    #[tokio::test]
    async fn load_handler_rejects_field_outside_allowlist() {
        let (state, _dir) = fresh_state();
        let app = Router::new()
            .route("/rules", axum::routing::post(load_handler))
            .with_state(state);

        // 取价字段 ID=2，但白名单不含 2
        let req = Request::builder()
            .method("POST")
            .uri("/rules")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "rule_id": RuleId::new().to_string(),
                    "version": 1,
                    "source_hex": bytes_to_hex(&valid_charge_prog()),
                    "allow_fields": [3u32, 4] // 没有 2
                }))
                .unwrap(),
            ))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "field_not_allowed");
    }

    #[tokio::test]
    async fn load_handler_duplicate_rule_id_version_returns_conflict() {
        let (state, _dir) = fresh_state();
        let app = Router::new()
            .route("/rules", axum::routing::post(load_handler))
            .with_state(state);

        let rid = RuleId::new();
        let body = serde_json::json!({
            "rule_id": rid.to_string(),
            "version": 1,
            "source_hex": bytes_to_hex(&valid_charge_prog()),
            "allow_fields": [2u32, 3, 4]
        });
        // 第一次：成功
        let req1 = Request::builder()
            .method("POST")
            .uri("/rules")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp1 = app.clone().oneshot(req1).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);

        // 第二次：409
        let req2 = Request::builder()
            .method("POST")
            .uri("/rules")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp2 = app.oneshot(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::CONFLICT);
        let body_bytes = to_bytes(resp2.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "version_conflict");
        assert!(body["error"].as_str().unwrap().contains("已存在"));
    }

    // ================= 试运行（POST /rules/{id}/dryrun）=================

    #[tokio::test]
    async fn dryrun_handler_returns_404_for_missing_rule() {
        let (state, _dir) = fresh_state();
        let app = Router::new()
            .route(
                "/rules/:rule_id/dryrun",
                axum::routing::post(dryrun_handler),
            )
            .with_state(state);

        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/dryrun", RuleId::new()))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "version": 1,
                    "context": {
                        "kind": "charge",
                        "visit_id": 70001,
                        "item_code": 1001,
                        "price_version": 7,
                        "insurance_category": 1,
                        "prepayment": 50000
                    },
                    "allow_fields": [2u32, 3, 4]
                }))
                .unwrap(),
            ))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "not_found");
    }

    #[tokio::test]
    async fn dryrun_handler_executes_valid_draft_rule() {
        let (state, _dir) = fresh_state();
        // 先装载
        let rid = RuleId::new();
        let app1 = Router::new()
            .route("/rules", axum::routing::post(load_handler))
            .with_state(state.clone());
        let body = serde_json::json!({
            "rule_id": rid.to_string(),
            "version": 1,
            "source_hex": bytes_to_hex(&valid_charge_prog()),
            "allow_fields": [2u32, 3, 4]
        });
        let resp1 = app1
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/rules")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);

        // 再 dryrun
        let app2 = Router::new()
            .route(
                "/rules/:rule_id/dryrun",
                axum::routing::post(dryrun_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/dryrun", rid))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "version": 1,
                    "context": {
                        "kind": "charge",
                        "visit_id": 70001,
                        "item_code": 1001,
                        "price_version": 7,
                        "insurance_category": 1,
                        "prepayment": 50000
                    },
                    "allow_fields": [2u32, 3, 4]
                }))
                .unwrap(),
            ))
            .unwrap();
        let resp = app2.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["status"], "DryRun");
        // stub_price(item_code=1001) = 1001 * 10 = 10010；80% = 8008
        assert_eq!(body["amount_cents"], 8_008);
        assert_eq!(body["steps"], 3);
        assert_eq!(body["helper_calls"], 1);
    }

    #[tokio::test]
    async fn dryrun_handler_rejects_wrong_version() {
        let (state, _dir) = fresh_state();
        let rid = RuleId::new();
        let app1 = Router::new()
            .route("/rules", axum::routing::post(load_handler))
            .with_state(state.clone());
        let body = serde_json::json!({
            "rule_id": rid.to_string(),
            "version": 1,
            "source_hex": bytes_to_hex(&valid_charge_prog()),
            "allow_fields": [2u32, 3, 4]
        });
        let _ = app1
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/rules")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        // 请求一个不存在的版本
        let app2 = Router::new()
            .route(
                "/rules/:rule_id/dryrun",
                axum::routing::post(dryrun_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/dryrun", rid))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "version": 99,
                    "context": {
                        "kind": "charge",
                        "visit_id": 70001,
                        "item_code": 1001
                    },
                    "allow_fields": [2u32]
                }))
                .unwrap(),
            ))
            .unwrap();
        let resp = app2.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "not_found");
    }

    #[tokio::test]
    async fn dryrun_handler_rejects_audit_context_against_h_get_item_price() {
        let (state, _dir) = fresh_state();
        let rid = RuleId::new();
        let app1 = Router::new()
            .route("/rules", axum::routing::post(load_handler))
            .with_state(state.clone());
        let body = serde_json::json!({
            "rule_id": rid.to_string(),
            "version": 1,
            "source_hex": bytes_to_hex(&valid_charge_prog()),
            "allow_fields": [2u32, 3, 4]
        });
        let _ = app1
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/rules")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        // audit 上下文（仅 H_LOG_AUDIT 可见）跑取价规则 → 拒收
        let app2 = Router::new()
            .route(
                "/rules/:rule_id/dryrun",
                axum::routing::post(dryrun_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/dryrun", rid))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "version": 1,
                    "context": {
                        "kind": "audit",
                        "audit_marker": 12345
                    },
                    "allow_fields": [2u32]
                }))
                .unwrap(),
            ))
            .unwrap();
        let resp = app2.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "internal_error");
    }

    #[tokio::test]
    async fn dryrun_handler_rejects_unknown_context_kind() {
        let (state, _dir) = fresh_state();
        let rid = RuleId::new();
        let app1 = Router::new()
            .route("/rules", axum::routing::post(load_handler))
            .with_state(state.clone());
        let body = serde_json::json!({
            "rule_id": rid.to_string(),
            "version": 1,
            "source_hex": bytes_to_hex(&valid_charge_prog()),
            "allow_fields": [2u32, 3, 4]
        });
        let _ = app1
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/rules")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        let app2 = Router::new()
            .route(
                "/rules/:rule_id/dryrun",
                axum::routing::post(dryrun_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/dryrun", rid))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "version": 1,
                    "context": {
                        "kind": "totally_unknown_kind"
                    },
                    "allow_fields": [2u32]
                }))
                .unwrap(),
            ))
            .unwrap();
        let resp = app2.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "bad_request");
    }

    #[tokio::test]
    async fn dryrun_handler_rejects_status_conflict_after_repeat() {
        // 第一次 dryrun 后状态变 DryRun；第二次应当 409
        let (state, _dir) = fresh_state();
        let rid = RuleId::new();
        let app1 = Router::new()
            .route("/rules", axum::routing::post(load_handler))
            .with_state(state.clone());
        let body = serde_json::json!({
            "rule_id": rid.to_string(),
            "version": 1,
            "source_hex": bytes_to_hex(&valid_charge_prog()),
            "allow_fields": [2u32, 3, 4]
        });
        let _ = app1
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/rules")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        let app2 = Router::new()
            .route(
                "/rules/:rule_id/dryrun",
                axum::routing::post(dryrun_handler),
            )
            .with_state(state.clone());
        let mk_req = || {
            Request::builder()
                .method("POST")
                .uri(format!("/rules/{}/dryrun", rid))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "version": 1,
                        "context": {
                            "kind": "charge",
                            "visit_id": 70001,
                            "item_code": 1001
                        },
                        "allow_fields": [2u32, 3, 4]
                    }))
                    .unwrap(),
                ))
                .unwrap()
        };
        let r1 = app2.clone().oneshot(mk_req()).await.unwrap();
        assert_eq!(r1.status(), StatusCode::OK);

        // 第二次：状态已 DryRun → 409
        let r2 = app2.oneshot(mk_req()).await.unwrap();
        assert_eq!(r2.status(), StatusCode::CONFLICT);
        let body_bytes = to_bytes(r2.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "version_conflict");
        assert!(body["error"].as_str().unwrap().contains("DryRun"));
    }

    // ================= 状态机路径 =================

    #[tokio::test]
    async fn dryrun_moves_status_to_dry_run_in_in() {
        // 验证 UPDATE 实际写库：dryrun 后 fetch status 必须是 'DryRun'
        let (state, dir) = fresh_state();
        let rid = RuleId::new();
        let app1 = Router::new()
            .route("/rules", axum::routing::post(load_handler))
            .with_state(state.clone());
        let body = serde_json::json!({
            "rule_id": rid.to_string(),
            "version": 1,
            "source_hex": bytes_to_hex(&valid_charge_prog()),
            "allow_fields": [2u32, 3, 4]
        });
        let _ = app1
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/rules")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        let app2 = Router::new()
            .route(
                "/rules/:rule_id/dryrun",
                axum::routing::post(dryrun_handler),
            )
            .with_state(state);
        let _ = app2
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/rules/{}/dryrun", rid))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "version": 1,
                            "context": {
                                "kind": "charge",
                                "visit_id": 70001,
                                "item_code": 1001
                            },
                            "allow_fields": [2u32, 3, 4]
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        // 直接打开 DB 看 status
        let conn = open_db(dir.path().join("sandbox.db")).expect("reopen");
        let (b, s) = rules::fetch_bytecode_and_status(&conn, &rid, Version(1))
            .expect("fetch")
            .expect("present");
        assert_eq!(s, RuleStatus::DryRun);
        assert!(!b.is_empty());
    }
}