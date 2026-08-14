//! HTTP `POST /execute` 端点。
//!
//! ## 端点形态
//!
//! ```text
//! POST /execute
//! {
//!   "request_id":   "<uuid>",           // 幂等键（必填）
//!   "rule_id":      "<uuid>",           // 规则 ID（必填）
//!   "version":      <u32>,              // 规则版本（必填，≥1）
//!   "allow_fields": [<u32>...],         // 字段白名单
//!   "context": {                        // 执行上下文（与 dryrun 同源）
//!     "kind": "charge" | "settle" | "audit",
//!     "visit_id": ..., "item_code": ..., ...
//!   },
//!   "baseline_cents": <i64>             // HIS 现有计费金额（默认 0）
//! }
//! ```
//!
//! ## 流水线
//!
//! 1. 按 `request_id` 查 idempotency_responses 表 —— **命中直接返**（不重跑沙箱、不重写 audit）；
//! 2. 未命中 → 构造 `ChargeApplyService`（规则源 = SqliteRuleSource + 预交金 = 空 mock +
//!    helper 表 = AppState.helpers + 白名单 = req.allow_fields）；
//! 3. 调 `apply_charge_rule` 产出 `ChargeDecision`（异常也走 `action=alert` 返回，
//!    不会抛 Err —— 由 ChargeApplyService 边界决定）；
//! 4. 写一行 `audit_traces`（含 request_id + trace_id），把 `audit_ref` 回填 ChargeDecision；
//! 5. 把最终 ChargeDecision 序列化为 JSON 存 idempotency_responses；
//! 6. 返 200 + ExecuteResponse（与缓存命中时**字面一致**，仅多 `"idempotent_replay": true|false` 字段）。
//!
//! ## 状态机
//!
//> - 仅 Published 规则可被 execute（task 27 publish 端点负责 Verified/DryRun → Published）；
//> - Draft / Verified / DryRun / Retired 调 execute → 409 VersionConflict。
//!   dryrun 端点继续支持 Draft / Verified 试运行；execute 端点只接"已发布"。
//!
//! ## 与 dryrun 的差异
//!
//> | 维度              | dryrun                       | execute                       |
//> |-------------------|------------------------------|-------------------------------|
//> | 状态机            | Draft / Verified             | Published                     |
//> | 幂等              | 不缓存                       | request_id 持久化幂等缓存     |
//> | 写 audit_traces   | 否                           | 是                            |
//> | 走 ChargeApply    | 否（直走沙箱）               | 是                            |
//! | 错误              | 直接返 5xx                   | 异常折成 `action=alert`        |
//! | baseline_cents    | 无                           | 必填（HIS 现有计费口径）       |

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::adapters::settlement::{
    ChargeApplyService, ChargeDecision, ChargeRequest, DecisionAction,
};
use crate::adapters::sqlite_rule_source::SqliteRuleSource;
use crate::adapters::MockSettlementService;
use crate::adapters::AdapterError;
use crate::bytecode::OP_EXIT;
use crate::engine::verifier::{verify_with_allowlist, FieldAllowlist};
use crate::ids::{RequestId, RuleId, Version};
use crate::store::audit::{write_audit, AuditAction, AuditRecord};
use crate::store::idempotency::{
    get_cached_response, store_response, IdempotencyRecord,
};

use super::error::{ApiError, ApiResult};
use super::state::AppState;

// ============================================================================
// POST /execute
// ============================================================================

/// `POST /execute` 请求体。
///
/// 字段语义与 `dryrun_request` 对齐；额外增加 `request_id`（幂等键）
/// 与 `baseline_cents`（HIS 现有计费金额，沙箱需与建议值对比后判定 charge / refund）。
#[derive(Debug, Deserialize)]
pub struct ExecuteRequest {
    /// 幂等键（uuid v4 字符串）。同一 key 重试 → 命中缓存、不重跑沙箱。
    pub request_id: RequestId,
    /// 规则 ID。
    pub rule_id: RuleId,
    /// 规则版本。
    pub version: Version,
    /// 字段白名单（必须与装载时一致）。
    #[serde(default)]
    pub allow_fields: Vec<u32>,
    /// HIS 现有计费金额（分）。首次收费为 0；跨日退费 / 调价重算时为已计费金额。
    #[serde(default)]
    pub baseline_cents: i64,
    /// 执行上下文（按 `kind` 决定解析为 charge / settle / audit）。
    /// **注意**：当前 execute 端点仅支持 `kind=charge`（单笔收费确认）；
    /// settle / audit 走 dryrun 试运行或未来的 `/settle/execute` 端点。
    pub context: ExecuteContext,
}

/// 上下文载荷（与 `dryrun_handler::DryrunContext` 同源；保留字段兼容性）。
///
/// - `kind="charge"` → `ChargeRequest` 字段；
/// - `kind="settle"` / `kind="audit"` → 当前 execute 端点拒收（`400 bad_request`）。
#[derive(Debug, Deserialize)]
pub struct ExecuteContext {
    pub kind: String,
    #[serde(default)]
    pub visit_id: u64,
    #[serde(default)]
    pub item_code: u64,
    #[serde(default)]
    pub price_version: u32,
    #[serde(default)]
    pub insurance_category: u32,
    #[serde(default)]
    pub prepayment: i64, // 仅作 echo 用：真实 prepayment 由沙箱通过 SettlementService 取
    #[serde(default)]
    pub settle_batch_id: u64,
    #[serde(default)]
    pub item_codes: Vec<u64>,
    #[serde(default)]
    pub audit_marker: u64,
}

impl ExecuteContext {
    /// 把 `kind` / 必填字段转成 [`ChargeRequest`]。
    ///
    /// - `kind != "charge"` → `BadRequest`（settle / audit 当前由 dryrun 端点处理）；
    /// - `visit_id == 0` / `item_code == 0` → `BadRequest`（caller bug 提前拦截）。
    fn into_charge_request(&self, baseline_cents: i64) -> ApiResult<ChargeRequest> {
        if self.kind.as_str() != "charge" {
            return Err(ApiError::BadRequest(format!(
                "execute 端点仅支持 kind=charge；当前 kind='{}'（请改用 dryrun 试运行）",
                self.kind
            )));
        }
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
        if baseline_cents < 0 {
            return Err(ApiError::BadRequest(format!(
                "baseline_cents={baseline_cents} 为负（HIS 现有计费金额不应为负）"
            )));
        }
        Ok(ChargeRequest {
            visit_id: self.visit_id,
            item_code: self.item_code,
            price_version: self.price_version,
            insurance_category: self.insurance_category,
            baseline_cents,
        })
    }
}

/// `POST /execute` 响应体（200 OK）。
///
/// JSON 形状在 `ChargeDecision` 基础上追加：
/// - `idempotent_replay: bool` —— true 表示本次响应来自幂等缓存（沙箱未重跑）；
/// - `request_id: String` —— 回显客户端发的幂等键；
/// - 其余字段 100% 复用 `ChargeDecision`（spec.md 输出闭环的字段名）。
#[derive(Debug, Serialize)]
pub struct ExecuteResponse {
    #[serde(flatten)]
    pub decision: ChargeDecision,
    /// true = 命中幂等缓存（沙箱未重跑、audit_traces 未重复写）；false = 新执行。
    pub idempotent_replay: bool,
    /// 回显客户端发的幂等键，便于客户端对账。
    pub request_id: String,
}

/// `POST /execute` 处理器。
///
/// 流水线见模块顶部注释。整段逻辑在 axum 异步上下文中执行；
/// 沙箱调用本身是同步的（execute_for_view_traced 是纯函数），不阻塞 tokio worker。
///
/// **锁的边界**：每次锁 `state.db` 必须显式 `drop`，避免 `apply_charge_rule` 内部
/// `SqliteRuleSource::fetch` 重新 `lock()` 时死锁（`Arc<Mutex<Connection>>` 不可重入）。
pub async fn execute_handler(
    State(state): State<AppState>,
    Json(req): Json<ExecuteRequest>,
) -> ApiResult<Json<ExecuteResponse>> {
    let request_id_str = req.request_id.to_string();
    let request_id_for_audit = request_id_str.clone();

    // 1. 拿锁并查幂等缓存（短锁）
    {
        let conn = state
            .db
            .lock()
            .map_err(|e| ApiError::Internal(format!("DB 互斥锁中毒：{e}")))?;
        if let Some(cached) = get_cached_response(&conn, &request_id_str)
            .map_err(|e| ApiError::Internal(format!("幂等缓存查询失败：{e}")))?
        {
            drop(conn);
            let decision: ChargeDecision =
                serde_json::from_str(&cached.response_json).map_err(|e| {
                    ApiError::Internal(format!(
                        "幂等缓存反序列化失败（request_id={}）：{e}",
                        cached.request_id
                    ))
                })?;
            return Ok(Json(ExecuteResponse {
                decision,
                idempotent_replay: true,
                request_id: request_id_str,
            }));
        }
    }

    // 2. 状态机校验 + 取字节码（短锁）
    //    SqliteRuleSource 内部自己 lock/unlock；**不能**在外部再持锁（Arc<Mutex<...>> 不可重入）
    let bytecode: Vec<u8> = {
        let sqlite = SqliteRuleSource::new(std::sync::Arc::clone(&state.db));
        let (bytecode, status_str) = sqlite
            .fetch_with_status(&req.rule_id, req.version)
            .map_err(|e| match e {
                AdapterError::NotFound { resource, key } => {
                    ApiError::NotFound(format!("规则不存在：{resource}={key}"))
                }
                other => ApiError::Internal(format!("取规则失败：{other}")),
            })?;
        if status_str != "Published" {
            return Err(ApiError::VersionConflict(format!(
                "规则 {}@v{} 当前状态 '{}'，execute 仅接受 Published；请先调 publish 端点（task 27）或用 dryrun 试运行",
                req.rule_id,
                req.version.value(),
                status_str
            )));
        }
        bytecode
    };

    // 3. 二次 verifier（防御 helper 注册表 / 字段白名单变化）
    let allowlist = FieldAllowlist::from_iter(req.allow_fields.iter().copied());
    if let Err(e) = verify_with_allowlist(&bytecode, &allowlist) {
        if matches!(
            e,
            crate::engine::verifier::VerifierError::FieldNotAllowed { .. }
        ) {
            return Err(ApiError::FieldNotAllowed(e.to_string()));
        }
        return Err(ApiError::VerifierReject(e.to_string()));
    }

    // 4. 构造 ChargeRequest（参数校验已并入）
    let charge_req = req.context.into_charge_request(req.baseline_cents)?;

    // 5. 构造 ChargeApplyService（SqliteRuleSource 持有 Arc<Mutex<Connection>>，
    //    但**不持锁**——apply_charge_rule 内部每次操作自己 lock/unlock）
    let rules: std::sync::Arc<dyn crate::adapters::settlement::RuleProgramSource> =
        std::sync::Arc::new(SqliteRuleSource::new(std::sync::Arc::clone(&state.db)));
    // SettlementService：空账户表 → 所有 visit_id 触发 NotFound → apply_charge_rule
    // 自动折成 action=alert + reject_reason（spec 闭维度「预交金不可静默推进」）。
    // 真实生产环境由 task 28 main.rs 装配真实 SettlementService 实例。
    let settlement: std::sync::Arc<dyn crate::adapters::settlement::SettlementService> =
        std::sync::Arc::new(
            MockSettlementService::from_balance_map(std::collections::HashMap::new()).map_err(
                |e: AdapterError| ApiError::Internal(format!("settlement 启动失败：{e}")),
            )?,
        );

    let service = ChargeApplyService::new(rules, settlement)
        .with_helpers(state.helpers.as_ref().clone())
        .with_allowlist(allowlist)
        .with_max_steps(state.max_steps);

    let mut decision = service
        .apply_charge_rule(&charge_req, &req.rule_id, req.version)
        .map_err(|e| ApiError::Internal(format!("apply_charge_rule 返回 Err（不应发生）：{e}")))?;

    // 6. 写 audit_traces（短锁）
    let audit_action = match decision.action {
        DecisionAction::Charge => AuditAction::Charge,
        DecisionAction::Refund => AuditAction::Refund,
        DecisionAction::Alert => AuditAction::Alert,
    };
    let mut audit_record = AuditRecord::with_new_trace_id(
        req.rule_id,
        req.version,
        audit_action,
        decision.amount_cents.value(),
    )
    .with_request_id(request_id_for_audit.clone())
    .with_opc(OP_EXIT as u32)
    .with_adopted(decision.adopted)
    .with_helper_calls(decision.helper_calls as i32);

    // alert 场景把 reject_reason 写入 reason 列（与 failure policy 行为一致）
    if decision.action == DecisionAction::Alert {
        if let Some(reason) = decision.reject_reason.clone() {
            audit_record = audit_record.with_reason(reason);
        }
    }

    {
        let conn = state
            .db
            .lock()
            .map_err(|e| ApiError::Internal(format!("DB 互斥锁中毒：{e}")))?;
        write_audit(&conn, &audit_record)
            .map_err(|e| ApiError::Internal(format!("写审计失败：{e}")))?;
        decision = decision.with_audit_ref(audit_record.trace_id.clone());

        // 7. 序列化并存幂等缓存（同一锁内完成，避免竞态）
        let response_json = serde_json::to_string(&decision)
            .map_err(|e| ApiError::Internal(format!("ChargeDecision JSON 序列化失败：{e}")))?;
        let cache_record = IdempotencyRecord::new(
            request_id_str.clone(),
            req.rule_id,
            req.version,
            response_json,
        );
        store_response(&conn, &cache_record)
            .map_err(|e| ApiError::Internal(format!("幂等缓存写入失败：{e}")))?;
    }

    Ok(Json(ExecuteResponse {
        decision,
        idempotent_replay: false,
        request_id: request_id_str,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytecode::{Insn, OP_LOAD_PRICE, OP_MUL_PERCENT};
    use crate::store::db::open as open_db;
    use crate::store::rules::{insert, RuleRecord, RuleStatus};
    use crate::MoneyCents;
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use axum::Router;
    use std::collections::HashMap;
    use tempfile::tempdir;
    use tower::ServiceExt;

    /// 构造合法收费规则：取价(item_code) → 80% → EXIT。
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

    /// 装载一条 Published 规则并返回 (AppState, rule_id, version, tempdir)
    fn fresh_state_with_published_rule() -> (AppState, RuleId, Version, tempfile::TempDir) {
        let dir = tempdir().expect("tempdir");
        let conn = open_db(dir.path().join("sandbox.db")).expect("open_db");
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

        let rid = RuleId::new();
        let version = Version(1);
        let bytecode = valid_charge_prog();
        let record = RuleRecord {
            rule_id: rid,
            version,
            status: RuleStatus::Published,
            bytecode: bytecode.clone(),
            bytecode_hash: "hash-test".into(),
            author: "物价员-测试".into(),
            published_at: "2026-08-14T00:00:00Z".into(),
            retired_at: String::new(),
            audit_log_ref: String::new(),
            prev_version: None,
        };
        // Use store::rules::insert via the SAME connection wrapped in state.db
        let conn_lock = state.db.lock().expect("lock for insert");
        insert(&conn_lock, &record).expect("insert rule");
        drop(conn_lock);
        (state, rid, version, dir)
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

    fn build_request(
        request_id: &RequestId,
        rule_id: &RuleId,
        version: Version,
        allow_fields: Vec<u32>,
        visit_id: u64,
        item_code: u64,
        baseline_cents: i64,
    ) -> serde_json::Value {
        serde_json::json!({
            "request_id": request_id.to_string(),
            "rule_id": rule_id.to_string(),
            "version": version.value(),
            "allow_fields": allow_fields,
            "baseline_cents": baseline_cents,
            "context": {
                "kind": "charge",
                "visit_id": visit_id,
                "item_code": item_code,
                "price_version": 7,
                "insurance_category": 1
            }
        })
    }

    #[tokio::test]
    async fn execute_returns_charge_for_valid_published_rule() {
        // 正常路径：Published + 合法字节码 + stub helpers → 沙箱算出应收 charge
        let (state, rid, version, _dir) = fresh_state_with_published_rule();
        let app = Router::new()
            .route("/execute", axum::routing::post(execute_handler))
            .with_state(state);

        let req_id = RequestId::new();
        let body = build_request(&req_id, &rid, version, vec![2u32, 3, 4], 70001, 1001, 0);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/execute")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = to_bytes(resp.into_body(), 8192).await.unwrap();
        let resp_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();

        // stub_price(item_code=1001) = 10010；80% = 8008；baseline=0 → charge
        assert_eq!(resp_json["action"], "charge");
        assert_eq!(resp_json["idempotent_replay"], false);
        assert_eq!(resp_json["amount_cents"], 8_008);
        assert_eq!(resp_json["adopted"], false);
        assert!(resp_json["audit_ref"].as_str().is_some());
        assert_eq!(resp_json["helper_calls"], 1);
        assert_eq!(resp_json["steps"], 3);
    }

    #[tokio::test]
    async fn execute_returns_409_when_rule_not_published() {
        // 装载 Draft 态规则 → execute 应 409
        let dir = tempdir().expect("tempdir");
        let conn = open_db(dir.path().join("sandbox.db")).expect("open_db");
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

        let rid = RuleId::new();
        let record = RuleRecord {
            rule_id: rid,
            version: Version(1),
            status: RuleStatus::Draft,
            bytecode: valid_charge_prog(),
            bytecode_hash: "hash-draft".into(),
            author: "test".into(),
            published_at: String::new(),
            retired_at: String::new(),
            audit_log_ref: String::new(),
            prev_version: None,
        };
        let conn_lock = state.db.lock().expect("lock for insert");
        insert(&conn_lock, &record).expect("insert");
        drop(conn_lock);

        let app = Router::new()
            .route("/execute", axum::routing::post(execute_handler))
            .with_state(state);
        let req_id = RequestId::new();
        let body = build_request(&req_id, &rid, Version(1), vec![2u32], 70001, 1001, 0);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/execute")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "version_conflict");
        assert!(body["error"].as_str().unwrap().contains("Published"));
    }

    #[tokio::test]
    async fn execute_returns_404_for_missing_rule() {
        let (state, _rid, _version, _dir) = fresh_state_with_published_rule();
        let app = Router::new()
            .route("/execute", axum::routing::post(execute_handler))
            .with_state(state);

        let unknown_rid = RuleId::new();
        let req_id = RequestId::new();
        let body = build_request(&req_id, &unknown_rid, Version(99), vec![2u32], 70001, 1001, 0);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/execute")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "not_found");
    }

    #[tokio::test]
    async fn execute_idempotent_replay_returns_cached_decision() {
        let (state, rid, version, dir) = fresh_state_with_published_rule();
        let app = Router::new()
            .route("/execute", axum::routing::post(execute_handler))
            .with_state(state);

        let req_id = RequestId::new();
        let body = build_request(&req_id, &rid, version, vec![2u32, 3, 4], 70001, 1001, 0);

        // 首次执行：返回 charge + idempotent_replay=false
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/execute")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let b1 = to_bytes(r1.into_body(), 8192).await.unwrap();
        let j1: serde_json::Value = serde_json::from_slice(&b1).unwrap();
        assert_eq!(j1["idempotent_replay"], false);
        assert_eq!(j1["action"], "charge");

        // 二次重试（同一 request_id）：命中缓存 → idempotent_replay=true
        let r2 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/execute")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let b2 = to_bytes(r2.into_body(), 8192).await.unwrap();
        let j2: serde_json::Value = serde_json::from_slice(&b2).unwrap();
        assert_eq!(j2["idempotent_replay"], true);
        assert_eq!(j2["action"], j1["action"]);
        assert_eq!(j2["audit_ref"], j1["audit_ref"]);
        assert_eq!(j2["amount_cents"], j1["amount_cents"]);

        // 验证 audit_traces 表只写了 1 行（不重复写）
        let conn = open_db(dir.path().join("sandbox.db")).expect("reopen");
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_traces", [], |row| row.get(0))
            .expect("count");
        assert_eq!(count, 1, "二次重试不应重复写 audit_traces");
    }

    #[tokio::test]
    async fn execute_different_request_ids_do_not_collide() {
        // 不同 request_id 必须各自跑一次 → 各自产生 alert + 各自写 audit
        let (state, rid, version, dir) = fresh_state_with_published_rule();
        let app = Router::new()
            .route("/execute", axum::routing::post(execute_handler))
            .with_state(state);

        let req_id_a = RequestId::new();
        let req_id_b = RequestId::new();
        let body_a = build_request(&req_id_a, &rid, version, vec![2u32], 70001, 1001, 0);
        let body_b = build_request(&req_id_b, &rid, version, vec![2u32], 70002, 1002, 0);

        let r_a = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/execute")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body_a).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_a.status(), StatusCode::OK);

        let r_b = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/execute")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body_b).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_b.status(), StatusCode::OK);

        let ba = to_bytes(r_a.into_body(), 8192).await.unwrap();
        let bb = to_bytes(r_b.into_body(), 8192).await.unwrap();
        let ja: serde_json::Value = serde_json::from_slice(&ba).unwrap();
        let jb: serde_json::Value = serde_json::from_slice(&bb).unwrap();
        assert_eq!(ja["idempotent_replay"], false);
        assert_eq!(jb["idempotent_replay"], false);
        // audit_ref 不同
        assert_ne!(ja["audit_ref"], jb["audit_ref"]);

        // 验证 audit_traces 表写入了 2 行（各自独立 request_id 各自执行）
        let conn = open_db(dir.path().join("sandbox.db")).expect("reopen");
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_traces", [], |row| row.get(0))
            .expect("count");
        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn execute_rejects_non_charge_context_kind() {
        let (state, rid, version, _dir) = fresh_state_with_published_rule();
        let app = Router::new()
            .route("/execute", axum::routing::post(execute_handler))
            .with_state(state);

        let req_id = RequestId::new();
        let body = serde_json::json!({
            "request_id": req_id.to_string(),
            "rule_id": rid.to_string(),
            "version": version.value(),
            "allow_fields": [2u32],
            "baseline_cents": 0,
            "context": {
                "kind": "settle",
                "settle_batch_id": 1,
                "item_codes": [1001]
            }
        });

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/execute")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "bad_request");
        assert!(body["error"].as_str().unwrap().contains("charge"));
    }

    #[tokio::test]
    async fn execute_rejects_negative_baseline_cents() {
        let (state, rid, version, _dir) = fresh_state_with_published_rule();
        let app = Router::new()
            .route("/execute", axum::routing::post(execute_handler))
            .with_state(state);

        let req_id = RequestId::new();
        let body = build_request(&req_id, &rid, version, vec![2u32], 70001, 1001, -100);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/execute")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "bad_request");
    }

    #[tokio::test]
    async fn execute_rejects_zero_visit_id() {
        let (state, rid, version, _dir) = fresh_state_with_published_rule();
        let app = Router::new()
            .route("/execute", axum::routing::post(execute_handler))
            .with_state(state);

        let req_id = RequestId::new();
        let body = build_request(&req_id, &rid, version, vec![2u32], 0, 1001, 0);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/execute")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn execute_response_serializes_idempotent_replay_and_decision_fields() {
        // 直接构造 ExecuteResponse 走 serde 验证字段顺序
        let decision = ChargeDecision {
            rule_id: RuleId::new(),
            version: Version(1),
            context_kind: crate::engine::context::ContextKind::Charge,
            visit_id: 70001,
            item_code: 1001,
            action: DecisionAction::Alert,
            amount_cents: MoneyCents(0),
            suggested_cents: MoneyCents(0),
            baseline_cents: MoneyCents(0),
            trace: vec!["step1".into()],
            audit_ref: Some("trace-001".into()),
            bytecode_hash: "hash-001".into(),
            helper_calls: 1,
            steps: 3,
            suggested_by: "sandbox".into(),
            adoption: crate::adapters::settlement::AdoptionState::Suggested,
            adopted: false,
            adopted_by: None,
            requires_manual_confirmation: true,
            fallback_version: None,
            reject_reason: Some("预交金服务不可用".into()),
        };
        let resp = ExecuteResponse {
            decision,
            idempotent_replay: true,
            request_id: "req-test".into(),
        };
        let json = serde_json::to_value(&resp).expect("serialize");
        // 顶层扁平字段
        assert_eq!(json["idempotent_replay"], true);
        assert_eq!(json["request_id"], "req-test");
        // ChargeDecision 字段在 flatten 后平铺
        assert_eq!(json["action"], "alert");
        assert_eq!(json["visit_id"], 70001);
        assert_eq!(json["audit_ref"], "trace-001");
        assert_eq!(json["reject_reason"], "预交金服务不可用");
    }
}
