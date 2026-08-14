//! HTTP 发布 / 回退管理端点。
//!
//! ## 端点
//!
//! - [`publish_handler`]：`POST /rules/{rule_id}/publish`
//!   把当前 Verified 或 DryRun 态规则推进到 Published：
//!
//!   ```text
//!   Verified ──► DryRun ──► Published       （合法路径，完整 dryrun 痕迹）
//!   DryRun   ──► Published                  （已 dryrun，直接发布）
//!   ```
//!
//!   Draft / Published / Retired 调 publish → 409 VersionConflict。
//!
//! - [`rollback_handler`]：`POST /rules/{rule_id}/rollback`
//!   把当前 Published 版本转 Retired，并写入 `prev_version = target_version`：
//!
//!   ```text
//!   Published ──► Retired   (prev_version ← target_version)
//!   ```
//!
//!   target_version 必须 Verified / DryRun / Published 之一，且必须 < current_version；
//!   Retired / Draft / 缺失 / 不满足 version 约束 → 409 VersionConflict。
//!
//! ## 流水线
//!
//! ### publish
//!
//! 1. `store::rules::fetch(rule_id, version)` —— 不存在 → 404
//! 2. 状态机校验：当前为 Verified 或 DryRun；否则 → 409
//! 3. 二次 verifier（防御 helper 注册表 / 字段白名单变化）—— 拒收 → 422
//! 4. 若当前为 Verified：`set_status(Verified → DryRun)` → `set_status(DryRun → Published)`
//! 5. 若当前为 DryRun：`set_status(DryRun → Published)` 一步
//! 6. UPDATE `published_at` 为当前时间戳（ISO 8601 字符串）
//! 7. 写一行 `audit_traces`（action=charge / amount=0 / reason="publish: 规则版本发布"）
//! 8. 返 200 + `PublishResponse`
//!
//! ### rollback
//!
//! 1. `store::rules::fetch(rule_id, current_version)` —— 不存在 → 404
//! 2. 状态机校验：当前必须 Published；否则 → 409
//! 3. 校验 target_version：必须存在且 status ∈ {Verified, DryRun, Published}
//!    且 target_version < current_version；否则 → 409
//! 4. `retire_and_link_prev(rule_id, current_version, target_version)` —— 原子写入 Retired +
//!    prev_version
//! 5. 写一行 `audit_traces`（action=alert / reason=`rollback: v3 → v1`）
//! 6. 返 200 + `RollbackResponse`
//!
//! ## 与 CLAUDE.md 的对齐
//!
//! - **不静默推进 / 不静默回退**：rollback 把审计写入 alert 通道，便于信息科 / 医保办追踪
//!   "这条规则曾被回退过"，避免飞检材料里"这条规则一直 Published"的错觉。
//! - **不支持已 Retired 版本直接复活**：`Retired → Published` 在 [`rules::transition`] 中
//!   属非法迁移；如需复活须重新装载一条新版本（task 14 流程）。
//! - **published_at / retired_at 与审计 ts 同步**：让"规则当前在哪一态、什么时刻"可
//!   在不打开 `audit_traces` 表的前提下直接 SELECT 出来。

use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::engine::verifier::{verify_with_allowlist, FieldAllowlist, VerifierError};
use crate::ids::{RuleId, Version};
use crate::store::audit::{write_audit, AuditAction, AuditRecord};
use crate::store::rules::{self, RuleStatus, StatusChangeError};

use super::error::{ApiError, ApiResult};
use super::state::AppState;

// ============================================================================
// POST /rules/{rule_id}/publish
// ============================================================================

/// POST /rules/{rule_id}/publish 请求体。
///
/// 发布是「按 (rule_id, version)」定位的——URL 里 `{rule_id}` 指定规则，
/// 请求体里 `version` 指定具体版本。
#[derive(Debug, Deserialize)]
pub struct PublishRequest {
    /// 规则版本（≥1）。
    pub version: Version,
    /// 字段白名单（与 dryrun / load 时一致）。
    #[serde(default)]
    pub allow_fields: Vec<u32>,
}

/// POST /rules/{rule_id}/publish 响应体（200 OK）。
#[derive(Debug, Serialize)]
pub struct PublishResponse {
    pub rule_id: RuleId,
    pub version: Version,
    /// 发布后状态，固定为 `"Published"`。
    pub status: String,
    /// 发布时刻的 Unix-seconds 字符串（与 audit_traces.ts 对齐）。
    pub published_at: String,
    /// 状态机迁移路径（中文可读）："Verified → DryRun → Published" / "DryRun → Published"。
    pub transition_path: String,
    pub message: String,
}

/// POST /rules/{rule_id}/publish 处理器。
///
/// 流水线见模块顶部注释。
pub async fn publish_handler(
    State(state): State<AppState>,
    Path(rule_id): Path<RuleId>,
    Json(req): Json<PublishRequest>,
) -> ApiResult<Json<PublishResponse>> {
    let db = state.db.lock().map_err(|e| ApiError::Internal(format!("DB 互斥锁中毒：{e}")))?;

    // 1. 取规则
    let record = rules::fetch(&db, &rule_id, req.version)?
        .ok_or_else(|| ApiError::NotFound(format!(
            "规则 {}@v{} 不存在（请先装载）",
            rule_id,
            req.version.value()
        )))?;

    let current_status = record.status;

    // 2. 状态机校验：仅 Verified / DryRun 可调 publish
    if !matches!(current_status, RuleStatus::Verified | RuleStatus::DryRun) {
        return Err(ApiError::VersionConflict(format!(
            "规则 {}@v{} 当前状态 '{}'，publish 仅接受 Verified / DryRun；请先调 dryrun 试运行或重新装载",
            rule_id,
            req.version.value(),
            current_status
        )));
    }

    // 3. 二次 verifier（防御 helper 注册表 / 字段白名单变化导致 publish 后被 execute 兜底拒收）
    let allowlist = FieldAllowlist::from_iter(req.allow_fields.iter().copied());
    if let Err(e) = verify_with_allowlist(&record.bytecode, &allowlist) {
        if matches!(e, VerifierError::FieldNotAllowed { .. }) {
            return Err(ApiError::FieldNotAllowed(e.to_string()));
        }
        return Err(ApiError::VerifierReject(e.to_string()));
    }

    // 4+5. 状态机迁移
    let transition_path = match current_status {
        RuleStatus::Verified => {
            // Verified → DryRun → Published
            rules::set_status(&db, &rule_id, req.version, RuleStatus::DryRun)
                .map_err(map_status_change_error)?
                .ok_or_else(|| ApiError::VersionConflict(format!(
                    "规则 {}@v{} 不存在（race condition）",
                    rule_id,
                    req.version.value()
                )))?;
            rules::set_status(&db, &rule_id, req.version, RuleStatus::Published)
                .map_err(map_status_change_error)?
                .ok_or_else(|| ApiError::VersionConflict(format!(
                    "规则 {}@v{} 不存在（race condition）",
                    rule_id,
                    req.version.value()
                )))?;
            "Verified → DryRun → Published".to_string()
        }
        RuleStatus::DryRun => {
            // DryRun → Published
            rules::set_status(&db, &rule_id, req.version, RuleStatus::Published)
                .map_err(map_status_change_error)?
                .ok_or_else(|| ApiError::VersionConflict(format!(
                    "规则 {}@v{} 不存在（race condition）",
                    rule_id,
                    req.version.value()
                )))?;
            "DryRun → Published".to_string()
        }
        // 上面 if 已拦住 Draft / Published / Retired；这里 unreachable
        other => {
            return Err(ApiError::VersionConflict(format!(
                "publish 路径不应到达状态 '{other}'（内部防御）"
            )));
        }
    };

    // 6. 写 published_at
    let published_at = now_unix_seconds();
    db.execute(
        "UPDATE rules SET published_at = ?3 WHERE rule_id = ?1 AND version = ?2",
        rusqlite::params![
            rule_id.to_string(),
            req.version.value(),
            published_at.clone()
        ],
    )
    .map_err(|e| ApiError::Internal(format!("写 published_at 失败：{e}")))?;

    // 7. 写审计
    let audit_record = AuditRecord::with_new_trace_id(
        rule_id,
        req.version,
        AuditAction::Charge,
        0,
    )
    .with_opc(0x90)
    .with_reason(format!(
        "publish: {} 路径，published_at={}",
        transition_path, published_at
    ));
    write_audit(&db, &audit_record)
        .map_err(|e| ApiError::Internal(format!("写审计失败：{e}")))?;
    drop(db);

    // 8. 响应
    let message = format!(
        "规则 {}@v{} 已发布（{}）；HIS 主流程可采纳此版本的建议值",
        rule_id,
        req.version.value(),
        transition_path
    );
    Ok(Json(PublishResponse {
        rule_id,
        version: req.version,
        status: RuleStatus::Published.as_str().to_string(),
        published_at,
        transition_path,
        message,
    }))
}

// ============================================================================
// POST /rules/{rule_id}/rollback
// ============================================================================

/// POST /rules/{rule_id}/rollback 请求体。
///
/// `target_version` 是被替换的"上一版本"——rollback 不是把规则回到 target_version
/// 本身，而是把当前版本转 Retired 并记录 `prev_version = target_version`。
#[derive(Debug, Deserialize)]
pub struct RollbackRequest {
    /// 当前版本号（URL 里 `{rule_id}` + 请求体 `current_version` 共同定位）。
    pub current_version: Version,
    /// 被替换的目标版本号（必须 Verified / DryRun / Published 之一，且 < current_version）。
    pub target_version: Version,
    /// 操作员（写审计 reason 字段；空字符串也允许）。
    #[serde(default)]
    pub operator: String,
}

/// POST /rules/{rule_id}/rollback 响应体（200 OK）。
#[derive(Debug, Serialize)]
pub struct RollbackResponse {
    pub rule_id: RuleId,
    /// rollback 后 current_version 的状态——固定为 `"Retired"`。
    pub current_version: Version,
    pub current_status: String,
    /// 被替换的上一版本号（写入 rules.prev_version）。
    pub target_version: Version,
    /// current_version 转入 Retired 的时间戳（Unix-seconds 字符串）。
    pub retired_at: String,
    /// 被替换的目标版本号在 publish 后将进入 Published 态——本字段给出"建议提级版本号"。
    /// 若 target_version 当前为 Retired / Draft，本字段照填但 caller 应注意重新装载。
    pub promote_target_to: String,
    pub message: String,
}

/// POST /rules/{rule_id}/rollback 处理器。
///
/// 流水线见模块顶部注释。
pub async fn rollback_handler(
    State(state): State<AppState>,
    Path(rule_id): Path<RuleId>,
    Json(req): Json<RollbackRequest>,
) -> ApiResult<Json<RollbackResponse>> {
    if req.current_version == req.target_version {
        return Err(ApiError::BadRequest(format!(
            "current_version 与 target_version 不能相同（current=v{}, target=v{}）",
            req.current_version.value(),
            req.target_version.value()
        )));
    }
    if req.target_version >= req.current_version {
        return Err(ApiError::BadRequest(format!(
            "target_version 必须严格小于 current_version（current=v{}, target=v{}）",
            req.current_version.value(),
            req.target_version.value()
        )));
    }

    let db = state.db.lock().map_err(|e| ApiError::Internal(format!("DB 互斥锁中毒：{e}")))?;

    // 1. 取当前版本记录
    let current = rules::fetch(&db, &rule_id, req.current_version)?
        .ok_or_else(|| ApiError::NotFound(format!(
            "规则 {}@v{} 不存在（请先装载）",
            rule_id,
            req.current_version.value()
        )))?;

    // 2. 状态机校验：当前必须 Published
    if current.status != RuleStatus::Published {
        return Err(ApiError::VersionConflict(format!(
            "规则 {}@v{} 当前状态 '{}'，rollback 仅接受 Published",
            rule_id,
            req.current_version.value(),
            current.status
        )));
    }

    // 3. 校验 target_version：必须存在且 status ∈ {Verified, DryRun, Published}，
    //    且 target_version < current_version（上面已检）；
    //    不允许 Retired / Draft 直接复活（spec 要求）
    let target = rules::fetch(&db, &rule_id, req.target_version)?
        .ok_or_else(|| ApiError::NotFound(format!(
            "目标版本 {}@v{} 不存在",
            rule_id,
            req.target_version.value()
        )))?;
    if !matches!(
        target.status,
        RuleStatus::Verified | RuleStatus::DryRun | RuleStatus::Published
    ) {
        return Err(ApiError::VersionConflict(format!(
            "目标版本 {}@v{} 状态 '{}' 不能作为回退目标（仅 Verified / DryRun / Published 可作为上一版本）",
            rule_id,
            req.target_version.value(),
            target.status
        )));
    }

    // 4. 原子写入 Retired + prev_version
    rules::retire_and_link_prev(&db, &rule_id, req.current_version, req.target_version)
        .map_err(|e| ApiError::Internal(format!("写入 Retired 失败：{e}")))?;

    // 取回 retired_at 时间戳（retire_and_link_prev 内部已写入；再 fetch 一次拿值）
    let retired_at = rules::fetch(&db, &rule_id, req.current_version)
        .map_err(|e| ApiError::Internal(format!("fetch retired 失败：{e}")))?
        .and_then(|r| if r.retired_at.is_empty() { None } else { Some(r.retired_at) })
        .unwrap_or_else(now_unix_seconds);

    // 5. 写审计（action=alert，让信息科 / 医保办知道这条规则曾被回退）
    let operator_suffix = if req.operator.is_empty() {
        String::new()
    } else {
        format!("，operator={}", req.operator)
    };
    let audit_record = AuditRecord::with_new_trace_id(
        rule_id,
        req.current_version,
        AuditAction::Alert,
        0,
    )
    .with_opc(0x90)
    .with_reason(format!(
        "rollback: v{} → v{}，prev_version=v{}{}",
        req.current_version.value(),
        req.target_version.value(),
        req.target_version.value(),
        operator_suffix
    ));
    write_audit(&db, &audit_record)
        .map_err(|e| ApiError::Internal(format!("写审计失败：{e}")))?;
    drop(db);

    // 6. 响应
    let promote_hint = match target.status {
        RuleStatus::Verified | RuleStatus::DryRun => {
            format!(
                "请调 publish 端点把 {}@v{} 从 {} 提级到 Published（或重新装载更高版本）",
                rule_id,
                req.target_version.value(),
                target.status
            )
        }
        RuleStatus::Published => {
            // target 已是 Published——rollback 后 HIS 主流程应改为采纳 target_version；
            // 本字段给的是"无需再调 publish"的提示
            format!(
                "{}@v{} 已是 Published；HIS 主流程应改采纳此版本（rollback 后 current 已 Retired）",
                rule_id,
                req.target_version.value()
            )
        }
        // 上面 matches! 已拦住 Retired / Draft
        _ => unreachable!(),
    };

    let message = format!(
        "规则 {}@v{} 已回退：当前版本转 Retired，prev_version=v{}；{}",
        rule_id,
        req.current_version.value(),
        req.target_version.value(),
        promote_hint
    );
    Ok(Json(RollbackResponse {
        rule_id,
        current_version: req.current_version,
        current_status: RuleStatus::Retired.as_str().to_string(),
        target_version: req.target_version,
        retired_at,
        promote_target_to: promote_hint,
        message,
    }))
}

// ============================================================================
// 内部 helper
// ============================================================================

/// 把 [`StatusChangeError`] 映射到 HTTP 错误语义。
///
/// - `Db` → 500（持久化层异常）
/// - `Transition(InvalidTransition)` → 409（状态机非法迁移——race condition）
/// - `NotFound` → 404
fn map_status_change_error(e: StatusChangeError) -> ApiError {
    match e {
        StatusChangeError::Db(db_err) => ApiError::Internal(format!("持久化层异常：{db_err}")),
        StatusChangeError::Transition(t) => ApiError::VersionConflict(format!(
            "状态机非法迁移：{t}（并发或 race condition；请刷新后重试）"
        )),
        StatusChangeError::NotFound { rule_id, version } => ApiError::NotFound(format!(
            "规则 {}@v{} 不存在（并发或 race condition）",
            rule_id,
            version.value()
        )),
    }
}

/// 取当前 Unix-seconds 字符串（与 `store::audit::now_iso8601` / `store::rules::now_iso8601` 同源；
/// 不引入 chrono 依赖）。
fn now_unix_seconds() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytecode::{Insn, OP_EXIT, OP_LOAD_PRICE, OP_MUL_PERCENT};
    use crate::store::db::open as open_db;
    use crate::store::rules::{insert, RuleRecord};
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use axum::Router;
    use std::collections::HashMap;
    use tempfile::tempdir;
    use tower::ServiceExt;

    /// 构造合法收费规则：取价(item_code=2) → 80% → EXIT。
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
        let state = AppState::new(conn, HashMap::new(), 1_000_000);
        (state, dir)
    }

    /// 装载一条 Draft 规则（含 allow_fields），返回 (state, rid, version)。
    fn load_draft_rule(
        state: &AppState,
        rule_id: RuleId,
        version: Version,
        allow_fields: Vec<u32>,
    ) {
        let conn = state.db.lock().expect("lock");
        let rec = RuleRecord {
            rule_id,
            version,
            status: RuleStatus::Draft,
            bytecode: valid_charge_prog(),
            bytecode_hash: "hash-pub".into(),
            author: "物价员-测试".into(),
            published_at: String::new(),
            retired_at: String::new(),
            audit_log_ref: String::new(),
            prev_version: None,
        };
        insert(&conn, &rec).expect("insert");
        drop(conn);

        // 二次 verifier 通过：FieldAllowlist 必须含 byte_code=2 (field_id=2)
        let allowlist = FieldAllowlist::from_iter(allow_fields.iter().copied());
        verify_with_allowlist(&rec.bytecode, &allowlist)
            .expect("secondary verifier");
    }

    /// 走 load → dryrun → 让调用方拿到 DryRun 态。
    /// 用直接 UPDATE 而不是走 HTTP / dryrun 端点：单元测试只关心 publish/rollback 状态机，
    /// 不耦合 dryrun 端的字段白名单 + context 形态。
    fn force_status(state: &AppState, rule_id: RuleId, version: Version, status: RuleStatus) {
        let conn = state.db.lock().expect("lock");
        crate::store::rules::update_status(&conn, &rule_id, version, status).expect("update");
        drop(conn);
    }

    fn build_publish_body(version: Version, allow_fields: Vec<u32>) -> serde_json::Value {
        serde_json::json!({
            "version": version.value(),
            "allow_fields": allow_fields,
        })
    }

    fn build_rollback_body(
        current_version: Version,
        target_version: Version,
        operator: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "current_version": current_version.value(),
            "target_version": target_version.value(),
            "operator": operator,
        })
    }

    fn open_state_db(state_dir: &tempfile::TempDir) -> rusqlite::Connection {
        open_db(state_dir.path().join("sandbox.db")).expect("reopen")
    }

    // ============================================================
    // publish 路径
    // ============================================================

    #[tokio::test]
    async fn publish_advances_dryrun_to_published_and_writes_audit() {
        // 装载 → force DryRun → publish → 期望：Published + published_at 写入 + audit
        let (state, dir) = fresh_state();
        let rid = RuleId::new();
        load_draft_rule(&state, rid, Version(1), vec![2u32, 3, 4]);
        force_status(&state, rid, Version(1), RuleStatus::DryRun);

        let app = Router::new()
            .route(
                "/rules/:rule_id/publish",
                axum::routing::post(publish_handler),
            )
            .with_state(state.clone());

        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/publish", rid))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&build_publish_body(
                Version(1),
                vec![2u32, 3, 4],
            )).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["status"], "Published");
        assert_eq!(body["transition_path"], "DryRun → Published");
        assert!(body["published_at"].as_str().unwrap().len() > 0);

        // DB 校验：status='Published' + published_at 非空
        let conn = open_state_db(&dir);
        let record = rules::fetch(&conn, &rid, Version(1)).expect("fetch").expect("present");
        assert_eq!(record.status, RuleStatus::Published);
        assert!(!record.published_at.is_empty(), "published_at 应已写入");

        // audit_traces 落了一行：action=charge / amount=0 / reason 含 publish
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_traces", [], |row| row.get(0))
            .expect("count");
        assert_eq!(count, 1, "publish 应落 1 条审计");
        let reason: String = conn
            .query_row(
                "SELECT reason FROM audit_traces WHERE rule_id = ?1 AND version = ?2",
                rusqlite::params![rid.to_string(), 1],
                |row| row.get(0),
            )
            .expect("reason");
        assert!(reason.contains("publish"), "审计 reason 应含 publish 字样");
    }

    #[tokio::test]
    async fn publish_advances_verified_via_dryrun_path() {
        // 装载 → force Verified → publish → 期望：Verified → DryRun → Published
        let (state, dir) = fresh_state();
        let rid = RuleId::new();
        load_draft_rule(&state, rid, Version(1), vec![2u32, 3, 4]);
        force_status(&state, rid, Version(1), RuleStatus::Verified);

        let app = Router::new()
            .route(
                "/rules/:rule_id/publish",
                axum::routing::post(publish_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/publish", rid))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&build_publish_body(Version(1), vec![2u32, 3, 4])).unwrap(),
            ))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["transition_path"], "Verified → DryRun → Published");

        // DB 校验：终态 Published
        let conn = open_state_db(&dir);
        let record = rules::fetch(&conn, &rid, Version(1)).expect("fetch").expect("present");
        assert_eq!(record.status, RuleStatus::Published);
    }

    #[tokio::test]
    async fn publish_rejects_draft_with_409() {
        // Draft 调 publish 必须 409（必须先 dryrun）
        let (state, _dir) = fresh_state();
        let rid = RuleId::new();
        load_draft_rule(&state, rid, Version(1), vec![2u32, 3, 4]);
        // 不 force status → 当前 Draft

        let app = Router::new()
            .route(
                "/rules/:rule_id/publish",
                axum::routing::post(publish_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/publish", rid))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&build_publish_body(Version(1), vec![2u32, 3, 4])).unwrap(),
            ))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);

        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "version_conflict");
        assert!(body["error"].as_str().unwrap().contains("Draft"));
    }

    #[tokio::test]
    async fn publish_rejects_already_published_with_409() {
        // 已 Published 调 publish → 409（避免重复审计）
        let (state, _dir) = fresh_state();
        let rid = RuleId::new();
        load_draft_rule(&state, rid, Version(1), vec![2u32, 3, 4]);
        force_status(&state, rid, Version(1), RuleStatus::Published);

        let app = Router::new()
            .route(
                "/rules/:rule_id/publish",
                axum::routing::post(publish_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/publish", rid))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&build_publish_body(Version(1), vec![2u32, 3, 4])).unwrap(),
            ))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn publish_returns_404_for_missing_rule() {
        let (state, _dir) = fresh_state();
        let app = Router::new()
            .route(
                "/rules/:rule_id/publish",
                axum::routing::post(publish_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/publish", RuleId::new()))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&build_publish_body(Version(1), vec![2u32])).unwrap(),
            ))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "not_found");
    }

    #[tokio::test]
    async fn publish_rejects_verifier_failure_during_secondary_check() {
        // DryRun 态但 allow_fields 不含 byte_code 字段 → 二次 verifier 拒收 → 422
        let (state, _dir) = fresh_state();
        let rid = RuleId::new();
        load_draft_rule(&state, rid, Version(1), vec![2u32, 3, 4]);
        force_status(&state, rid, Version(1), RuleStatus::DryRun);

        let app = Router::new()
            .route(
                "/rules/:rule_id/publish",
                axum::routing::post(publish_handler),
            )
            .with_state(state);
        // allow_fields 故意不含 2（OP_LOAD_PRICE 字段 ID=2）
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/publish", rid))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&build_publish_body(Version(1), vec![3u32, 4])).unwrap(),
            ))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "field_not_allowed");
    }

    // ============================================================
    // rollback 路径
    // ============================================================

    #[tokio::test]
    async fn rollback_retires_current_and_writes_prev_version() {
        // v1 → Published, v2 → Published, v3 → Published
        // rollback(v3 → v1)：v3 转 Retired + prev_version=v1
        let (state, dir) = fresh_state();
        let rid = RuleId::new();
        for v in [1u32, 2, 3] {
            load_draft_rule(&state, rid, Version(v), vec![2u32, 3, 4]);
            force_status(&state, rid, Version(v), RuleStatus::Published);
        }

        let app = Router::new()
            .route(
                "/rules/:rule_id/rollback",
                axum::routing::post(rollback_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/rollback", rid))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&build_rollback_body(
                Version(3),
                Version(1),
                "物价员-测试",
            )).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["current_status"], "Retired");
        assert_eq!(body["target_version"], 1);

        // DB 校验
        let conn = open_state_db(&dir);
        let v3 = rules::fetch(&conn, &rid, Version(3)).expect("fetch").expect("present");
        assert_eq!(v3.status, RuleStatus::Retired);
        assert_eq!(v3.prev_version, Some(1), "prev_version 应写入 1");
        assert!(!v3.retired_at.is_empty(), "retired_at 应写入");

        // v1 / v2 保持 Published + prev_version=None（不互相污染）
        let v1 = rules::fetch(&conn, &rid, Version(1)).expect("fetch").expect("present");
        assert_eq!(v1.status, RuleStatus::Published);
        assert_eq!(v1.prev_version, None);
        let v2 = rules::fetch(&conn, &rid, Version(2)).expect("fetch").expect("present");
        assert_eq!(v2.status, RuleStatus::Published);
        assert_eq!(v2.prev_version, None);

        // 审计：rollback 应落 1 条 alert + reason 含 v3 → v1
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_traces", [], |row| row.get(0))
            .expect("count");
        assert_eq!(count, 1);
        let reason: String = conn
            .query_row(
                "SELECT reason FROM audit_traces WHERE rule_id = ?1 AND version = ?2",
                rusqlite::params![rid.to_string(), 3],
                |row| row.get(0),
            )
            .expect("reason");
        assert!(reason.contains("rollback"));
        assert!(reason.contains("v3"));
        assert!(reason.contains("v1"));
        assert!(reason.contains("物价员-测试"));
    }

    #[tokio::test]
    async fn rollback_rejects_when_current_not_published_with_409() {
        // 当前是 DryRun → rollback 拒收
        let (state, _dir) = fresh_state();
        let rid = RuleId::new();
        load_draft_rule(&state, rid, Version(1), vec![2u32, 3, 4]);
        force_status(&state, rid, Version(1), RuleStatus::Published);
        // 装 v2 仅为制造"前一版本"
        load_draft_rule(&state, rid, Version(2), vec![2u32, 3, 4]);
        // 把 v2 设为 DryRun（不是 Published）
        force_status(&state, rid, Version(2), RuleStatus::DryRun);

        // 但 rollback 要求 current=Published；这里 v2 是 DryRun → 拒收
        let app = Router::new()
            .route(
                "/rules/:rule_id/rollback",
                axum::routing::post(rollback_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/rollback", rid))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&build_rollback_body(
                Version(2),
                Version(1),
                "测试员",
            )).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "version_conflict");
        assert!(body["error"].as_str().unwrap().contains("rollback"));
    }

    #[tokio::test]
    async fn rollback_rejects_when_target_not_promotable_with_409() {
        // current=v2 Published, target=v1 Retired → target 不能直接复活
        let (state, _dir) = fresh_state();
        let rid = RuleId::new();
        load_draft_rule(&state, rid, Version(1), vec![2u32, 3, 4]);
        force_status(&state, rid, Version(1), RuleStatus::Retired);
        load_draft_rule(&state, rid, Version(2), vec![2u32, 3, 4]);
        force_status(&state, rid, Version(2), RuleStatus::Published);

        let app = Router::new()
            .route(
                "/rules/:rule_id/rollback",
                axum::routing::post(rollback_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/rollback", rid))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&build_rollback_body(
                Version(2),
                Version(1),
                "测试员",
            )).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "version_conflict");
        // error 描述应解释 Retired 不能作为 target
        let err_msg = body["error"].as_str().unwrap();
        assert!(err_msg.contains("Retired") || err_msg.contains("目标版本"));
    }

    #[tokio::test]
    async fn rollback_rejects_same_version_with_400() {
        let (state, _dir) = fresh_state();
        let rid = RuleId::new();
        load_draft_rule(&state, rid, Version(1), vec![2u32, 3, 4]);
        force_status(&state, rid, Version(1), RuleStatus::Published);

        let app = Router::new()
            .route(
                "/rules/:rule_id/rollback",
                axum::routing::post(rollback_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/rollback", rid))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&build_rollback_body(
                Version(1),
                Version(1),
                "测试员",
            )).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "bad_request");
    }

    #[tokio::test]
    async fn rollback_rejects_target_greater_or_equal_current_with_400() {
        // target >= current 直接前置 400
        let (state, _dir) = fresh_state();
        let rid = RuleId::new();
        load_draft_rule(&state, rid, Version(2), vec![2u32, 3, 4]);
        force_status(&state, rid, Version(2), RuleStatus::Published);

        let app = Router::new()
            .route(
                "/rules/:rule_id/rollback",
                axum::routing::post(rollback_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/rollback", rid))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&build_rollback_body(
                Version(2),
                Version(3),
                "测试员",
            )).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn rollback_returns_404_for_missing_target_version() {
        // current=v2 Published，但 target_version=v1 根本不存在（v1 未装载）
        // target_version=1 < current_version=2 满足前置校验；之后 fetch target → 404
        let (state, _dir) = fresh_state();
        let rid = RuleId::new();
        load_draft_rule(&state, rid, Version(2), vec![2u32, 3, 4]);
        force_status(&state, rid, Version(2), RuleStatus::Published);
        // 故意不装载 v1 → target 缺失

        let app = Router::new()
            .route(
                "/rules/:rule_id/rollback",
                axum::routing::post(rollback_handler),
            )
            .with_state(state);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/rules/{}/rollback", rid))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&build_rollback_body(
                Version(2),
                Version(1),
                "测试员",
            )).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body_bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error_code"], "not_found");
    }
}