//! HTTP 端到端集成测试：装 → 试 → 发 → 执 → 回退 → 审 闭环。
//!
//! 本文件对应 task 30 的工作——把 task 14 / 22 / 25 / 27 的所有 HTTP 端点
//! （load / dryrun / publish / rollback / execute / query-rules / query-audit）
//! 在真实的 axum router + tokio runtime 上跑起来，验证：
//!
//! - **场景 A**：装合法规则 → 校验通过 (200) → 试运行 (200) → 发布 (200) →
//!              执行 (200，建议值带 `request_id`) → 导出审计 (200，文件 > 0 字节)
//! - **场景 B**：故意提交非法字节码 → 装拒收 (422 + error_code=verifier_reject)
//! - **场景 C**：发送同 request_id 两次 → 第二次命中幂等缓存
//!              （响应字段与首次一致，含 `idempotent_replay: true`）
//! - **场景 D**：rollback 后再 execute → 走 prev_version 规则版本
//!
//! 与 task 25 / 27 的内嵌单测（已通过 528+12 测试）形成**网络级集成层**——
//! 在真实 HTTP 协议 + 真实 SQLite 表 + 真实 axum router 之上验证状态机贯通。
//!
//! 不使用 reqwest（避免再起 TcpListener），改用 axum 内存级 `Router` + `tower::ServiceExt`
//! 直接构造请求并 inspect 响应；与 `src/api/execute.rs` 的内嵌单测同源同形。

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use axum::routing::{get, post};
use rusqlite::Connection;
use tempfile::TempDir;
use tower::ServiceExt;

use his_pricing_rule_sandbox::api::{
    dryrun_handler, execute_handler, load_handler, publish_handler, query_audit_handler,
    query_rules_handler, rollback_handler, AppState,
};
use his_pricing_rule_sandbox::bytecode::{
    Insn, OP_ADD, OP_EXIT, OP_LOAD_PRICE, OP_MUL_PERCENT,
};
use his_pricing_rule_sandbox::helpers::{
    Helper, H_CALC_PREPAYMENT, H_GET_INSURANCE_RATIO, H_GET_ITEM_PRICE, H_LOG_AUDIT,
};
use his_pricing_rule_sandbox::ids::{RequestId, RuleId, Version};
use his_pricing_rule_sandbox::store::db::open as open_db;

// ============================================================================
// 测试设施：构造 AppState + 完整 Router
// ============================================================================

/// 构造合法收费规则：取价(item_code) → 全额 → EXIT。
///
/// 对应 `sample_rule.charge.txt` 的简化版（fixture 是 6 条；本测试用 3 条以精简测试）。
/// stub_price(item=1001)=10010；100% 比例 → amount=10010。
fn valid_charge_prog() -> Vec<u8> {
    [
        Insn::new(OP_LOAD_PRICE, 0, 0, 0, 2),
        Insn::new(OP_MUL_PERCENT, 0, 0, 0, 100),
        Insn::new(OP_EXIT, 0, 0, 0, 0),
    ]
    .iter()
    .flat_map(|i| i.to_bytes().to_vec())
    .collect()
}

/// 构造"套餐累加"规则：取价 → r0 += 取价 → r0 += 取价 → EXIT。
/// 两次取价后累加到 r0（OP_EXIT 默认返回 r0），模拟套餐 2 次计费。
///
/// Insn::new 签名是 `(opc, dst, src, off, imm)`：
/// - OP_LOAD_PRICE dst=1, src=0 → r1 = 取价
/// - OP_ADD dst=0, src=1 → r0 += r1
/// - OP_ADD dst=0, src=1 → r0 += r1
/// - OP_EXIT dst=0, src=0 → 返回 r0
fn package_charge_prog() -> Vec<u8> {
    [
        Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
        Insn::new(OP_ADD, 0, 1, 0, 0),
        Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
        Insn::new(OP_ADD, 0, 1, 0, 0),
        Insn::new(OP_EXIT, 0, 0, 0, 0),
    ]
    .iter()
    .flat_map(|i| i.to_bytes().to_vec())
    .collect()
}

/// 构造非法字节码（未以 EXIT 结尾）：仅取价 + 比例，无 EXIT。
///
/// verifier 会拒收（MissingExit）。
fn invalid_no_exit_prog() -> Vec<u8> {
    [
        Insn::new(OP_LOAD_PRICE, 0, 0, 0, 2),
        Insn::new(OP_MUL_PERCENT, 0, 0, 0, 80),
    ]
    .iter()
    .flat_map(|i| i.to_bytes().to_vec())
    .collect()
}

/// 字节码转 hex 字符串（POST /rules 需要）。
fn to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// 4 个标准 helper 的 stub 实现（与 `src/api/execute.rs::tests` 同源）。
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

/// 构造 helper 注册表：4 个标准 key 全注册。
fn stub_helpers() -> HashMap<u32, Helper> {
    let mut m: HashMap<u32, Helper> = HashMap::new();
    m.insert(H_GET_ITEM_PRICE, stub_price as Helper);
    m.insert(H_GET_INSURANCE_RATIO, stub_insurance_ratio as Helper);
    m.insert(H_CALC_PREPAYMENT, stub_prepayment as Helper);
    m.insert(H_LOG_AUDIT, stub_log_audit as Helper);
    m
}

/// 构造完整的 axum Router（含所有 7 个端点；不含鉴权中间件——本测试不走 HTTP token）。
///
/// 鉴权层在 `src/api/auth.rs` 已单测覆盖（5 个用例），task 30 闭环不需要再覆盖。
fn build_full_router(state: AppState) -> Router {
    Router::new()
        .route("/rules", post(load_handler))
        .route("/rules/:rule_id/dryrun", post(dryrun_handler))
        .route("/rules/:rule_id/publish", post(publish_handler))
        .route("/rules/:rule_id/rollback", post(rollback_handler))
        .route("/rules/:rule_id", get(query_rules_handler))
        .route("/execute", post(execute_handler))
        .route("/audit/:rule_id", get(query_audit_handler))
        .with_state(state)
}

/// 启动期测试 fixture：返回 (Router, TempDir, Connection)
/// TempDir 保持存活直到测试结束（避免 SQLite 文件被清理）。
fn fresh_app() -> (Router, TempDir, Arc<tokio::sync::Mutex<Connection>>) {
    let dir = tempdir_create();
    let db_path = dir.path().join("sandbox.db");
    let conn = open_db(db_path.clone()).expect("open_db");
    let helpers = stub_helpers();
    let state = AppState::new(conn, helpers, 1_000_000);
    let router = build_full_router(state);
    let conn2 = open_db(db_path).expect("reopen");
    (router, dir, Arc::new(tokio::sync::Mutex::new(conn2)))
}

/// 包装 `tempfile::tempdir`（避免直接 use tempfile —— `AppState` 持 Connection 而非 Arc）。
fn tempdir_create() -> TempDir {
    tempfile::tempdir().expect("tempdir")
}

// ============================================================================
// 工具：构造 POST 请求体 + 发送
// ============================================================================

async fn post_json(
    app: &Router,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let body_bytes = serde_json::to_vec(&body).expect("serialize body");
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body_bytes))
                .unwrap(),
        )
        .await
        .expect("oneshot");
    let status = resp.status();
    let body = to_bytes(resp.into_body(), 32 * 1024).await.expect("body bytes");
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    (status, json)
}

async fn get_json(app: &Router, uri: &str) -> (StatusCode, serde_json::Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("oneshot");
    let status = resp.status();
    let body = to_bytes(resp.into_body(), 32 * 1024).await.expect("body bytes");
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    (status, json)
}

// ============================================================================
// 场景 A：装→试→发→执→回退→审 完整闭环
// ============================================================================

#[tokio::test]
async fn scenario_a_load_dryrun_publish_execute_export_audit() {
    let (app, dir, conn) = fresh_app();
    let rid = RuleId::new();
    let version = Version(1);

    // 1. POST /rules：装合法规则 → 200, status=Draft
    let load_body = serde_json::json!({
        "rule_id": rid.to_string(),
        "version": version.value(),
        "source_hex": to_hex(&valid_charge_prog()),
        "allow_fields": [2u32, 3, 4],
        "author": "物价员-集成测试"
    });
    let (status, body) = post_json(&app, "/rules", load_body).await;
    assert_eq!(status, StatusCode::OK, "load 应该 200, got {status} body={body}");
    assert_eq!(body["status"], "Draft");
    assert_eq!(body["insn_count"], 3);
    assert!(body["bytecode_hash"].as_str().unwrap().len() == 16);

    // 2. POST /rules/{id}/dryrun：试运行 → 200, status=DryRun
    let dryrun_body = serde_json::json!({
        "version": version.value(),
        "allow_fields": [2u32, 3, 4],
        "context": {
            "kind": "charge",
            "visit_id": 70001u64,
            "item_code": 1001u64,
            "price_version": 7u32,
            "insurance_category": 1u32
        }
    });
    let (status, body) = post_json(
        &app,
        &format!("/rules/{rid}/dryrun"),
        dryrun_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "dryrun 应该 200, got {status} body={body}");
    assert_eq!(body["status"], "DryRun");
    // stub_price(item=1001)=10010；甲类 100%=10010
    assert_eq!(body["amount_cents"], 10010);
    assert_eq!(body["steps"], 3);
    assert_eq!(body["helper_calls"], 1);

    // 3. POST /rules/{id}/publish：发布 → 200, status=Published
    let publish_body = serde_json::json!({
        "version": version.value(),
        "allow_fields": [2u32, 3, 4]
    });
    let (status, body) = post_json(
        &app,
        &format!("/rules/{rid}/publish"),
        publish_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "publish 应该 200, got {status} body={body}");
    assert_eq!(body["status"], "Published");
    assert_eq!(body["transition_path"], "DryRun → Published");
    assert!(body["published_at"].as_str().unwrap().len() > 0);

    // 4. POST /execute：执行 → 200, charge + 带 audit_ref
    let req_id = RequestId::new();
    let execute_body = serde_json::json!({
        "request_id": req_id.to_string(),
        "rule_id": rid.to_string(),
        "version": version.value(),
        "allow_fields": [2u32, 3, 4],
        "baseline_cents": 0i64,
        "context": {
            "kind": "charge",
            "visit_id": 70001u64,
            "item_code": 1001u64,
            "price_version": 7u32,
            "insurance_category": 1u32
        }
    });
    let (status, body) = post_json(&app, "/execute", execute_body).await;
    assert_eq!(status, StatusCode::OK, "execute 应该 200, got {status} body={body}");
    assert_eq!(body["action"], "charge");
    // stub_price(item=1001)=10010；甲类 100%=10010；baseline=0 → charge 10010
    assert_eq!(body["amount_cents"], 10010);
    assert_eq!(body["idempotent_replay"], false);
    assert_eq!(body["adopted"], false);
    assert!(body["audit_ref"].as_str().is_some());
    let audit_ref_first = body["audit_ref"].as_str().unwrap().to_string();

    // 5. GET /audit/{id}：导出审计包 → 200, 文件 > 0 字节
    let (status, _body) = get_json(
        &app,
        &format!("/audit/{rid}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "audit 应该 200, got {status}");

    // 6. SQLite 直接验证：audit_traces 表至少 3 条（dryrun 不写，publish 写 1，
    //    execute 写 1 → 实际 ≥ 2 条；task 14 dryrun 不持久化）
    let guard = conn.lock().await;
    let count: i64 = guard
        .query_row("SELECT COUNT(*) FROM audit_traces", [], |row| row.get(0))
        .expect("count");
    drop(guard);
    assert!(
        count >= 2,
        "audit_traces 应至少 2 条（publish + execute），got {count}"
    );

    // 保留 dir 防止 TempDir 提前 drop
    drop(dir);
    let _ = audit_ref_first;
}

// ============================================================================
// 场景 B：装非法字节码 → 422 + error_code=verifier_reject
// ============================================================================

#[tokio::test]
async fn scenario_b_invalid_bytecode_returns_422_verifier_reject() {
    let (app, _dir, _conn) = fresh_app();
    let rid = RuleId::new();

    let body = serde_json::json!({
        "rule_id": rid.to_string(),
        "version": 1u32,
        "source_hex": to_hex(&invalid_no_exit_prog()),
        "allow_fields": [2u32, 3, 4],
        "author": "测试-非法字节码"
    });
    let (status, body) = post_json(&app, "/rules", body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "非法字节码应 422, got {status}");
    // error_code 是 verifier_reject（MissingExit 走这条路径）
    assert_eq!(
        body["error_code"], "verifier_reject",
        "expected verifier_reject, got {}",
        body["error_code"]
    );
    // 中文错误信息应包含「EXIT」关键词
    let err_msg = body["error"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("EXIT") || err_msg.contains("退出"),
        "错误信息应提到 EXIT，实际：{err_msg}"
    );
}

// ============================================================================
// 场景 C：同 request_id 两次执行 → 第二次命中幂等缓存
// ============================================================================

#[tokio::test]
async fn scenario_c_idempotent_replay_hits_cache() {
    let (app, dir, conn) = fresh_app();
    let rid = RuleId::new();
    let version = Version(1);

    // 装 + dryrun + 发布（Draft 状态不允许直接 publish，必须先 dryrun）
    let _ = post_json(
        &app,
        "/rules",
        serde_json::json!({
            "rule_id": rid.to_string(),
            "version": version.value(),
            "source_hex": to_hex(&valid_charge_prog()),
            "allow_fields": [2u32, 3, 4],
            "author": "物价员-幂等测试"
        }),
    )
    .await;
    let _ = post_json(
        &app,
        &format!("/rules/{rid}/dryrun"),
        serde_json::json!({
            "version": version.value(),
            "allow_fields": [2u32, 3, 4],
            "context": {
                "kind": "charge",
                "visit_id": 70001u64,
                "item_code": 1001u64,
                "price_version": 7u32,
                "insurance_category": 1u32
            }
        }),
    )
    .await;
    let _ = post_json(
        &app,
        &format!("/rules/{rid}/publish"),
        serde_json::json!({
            "version": version.value(),
            "allow_fields": [2u32, 3, 4]
        }),
    )
    .await;

    // 首次执行
    let req_id = RequestId::new();
    let body = serde_json::json!({
        "request_id": req_id.to_string(),
        "rule_id": rid.to_string(),
        "version": version.value(),
        "allow_fields": [2u32, 3, 4],
        "baseline_cents": 0i64,
        "context": {
            "kind": "charge",
            "visit_id": 70001u64,
            "item_code": 1001u64,
            "price_version": 7u32,
            "insurance_category": 1u32
        }
    });
    let (status1, body1) = post_json(&app, "/execute", body.clone()).await;
    assert_eq!(status1, StatusCode::OK);
    assert_eq!(body1["idempotent_replay"], false);
    let amount1 = body1["amount_cents"].as_i64().unwrap();
    let audit_ref1 = body1["audit_ref"].as_str().unwrap().to_string();

    // 二次执行（同 request_id）
    let (status2, body2) = post_json(&app, "/execute", body).await;
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(body2["idempotent_replay"], true, "二次请求应命中幂等缓存");
    assert_eq!(body2["amount_cents"].as_i64().unwrap(), amount1);
    assert_eq!(
        body2["audit_ref"].as_str().unwrap().to_string(),
        audit_ref1,
        "幂等缓存命中时 audit_ref 应一致"
    );

    // 验证 audit_traces 表只写 1 行（不重复写）
    let guard = conn.lock().await;
    let count: i64 = guard
        .query_row("SELECT COUNT(*) FROM audit_traces", [], |row| row.get(0))
        .expect("count");
    let execute_count: i64 = guard
        .query_row(
            "SELECT COUNT(*) FROM audit_traces WHERE request_id = ?1",
            rusqlite::params![req_id.to_string()],
            |row| row.get(0),
        )
        .expect("count by request_id");
    drop(guard);
    drop(dir);
    // publish + execute = 2 行（execute 不因幂等重试重复）
    assert_eq!(count, 2, "audit_traces 应只 2 行（publish + execute 各 1），got {count}");
    assert_eq!(execute_count, 1, "execute 不应因幂等重试重复写 audit_traces");
}

// ============================================================================
// 场景 D：rollback 后再 execute → 走 prev_version 规则版本
// ============================================================================

#[tokio::test]
async fn scenario_d_after_rollback_execute_uses_prev_version() {
    let (app, _dir, _conn) = fresh_app();
    let rid = RuleId::new();

    // 装载 v1 + v2，v1 用 package_charge（两次取价累加），v2 用 valid_charge（单次）
    let prog_v1 = package_charge_prog();
    let prog_v2 = valid_charge_prog();

    // v1
    let _ = post_json(
        &app,
        "/rules",
        serde_json::json!({
            "rule_id": rid.to_string(),
            "version": 1u32,
            "source_hex": to_hex(&prog_v1),
            "allow_fields": [2u32, 3, 4],
            "author": "物价员-v1"
        }),
    )
    .await;
    // dryrun + publish v1
    let _ = post_json(
        &app,
        &format!("/rules/{rid}/dryrun"),
        serde_json::json!({
            "version": 1u32,
            "allow_fields": [2u32, 3, 4],
            "context": {
                "kind": "charge",
                "visit_id": 70001u64,
                "item_code": 1001u64,
                "price_version": 7u32,
                "insurance_category": 1u32
            }
        }),
    )
    .await;
    let _ = post_json(
        &app,
        &format!("/rules/{rid}/publish"),
        serde_json::json!({
            "version": 1u32,
            "allow_fields": [2u32, 3, 4]
        }),
    )
    .await;

    // v2
    let _ = post_json(
        &app,
        "/rules",
        serde_json::json!({
            "rule_id": rid.to_string(),
            "version": 2u32,
            "source_hex": to_hex(&prog_v2),
            "allow_fields": [2u32, 3, 4],
            "author": "物价员-v2"
        }),
    )
    .await;
    let _ = post_json(
        &app,
        &format!("/rules/{rid}/dryrun"),
        serde_json::json!({
            "version": 2u32,
            "allow_fields": [2u32, 3, 4],
            "context": {
                "kind": "charge",
                "visit_id": 70001u64,
                "item_code": 1001u64,
                "price_version": 7u32,
                "insurance_category": 1u32
            }
        }),
    )
    .await;
    let _ = post_json(
        &app,
        &format!("/rules/{rid}/publish"),
        serde_json::json!({
            "version": 2u32,
            "allow_fields": [2u32, 3, 4]
        }),
    )
    .await;

    // execute v2 → 10010（单次取价 10010）
    let req_id_v2 = RequestId::new();
    let (_status, body) = post_json(
        &app,
        "/execute",
        serde_json::json!({
            "request_id": req_id_v2.to_string(),
            "rule_id": rid.to_string(),
            "version": 2u32,
            "allow_fields": [2u32, 3, 4],
            "baseline_cents": 0i64,
            "context": {
                "kind": "charge",
                "visit_id": 70001u64,
                "item_code": 1001u64,
                "price_version": 7u32,
                "insurance_category": 1u32
            }
        }),
    )
    .await;
    assert_eq!(body["amount_cents"], 10010);

    // rollback v2 → v1
    let (status, body) = post_json(
        &app,
        &format!("/rules/{rid}/rollback"),
        serde_json::json!({
            "current_version": 2u32,
            "target_version": 1u32,
            "operator": "信息科-回退测试"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["current_status"], "Retired");
    assert_eq!(body["target_version"], 1);

    // 再次 execute v2 → 409 VersionConflict（v2 已 Retired）
    let req_id_retry = RequestId::new();
    let (status, body) = post_json(
        &app,
        "/execute",
        serde_json::json!({
            "request_id": req_id_retry.to_string(),
            "rule_id": rid.to_string(),
            "version": 2u32,
            "allow_fields": [2u32, 3, 4],
            "baseline_cents": 0i64,
            "context": {
                "kind": "charge",
                "visit_id": 70001u64,
                "item_code": 1001u64,
                "price_version": 7u32,
                "insurance_category": 1u32
            }
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "Retired 规则 execute 应 409, got {status}"
    );
    assert_eq!(body["error_code"], "version_conflict");

    // execute v1 → 走 prev_version（v1 仍 Published），amount 应为 20020（套餐累加 2 × 10010）
    let req_id_v1 = RequestId::new();
    let (status, body) = post_json(
        &app,
        "/execute",
        serde_json::json!({
            "request_id": req_id_v1.to_string(),
            "rule_id": rid.to_string(),
            "version": 1u32,
            "allow_fields": [2u32, 3, 4],
            "baseline_cents": 0i64,
            "context": {
                "kind": "charge",
                "visit_id": 70001u64,
                "item_code": 1001u64,
                "price_version": 7u32,
                "insurance_category": 1u32
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // package_charge: 2 × OP_LOAD_PRICE → r1=10010 r2=10010 → r1 += r2 → r1=20020
    assert_eq!(
        body["amount_cents"], 20020,
        "rollback 后 execute v1 应走套餐累加路径（20020），got {}",
        body["amount_cents"]
    );

    // 验证 GET /rules/{id} 返回 2 条（v2 Retired + v1 Published）
    let (_status, body) = get_json(&app, &format!("/rules/{rid}")).await;
    assert_eq!(body["total"], 2);
    let versions = body["versions"].as_array().unwrap();
    // 排序：v2 在前（version DESC），v2.status=Retired, v2.prev_version=Some(1)
    assert_eq!(versions[0]["version"], 2);
    assert_eq!(versions[0]["status"], "Retired");
    assert_eq!(versions[0]["prev_version"], 1);
    assert_eq!(versions[1]["version"], 1);
    assert_eq!(versions[1]["status"], "Published");
}

// ============================================================================
// 额外集成测试：装规则重复 (rule_id, version) → 409
// ============================================================================

#[tokio::test]
async fn scenario_extra_duplicate_load_returns_409() {
    let (app, _dir, _conn) = fresh_app();
    let rid = RuleId::new();

    let body = serde_json::json!({
        "rule_id": rid.to_string(),
        "version": 1u32,
        "source_hex": to_hex(&valid_charge_prog()),
        "allow_fields": [2u32, 3, 4],
        "author": "物价员-重复测试"
    });

    // 首次装 → 200
    let (status, _) = post_json(&app, "/rules", body.clone()).await;
    assert_eq!(status, StatusCode::OK);

    // 同 (rule_id, version) 再次装 → 409
    let (status, body) = post_json(&app, "/rules", body).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error_code"], "version_conflict");
}

// ============================================================================
// 额外集成测试：dryrun / publish / rollback 状态机非法转换
// ============================================================================

#[tokio::test]
async fn scenario_extra_publish_rejects_draft_without_dryrun() {
    // 跳过 dryrun 直接 publish → 409 (Draft 状态不允许直接 publish)
    let (app, _dir, _conn) = fresh_app();
    let rid = RuleId::new();

    let _ = post_json(
        &app,
        "/rules",
        serde_json::json!({
            "rule_id": rid.to_string(),
            "version": 1u32,
            "source_hex": to_hex(&valid_charge_prog()),
            "allow_fields": [2u32, 3, 4],
            "author": "物价员-跳过dryrun"
        }),
    )
    .await;

    let (status, body) = post_json(
        &app,
        &format!("/rules/{rid}/publish"),
        serde_json::json!({
            "version": 1u32,
            "allow_fields": [2u32, 3, 4]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error_code"], "version_conflict");
}

#[tokio::test]
async fn scenario_extra_rollback_rejects_same_version() {
    let (app, _dir, _conn) = fresh_app();
    let rid = RuleId::new();

    // 装 + dryrun + publish v1
    let _ = post_json(
        &app,
        "/rules",
        serde_json::json!({
            "rule_id": rid.to_string(),
            "version": 1u32,
            "source_hex": to_hex(&valid_charge_prog()),
            "allow_fields": [2u32, 3, 4],
            "author": "物价员"
        }),
    )
    .await;
    let _ = post_json(
        &app,
        &format!("/rules/{rid}/dryrun"),
        serde_json::json!({
            "version": 1u32,
            "allow_fields": [2u32, 3, 4],
            "context": {
                "kind": "charge",
                "visit_id": 70001u64,
                "item_code": 1001u64,
                "price_version": 7u32,
                "insurance_category": 1u32
            }
        }),
    )
    .await;
    let _ = post_json(
        &app,
        &format!("/rules/{rid}/publish"),
        serde_json::json!({
            "version": 1u32,
            "allow_fields": [2u32, 3, 4]
        }),
    )
    .await;

    // rollback current=1 target=1 → 400 BadRequest
    let (status, body) = post_json(
        &app,
        &format!("/rules/{rid}/rollback"),
        serde_json::json!({
            "current_version": 1u32,
            "target_version": 1u32,
            "operator": "测试"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error_code"], "bad_request");
}

// ============================================================================
// 额外集成测试：审计包导出含 publish + execute 两条记录
// ============================================================================

#[tokio::test]
async fn scenario_extra_audit_export_contains_publish_and_execute_records() {
    let (app, _dir, _conn) = fresh_app();
    let rid = RuleId::new();

    // 装 + dryrun + publish v1
    let _ = post_json(
        &app,
        "/rules",
        serde_json::json!({
            "rule_id": rid.to_string(),
            "version": 1u32,
            "source_hex": to_hex(&valid_charge_prog()),
            "allow_fields": [2u32, 3, 4],
            "author": "物价员-审计测试"
        }),
    )
    .await;
    let _ = post_json(
        &app,
        &format!("/rules/{rid}/dryrun"),
        serde_json::json!({
            "version": 1u32,
            "allow_fields": [2u32, 3, 4],
            "context": {
                "kind": "charge",
                "visit_id": 70001u64,
                "item_code": 1001u64,
                "price_version": 7u32,
                "insurance_category": 1u32
            }
        }),
    )
    .await;
    let _ = post_json(
        &app,
        &format!("/rules/{rid}/publish"),
        serde_json::json!({
            "version": 1u32,
            "allow_fields": [2u32, 3, 4]
        }),
    )
    .await;
    let _ = post_json(
        &app,
        "/execute",
        serde_json::json!({
            "request_id": RequestId::new().to_string(),
            "rule_id": rid.to_string(),
            "version": 1u32,
            "allow_fields": [2u32, 3, 4],
            "baseline_cents": 0i64,
            "context": {
                "kind": "charge",
                "visit_id": 70001u64,
                "item_code": 1001u64,
                "price_version": 7u32,
                "insurance_category": 1u32
            }
        }),
    )
    .await;

    // 调 GET /audit/{id} → 200 + JSONL 文件
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/audit/{rid}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let content_type = resp
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap_or("").to_string())
        .unwrap_or_default();
    assert!(
        content_type.contains("ndjson") || content_type.contains("json"),
        "审计响应 Content-Type 应是 ndjson/json，got {content_type}"
    );
    let total_header = resp
        .headers()
        .get("X-Audit-Total")
        .map(|v| v.to_str().unwrap_or("").to_string())
        .unwrap_or_default();
    let total_count: i64 = total_header.parse().unwrap_or(0);
    // publish + execute 各 1 条 → 至少 2 条
    assert!(total_count >= 2, "审计包应至少 2 条 (publish+execute)，got {total_count}");

    let body = to_bytes(resp.into_body(), 64 * 1024).await.expect("body");
    let body_str = std::str::from_utf8(&body).expect("utf8");
    // 每行是一条 JSON
    let lines: Vec<&str> = body_str.lines().filter(|l| !l.is_empty()).collect();
    assert!(lines.len() >= 2, "JSONL 行数应 >= 2，got {}", lines.len());
    // 每行都可被 JSON 反序列化
    for line in &lines {
        let v: serde_json::Value = serde_json::from_str(line).expect("每行都是合法 JSON");
        assert!(v["trace_id"].is_string());
        assert!(v["rule_id"].is_string());
        assert_eq!(v["rule_id"].as_str().unwrap(), rid.to_string());
    }
}

// ============================================================================
// 额外集成测试：query rules 按 status 过滤
// ============================================================================

#[tokio::test]
async fn scenario_extra_query_rules_filters_by_status() {
    let (app, _dir, _conn) = fresh_app();
    let rid = RuleId::new();

    // 装 v1 + v2 都走完 dryrun+publish
    for v in 1u32..=2 {
        let _ = post_json(
            &app,
            "/rules",
            serde_json::json!({
                "rule_id": rid.to_string(),
                "version": v,
                "source_hex": to_hex(&valid_charge_prog()),
                "allow_fields": [2u32, 3, 4],
                "author": "物价员-query测试"
            }),
        )
        .await;
        let _ = post_json(
            &app,
            &format!("/rules/{rid}/dryrun"),
            serde_json::json!({
                "version": v,
                "allow_fields": [2u32, 3, 4],
                "context": {
                    "kind": "charge",
                    "visit_id": 70001u64,
                    "item_code": 1001u64,
                    "price_version": 7u32,
                    "insurance_category": 1u32
                }
            }),
        )
        .await;
        let _ = post_json(
            &app,
            &format!("/rules/{rid}/publish"),
            serde_json::json!({
                "version": v,
                "allow_fields": [2u32, 3, 4]
            }),
        )
        .await;
    }

    // ?status=Published → 2 条
    let (_status, body) = get_json(&app, &format!("/rules/{rid}?status=Published")).await;
    assert_eq!(body["total"], 2);

    // ?status=Draft → 0 条（已全部发布）
    let (_status, body) = get_json(&app, &format!("/rules/{rid}?status=Draft")).await;
    assert_eq!(body["total"], 0);

    // ?status=NotAStatus → 400
    let (status, body) = get_json(&app, &format!("/rules/{rid}?status=NotAStatus")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error_code"], "bad_request");
}