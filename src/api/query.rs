//! HTTP 查询端点（task 26 落地）。
//!
//! ## 端点
//!
//! - [`query_rules_handler`]：`GET /rules/{rule_id}?status=Published`
//!   列出该规则的所有版本（按 version DESC 排序——新版本在前）。
//!   `status` 是可选查询参数；提供时只返回状态匹配的版本（用于"列出当前生效的 Published 版本"）。
//!   响应体 JSON：**不返回字节码**（避免 1MB+ 字节码充斥查询响应；要看字节码用 `POST /rules` 重新校验
//!   或 task 27 `execute` 端点）。
//!
//! - [`query_audit_handler`]：`GET /audit/{rule_id}?version=V`
//!   调 `store::audit::export_audit_jsonl` 写一份 JSONL 文件到 `/tmp` 下，
//!   以 `application/x-ndjson` + `Content-Disposition: attachment` 响应头返回。
//!   `version` 可选；不传则导出该规则全部版本的审计行（按 version ASC, ts ASC 排序）。
//!
//! ## 与 spec.md 的对齐
//!
//! - **审计包字段顺序与 `docs/sample_audit.jsonl` 一致**：`trace_id / rule_id / version /
//!   request_id / opc / action / amount_cents / adopted / helper_calls / ts / reason / author`，
//!   每行一条 JSON，JSONL 格式。
//! - **状态过滤**：`?status=Published` 透传字符串给 `RuleStatus::from_str`，未知状态字符串
//!   返 400 BadRequest（如 `?status=NotAStatus`）。
//! - **资源不存在**：规则 ID 查无任何版本 → 404 NotFound（区分"装载过但被过滤掉"与"从未装载"）。
//!
//! ## 后续接入
//!
//! - task 27：发布 / 回滚端点（`POST /rules/{id}/publish` / `POST /rules/{id}/rollback`）
//! - task 28：把 `/rules` 与 `/audit` 端点挂到 X-Internal-Token 中间件之下

use std::path::PathBuf;
use std::str::FromStr;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::ids::{RuleId, Version};
use crate::store::audit::{self, AuditExportError};
use crate::store::db::DbError;
use crate::store::rules::{RuleStatus, RuleStatusError};

use super::error::{ApiError, ApiResult};
use super::state::AppState;

// ============================================================================
// GET /rules/{rule_id}
// ============================================================================

/// `GET /rules/{rule_id}` 的查询参数。
#[derive(Debug, Deserialize, Default)]
pub struct QueryRulesQuery {
    /// 可选过滤（`Draft` / `Verified` / `DryRun` / `Published` / `Retired`）。
    /// 未知状态字符串 → 400 BadRequest。
    pub status: Option<String>,
}

/// 单版本摘要（不返回字节码本体）。
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleVersionInfo {
    pub version: Version,
    pub status: String,
    pub bytecode_hash: String,
    pub author: String,
    pub published_at: String,
    pub retired_at: String,
    /// 回退链：被 rollback 时写入被替换的版本号；新装载时为 `None`。
    pub prev_version: Option<u32>,
}

/// `GET /rules/{rule_id}` 响应体。
#[derive(Debug, Serialize, Deserialize)]
pub struct QueryRulesResponse {
    pub rule_id: RuleId,
    /// 命中的版本列表（按 version DESC 排序）。
    pub versions: Vec<RuleVersionInfo>,
    /// 实际应用的 status 过滤（透传客户端字符串；None = 不过滤）。
    pub filtered_by_status: Option<String>,
    /// 命中条数（与 `versions.len()` 一致，但显式给出便于客户端 UI 提示）。
    pub total: usize,
    /// 提示消息（中文可读）。
    pub message: String,
}

/// `GET /rules/{rule_id}` 处理器。
///
/// 流程：
/// 1. 解析 `?status=` 过滤（未知 → 400）。
/// 2. SQL 查询：按 `(rule_id, [status])` 过滤，按 `version DESC` 排序（newest first）。
/// 3. 命中的至少 0 条（与 `list_versions` 一致）；**但**与"该规则从未装载"区分：
///    - 任一版本存在 → 200 OK + 列表（可能空，过滤后无命中）。
///    - 规则完全不存在（无任何版本）→ 404 NotFound。
pub async fn query_rules_handler(
    State(state): State<AppState>,
    Path(rule_id): Path<RuleId>,
    Query(q): Query<QueryRulesQuery>,
) -> ApiResult<Json<QueryRulesResponse>> {
    // 1. 解析 status 过滤
    let parsed_status = match q.status.as_deref() {
        None | Some("") => None,
        Some(s) => Some(
            RuleStatus::from_str(s).map_err(|e: RuleStatusError| {
                ApiError::BadRequest(format!(
                    "status 过滤值非法 '{s}'：{e}（支持 Draft / Verified / DryRun / Published / Retired）"
                ))
            })?,
        ),
    };

    let db = state
        .db
        .lock()
        .map_err(|e| ApiError::Internal(format!("DB 互斥锁中毒：{e}")))?;

    // 2. 拼 SQL（视是否过滤决定 WHERE 条件）
    let rows = fetch_rule_versions(&db, &rule_id, parsed_status)?;

    // 3. 区分"规则不存在"与"过滤后无命中"——任一版本存在就返 200
    let any_version_exists = count_any_version(&db, &rule_id)?;
    if !any_version_exists {
        return Err(ApiError::NotFound(format!(
            "规则 {} 在沙箱中未装载任何版本（请先 POST /rules 装载）",
            rule_id
        )));
    }

    drop(db);

    let total = rows.len();
    let filtered_str = parsed_status.map(|s| s.as_str().to_string());
    let message = match &filtered_str {
        Some(s) => format!(
            "规则 {} 共 {} 条 {} 态版本",
            rule_id,
            total,
            s
        ),
        None => format!("规则 {} 共 {} 条版本", rule_id, total),
    };

    Ok(Json(QueryRulesResponse {
        rule_id,
        versions: rows,
        filtered_by_status: filtered_str,
        total,
        message,
    }))
}

/// 取规则的全部版本（或按 status 过滤），按 version DESC 排序。
///
/// **不返回字节码本体**——查询端点的语义是"摘要列表"，字节码应通过 `dryrun` 路径走 hash 校验。
fn fetch_rule_versions(
    conn: &rusqlite::Connection,
    rule_id: &RuleId,
    status: Option<RuleStatus>,
) -> ApiResult<Vec<RuleVersionInfo>> {
    let (sql, has_status) = match status {
        Some(_) => (
            "SELECT version, status, bytecode_hash, author, \
                    published_at, retired_at, prev_version \
             FROM rules WHERE rule_id = ?1 AND status = ?2 \
             ORDER BY version DESC"
                .to_string(),
            true,
        ),
        None => (
            "SELECT version, status, bytecode_hash, author, \
                    published_at, retired_at, prev_version \
             FROM rules WHERE rule_id = ?1 \
             ORDER BY version DESC"
                .to_string(),
            false,
        ),
    };

    let mut stmt = conn.prepare(&sql).map_err(|e| {
        ApiError::Internal(format!(
            "查询规则版本失败：{}",
            DbError::Open {
                path: std::path::PathBuf::from("<rules table>"),
                source: e,
            }
        ))
    })?;

    let row_map = |row: &rusqlite::Row<'_>| -> rusqlite::Result<RuleVersionInfo> {
        let version_int: u32 = row.get(0)?;
        let status_str: String = row.get(1)?;
        Ok(RuleVersionInfo {
            version: Version(version_int),
            status: status_str,
            bytecode_hash: row.get(2)?,
            author: row.get(3)?,
            published_at: row.get(4)?,
            retired_at: row.get(5)?,
            prev_version: row.get(6)?,
        })
    };

    let mapped = if has_status {
        stmt.query_map(
            params![rule_id.to_string(), status.unwrap().as_str()],
            row_map,
        )
        .map_err(|e| {
            ApiError::Internal(format!(
                "查询规则版本失败：{}",
                DbError::Open {
                    path: std::path::PathBuf::from("<rules table>"),
                    source: e,
                }
            ))
        })?
    } else {
        stmt.query_map(params![rule_id.to_string()], row_map)
            .map_err(|e| {
                ApiError::Internal(format!(
                    "查询规则版本失败：{}",
                    DbError::Open {
                        path: std::path::PathBuf::from("<rules table>"),
                        source: e,
                    }
                ))
            })?
    };

    let mut rows = Vec::new();
    for r in mapped {
        rows.push(r.map_err(|e| {
            ApiError::Internal(format!(
                "查询规则版本失败：{}",
                DbError::Open {
                    path: std::path::PathBuf::from("<rules table>"),
                    source: e,
                }
            ))
        })?);
    }
    Ok(rows)
}

/// 判断规则是否**存在任何版本**（用于区分"无版本"与"过滤后无命中"）。
fn count_any_version(conn: &rusqlite::Connection, rule_id: &RuleId) -> ApiResult<bool> {
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM rules WHERE rule_id = ?1",
            params![rule_id.to_string()],
            |row| row.get(0),
        )
        .map_err(|e| {
            ApiError::Internal(format!(
                "查询规则存在性失败：{}",
                DbError::Open {
                    path: std::path::PathBuf::from("<rules table>"),
                    source: e,
                }
            ))
        })?;
    Ok(n > 0)
}

// ============================================================================
// GET /audit/{rule_id}
// ============================================================================

/// `GET /audit/{rule_id}` 的查询参数。
#[derive(Debug, Deserialize, Default)]
pub struct QueryAuditQuery {
    /// 可选版本过滤；不传则导出该规则全部版本。
    pub version: Option<Version>,
}

/// `GET /audit/{rule_id}` 处理器。
///
/// 调 `store::audit::export_audit_jsonl` 写一份 `.jsonl` 到 `/tmp` 下，
/// 然后以文件下载（Content-Disposition: attachment）形式流回客户端。
///
/// **响应头**：
/// - `Content-Type: application/x-ndjson`（与 .jsonl 文件后缀一致）
/// - `Content-Disposition: attachment; filename="<rule_id>[_v<N>].audit.jsonl"`
/// - `X-Audit-Total: <N>`（导出的行数，便于客户端在下载前快速校验）
///
/// 失败语义：
/// - 规则从未装载 → 404 NotFound
/// - 文件 IO / JSON 序列化失败 → 500 Internal
pub async fn query_audit_handler(
    State(state): State<AppState>,
    Path(rule_id): Path<RuleId>,
    Query(q): Query<QueryAuditQuery>,
) -> ApiResult<Response> {
    // 拿 DB 锁
    let db = state
        .db
        .lock()
        .map_err(|e| ApiError::Internal(format!("DB 互斥锁中毒：{e}")))?;

    // 1. 校验规则存在（否则返 404 而非 200 + 空文件）
    if !count_any_version(&db, &rule_id)? {
        return Err(ApiError::NotFound(format!(
            "规则 {} 在沙箱中未装载任何版本（无可导出审计）",
            rule_id
        )));
    }

    // 2. 拼临时文件路径
    let tmp_path = build_audit_tmp_path(&rule_id, q.version);

    // 3. 调导出
    let total = audit::export_audit_jsonl(&db, &rule_id, q.version, &tmp_path).map_err(|e| {
        let msg = match &e {
            AuditExportError::Db(d) => format!("审计表查询失败：{d}"),
            AuditExportError::Sqlite(s) => format!("SQLite 操作失败：{s}"),
            AuditExportError::Json(j) => format!("审计行 JSON 序列化失败：{j}"),
            AuditExportError::Write { path, source } => {
                format!("写入审计包失败 {path:?}：{source}")
            }
        };
        // 导出失败时清理半成品临时文件
        let _ = std::fs::remove_file(&tmp_path);
        ApiError::Internal(msg)
    })?;

    drop(db);

    // 4. 读文件内容（导出 JSONL 量级通常 < 几 MB；走内存一次读完）
    let body_bytes = std::fs::read(&tmp_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        ApiError::Internal(format!("读取审计包失败 {tmp_path:?}：{e}"))
    })?;

    // 5. 清理临时文件
    let _ = std::fs::remove_file(&tmp_path);

    // 6. 拼响应头
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    let filename = build_filename(&rule_id, q.version);
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .map_err(|e| ApiError::Internal(format!("构造 Content-Disposition 失败：{e}")))?,
    );
    headers.insert(
        "X-Audit-Total",
        HeaderValue::from_str(&total.to_string())
            .map_err(|e| ApiError::Internal(format!("构造 X-Audit-Total 失败：{e}")))?,
    );

    let mut resp = (StatusCode::OK, headers, body_bytes).into_response();
    // 显式声明 charset（axum 默认不带；手册要求响应体可读）
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson; charset=utf-8"),
    );
    Ok(resp)
}

/// 临时文件路径：`/tmp/<rule_id>[_v<N>].audit.jsonl`。
fn build_audit_tmp_path(rule_id: &RuleId, version: Option<Version>) -> PathBuf {
    let mut name = format!("hcrule-audit-{rule_id}");
    if let Some(v) = version {
        name.push_str(&format!("-v{}", v.value()));
    }
    name.push_str(".jsonl");
    std::env::temp_dir().join(name)
}

/// HTTP 响应建议的文件名。
fn build_filename(rule_id: &RuleId, version: Option<Version>) -> String {
    let mut name = format!("{rule_id}");
    if let Some(v) = version {
        name.push_str(&format!("_v{}", v.value()));
    }
    name.push_str(".audit.jsonl");
    name
}

// ============================================================================
// 单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::audit::{write_audit, AuditAction, AuditRecord};
    use crate::store::db::open;
    use rusqlite::Connection;
    use tempfile::tempdir;

    // ---------- helpers ----------

    /// 一次性 utility：开 DB + 迁到最新 schema。
    fn open_temp_db() -> Connection {
        let dir = tempdir().expect("tempdir");
        open(dir.path().join("query.db")).expect("open")
    }

    /// 构造一条最小规则记录（与 `audit.rs` tests 同源）。
    fn insert_rule(
        conn: &Connection,
        rule_id: RuleId,
        version: Version,
        status: RuleStatus,
        author: &str,
    ) {
        use crate::store::rules::{insert, RuleRecord};
        let rec = RuleRecord {
            rule_id,
            version,
            status,
            bytecode: vec![0x90, 0, 0, 0, 0, 0, 0, 0],
            bytecode_hash: format!("hash-v{}", version.value()),
            author: author.into(),
            published_at: if status == RuleStatus::Published {
                "1763157600".into()
            } else {
                String::new()
            },
            retired_at: if status == RuleStatus::Retired {
                "1763157700".into()
            } else {
                String::new()
            },
            audit_log_ref: String::new(),
            prev_version: None,
        };
        insert(conn, &rec).expect("insert rule");
    }

    /// 写一条审计记录（带具体字段，方便 round-trip 校验）。
    fn insert_audit_record(conn: &Connection, rule_id: RuleId, version: Version, action: AuditAction, amount_cents: i64) {
        let rec = AuditRecord::with_new_trace_id(rule_id, version, action, amount_cents)
            .with_request_id(format!("req-{}", amount_cents))
            .with_opc(0x90)
            .with_adopted(true)
            .with_helper_calls(3)
            .with_ts("1763157600".into())
            .with_reason("".into());
        write_audit(conn, &rec).expect("write audit");
    }

    // ----------
    // 单 rule_id 多版本查询
    // ----------

    #[test]
    fn fetch_rule_versions_returns_all_versions_desc() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        // 倒序写入三个版本（不同 status）
        insert_rule(&conn, rid, Version(3), RuleStatus::Published, "物价员-张三");
        insert_rule(&conn, rid, Version(1), RuleStatus::Draft, "物价员-张三");
        insert_rule(&conn, rid, Version(2), RuleStatus::Verified, "物价员-李四");

        let rows = fetch_rule_versions(&conn, &rid, None).expect("fetch");
        assert_eq!(rows.len(), 3);
        // 排序：v3 → v2 → v1
        assert_eq!(rows[0].version, Version(3));
        assert_eq!(rows[1].version, Version(2));
        assert_eq!(rows[2].version, Version(1));
        assert_eq!(rows[0].status, "Published");
        assert_eq!(rows[1].status, "Verified");
        assert_eq!(rows[2].status, "Draft");
        // 字段填充确认
        assert!(rows[0].published_at.parse::<u64>().unwrap() > 0);
        assert_eq!(rows[2].published_at, "");
        assert_eq!(rows[2].bytecode_hash, "hash-v1");
    }

    #[test]
    fn fetch_rule_versions_filters_by_status() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_rule(&conn, rid, Version(1), RuleStatus::Published, "物价员-张三");
        insert_rule(&conn, rid, Version(2), RuleStatus::Draft, "物价员-张三");
        insert_rule(&conn, rid, Version(3), RuleStatus::Published, "物价员-李四");

        let rows = fetch_rule_versions(&conn, &rid, Some(RuleStatus::Published)).expect("fetch");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].version, Version(3));
        assert_eq!(rows[1].version, Version(1));
        for r in &rows {
            assert_eq!(r.status, "Published");
        }
    }

    #[test]
    fn fetch_rule_versions_empty_when_no_versions() {
        let conn = open_temp_db();
        let rows = fetch_rule_versions(&conn, &RuleId::new(), None).expect("fetch");
        assert!(rows.is_empty());
    }

    #[test]
    fn count_any_version_distinguishes_never_loaded_vs_filtered_out() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        // 规则 ID 完全不存在
        assert!(!count_any_version(&conn, &rid).expect("count"));
        // 写一条 Draft
        insert_rule(&conn, rid, Version(1), RuleStatus::Draft, "物价员-张三");
        assert!(count_any_version(&conn, &rid).expect("count"));
        // 即便过滤 Published 也算存在
        let rows = fetch_rule_versions(&conn, &rid, Some(RuleStatus::Published)).expect("filter");
        assert!(rows.is_empty());
        assert!(count_any_version(&conn, &rid).expect("count"));
    }

    // ----------
    // 审计 JSONL 文件生成可被 serde_json::from_str 反序列化
    // ----------

    #[test]
    fn export_audit_jsonl_round_trip_via_store_api() {
        // 直接调 store::audit::export_audit_jsonl 验证 round-trip；后续 HTTP 测试由
        // task 30 http_api.rs 覆盖。
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_rule(&conn, rid, Version(1), RuleStatus::Published, "物价员-张三");
        insert_audit_record(&conn, rid, Version(1), AuditAction::Charge, 12_345);
        insert_audit_record(&conn, rid, Version(1), AuditAction::Refund, 6_000);
        insert_audit_record(&conn, rid, Version(1), AuditAction::Alert, 0);

        let dir = tempdir().expect("tmpdir");
        let out = dir.path().join("audit.jsonl");
        let total = audit::export_audit_jsonl(&conn, &rid, None, &out).expect("export");
        assert_eq!(total, 3);

        let text = std::fs::read_to_string(&out).expect("read");
        let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 3);

        // 每一行都能被 serde_json::from_str 反序列化
        for line in &lines {
            let v: serde_json::Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("每行必须可被 serde_json 解析：{e} line={line}"));
            // 字段完整性
            assert_eq!(v["rule_id"], rid.to_string());
            assert_eq!(v["version"], 1);
            assert!(v["trace_id"].as_str().unwrap().len() >= 32);
            assert!(v["author"].as_str().unwrap().contains("物价员"));
            assert!(
                ["charge", "refund", "alert"].contains(&v["action"].as_str().unwrap()),
                "action 字段必须是规范枚举: {:?}", v["action"]
            );
            assert!(v["adopted"].as_bool().unwrap());
            assert_eq!(v["helper_calls"], 3);
        }
    }

    #[test]
    fn export_audit_jsonl_filters_by_version() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_rule(&conn, rid, Version(1), RuleStatus::Published, "物价员-张三");
        insert_rule(&conn, rid, Version(2), RuleStatus::Published, "物价员-张三");
        insert_audit_record(&conn, rid, Version(1), AuditAction::Charge, 1000);
        insert_audit_record(&conn, rid, Version(2), AuditAction::Charge, 2000);

        let dir = tempdir().expect("tmpdir");
        let out = dir.path().join("audit_v1.jsonl");
        let total = audit::export_audit_jsonl(&conn, &rid, Some(Version(1)), &out).expect("export");
        assert_eq!(total, 1);

        let text = std::fs::read_to_string(&out).expect("read");
        let v: serde_json::Value = serde_json::from_str(text.trim()).expect("parse");
        assert_eq!(v["version"], 1);
        assert_eq!(v["amount_cents"], 1000);
    }

    #[test]
    fn build_audit_tmp_path_and_filename_include_version() {
        let rid = RuleId::new();
        let p_all = build_audit_tmp_path(&rid, None);
        assert!(p_all.ends_with(format!("hcrule-audit-{rid}.jsonl")));
        let p_v = build_audit_tmp_path(&rid, Some(Version(3)));
        assert!(p_v.ends_with(format!("hcrule-audit-{rid}-v3.jsonl")));

        let fn_all = build_filename(&rid, None);
        assert_eq!(fn_all, format!("{rid}.audit.jsonl"));
        let fn_v = build_filename(&rid, Some(Version(3)));
        assert_eq!(fn_v, format!("{rid}_v3.audit.jsonl"));
    }

    // ----------
    // HTTP 端到端（GET /rules/{id} + GET /audit/{id} 通过 axum 路由表）
    // ----------

    /// 端到端：组装 AppState + Router，调 列表 + 审计 两条端点。
    #[tokio::test]
    async fn http_query_rules_returns_versions_desc_via_router() {
        use axum::body::to_bytes;
        use axum::http::Request;
        use axum::routing::get;
        use tower::ServiceExt;

        // 1. 准备 DB
        let dir = tempdir().expect("tmpdir");
        let db_path = dir.path().join("e2e.db");
        let conn = open(&db_path).expect("open");
        let state = AppState::new(conn, std::collections::HashMap::new(), 1_000_000);

        // 2. 写入测试数据
        let rid = RuleId::new();
        insert_rule(&state.db.lock().unwrap(), rid, Version(1), RuleStatus::Draft, "物价员-张三");
        insert_rule(&state.db.lock().unwrap(), rid, Version(2), RuleStatus::Verified, "物价员-李四");
        insert_rule(&state.db.lock().unwrap(), rid, Version(3), RuleStatus::Published, "物价员-王五");

        // 3. 路由
        let app = axum::Router::new()
            .route("/rules/:rule_id", get(query_rules_handler))
            .with_state(state);

        // 4. 调 GET /rules/{id}
        let resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/rules/{rid}"))
                    .body(String::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = to_bytes(resp.into_body(), 8192).await.unwrap();
        let body: QueryRulesResponse = serde_json::from_slice(&body_bytes).expect("parse");
        assert_eq!(body.rule_id, rid);
        assert_eq!(body.total, 3);
        assert_eq!(body.filtered_by_status, None);
        assert_eq!(body.versions[0].version, Version(3));
        assert_eq!(body.versions[1].version, Version(2));
        assert_eq!(body.versions[2].version, Version(1));
        assert!(body.message.contains("共 3 条版本"));
    }

    #[tokio::test]
    async fn http_query_rules_filters_by_status_published() {
        use axum::body::to_bytes;
        use axum::http::Request;
        use axum::routing::get;
        use tower::ServiceExt;

        let dir = tempdir().expect("tmpdir");
        let conn = open(dir.path().join("e2e.db")).expect("open");
        let state = AppState::new(conn, std::collections::HashMap::new(), 1_000_000);

        let rid = RuleId::new();
        insert_rule(&state.db.lock().unwrap(), rid, Version(1), RuleStatus::Draft, "物价员-张三");
        insert_rule(&state.db.lock().unwrap(), rid, Version(2), RuleStatus::Published, "物价员-张三");
        insert_rule(&state.db.lock().unwrap(), rid, Version(3), RuleStatus::Published, "物价员-张三");

        let app = axum::Router::new()
            .route("/rules/:rule_id", get(query_rules_handler))
            .with_state(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/rules/{rid}?status=Published"))
                    .body(String::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = to_bytes(resp.into_body(), 8192).await.unwrap();
        let body: QueryRulesResponse = serde_json::from_slice(&body_bytes).expect("parse");
        assert_eq!(body.total, 2);
        assert_eq!(body.filtered_by_status.as_deref(), Some("Published"));
        assert_eq!(body.versions[0].version, Version(3));
        assert_eq!(body.versions[1].version, Version(2));
        for r in &body.versions {
            assert_eq!(r.status, "Published");
        }
    }

    #[tokio::test]
    async fn http_query_rules_unknown_status_returns_400() {
        use axum::http::Request;
        use axum::routing::get;
        use tower::ServiceExt;

        let dir = tempdir().expect("tmpdir");
        let conn = open(dir.path().join("e2e.db")).expect("open");
        let state = AppState::new(conn, std::collections::HashMap::new(), 1_000_000);

        let rid = RuleId::new();
        insert_rule(&state.db.lock().unwrap(), rid, Version(1), RuleStatus::Draft, "物价员-张三");

        let app = axum::Router::new()
            .route("/rules/:rule_id", get(query_rules_handler))
            .with_state(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/rules/{rid}?status=NotAStatus"))
                    .body(String::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn http_query_rules_never_loaded_returns_404() {
        use axum::http::Request;
        use axum::routing::get;
        use tower::ServiceExt;

        let dir = tempdir().expect("tmpdir");
        let conn = open(dir.path().join("e2e.db")).expect("open");
        let state = AppState::new(conn, std::collections::HashMap::new(), 1_000_000);

        let app = axum::Router::new()
            .route("/rules/:rule_id", get(query_rules_handler))
            .with_state(state);

        let unknown = RuleId::new();
        let resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/rules/{unknown}"))
                    .body(String::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn http_query_audit_returns_jsonl_file_with_attachment_header() {
        use axum::body::to_bytes;
        use axum::http::Request;
        use axum::routing::get;
        use tower::ServiceExt;

        let dir = tempdir().expect("tmpdir");
        let conn = open(dir.path().join("e2e.db")).expect("open");
        let state = AppState::new(conn, std::collections::HashMap::new(), 1_000_000);

        let rid = RuleId::new();
        let db_guard = state.db.lock().unwrap();
        insert_rule(&db_guard, rid, Version(1), RuleStatus::Published, "物价员-张三");
        insert_audit_record(&db_guard, rid, Version(1), AuditAction::Charge, 12_345);
        insert_audit_record(&db_guard, rid, Version(1), AuditAction::Refund, 6_000);
        drop(db_guard);

        let app = axum::Router::new()
            .route("/audit/:rule_id", get(query_audit_handler))
            .with_state(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/audit/{rid}"))
                    .body(String::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 响应头
        let headers = resp.headers().clone();
        let ct = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("application/x-ndjson"));
        let cd = headers
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(cd.contains("attachment"));
        assert!(cd.contains(".audit.jsonl"));
        let total_header = headers
            .get("X-Audit-Total")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(total_header, "2");

        // 响应体：JSONL 可被 serde_json::from_str 逐行解析
        let body_bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
        let text = std::str::from_utf8(&body_bytes).expect("utf8");
        let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 2);
        for line in &lines {
            let v: serde_json::Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("每行 JSON 必须可解析：{e} line={line}"));
            assert_eq!(v["rule_id"], rid.to_string());
            assert_eq!(v["version"], 1);
            assert_eq!(v["amount_cents"], if v["action"] == "charge" { 12_345 } else { 6_000 });
        }
    }

    #[tokio::test]
    async fn http_query_audit_filters_by_version() {
        use axum::body::to_bytes;
        use axum::http::Request;
        use axum::routing::get;
        use tower::ServiceExt;

        let dir = tempdir().expect("tmpdir");
        let conn = open(dir.path().join("e2e.db")).expect("open");
        let state = AppState::new(conn, std::collections::HashMap::new(), 1_000_000);

        let rid = RuleId::new();
        let db_guard = state.db.lock().unwrap();
        insert_rule(&db_guard, rid, Version(1), RuleStatus::Retired, "物价员-张三");
        insert_rule(&db_guard, rid, Version(2), RuleStatus::Published, "物价员-张三");
        insert_audit_record(&db_guard, rid, Version(1), AuditAction::Charge, 1000);
        insert_audit_record(&db_guard, rid, Version(2), AuditAction::Charge, 2000);
        drop(db_guard);

        let app = axum::Router::new()
            .route("/audit/:rule_id", get(query_audit_handler))
            .with_state(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/audit/{rid}?version=2"))
                    .body(String::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let total = resp
            .headers()
            .get("X-Audit-Total")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(total, "1");
        let body_bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
        let text = std::str::from_utf8(&body_bytes).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(text.lines().next().unwrap()).expect("parse");
        assert_eq!(v["version"], 2);
        assert_eq!(v["amount_cents"], 2000);
    }

    #[tokio::test]
    async fn http_query_audit_never_loaded_returns_404() {
        use axum::http::Request;
        use axum::routing::get;
        use tower::ServiceExt;

        let dir = tempdir().expect("tmpdir");
        let conn = open(dir.path().join("e2e.db")).expect("open");
        let state = AppState::new(conn, std::collections::HashMap::new(), 1_000_000);

        let app = axum::Router::new()
            .route("/audit/:rule_id", get(query_audit_handler))
            .with_state(state);

        let unknown = RuleId::new();
        let resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/audit/{unknown}"))
                    .body(String::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}
