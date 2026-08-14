//! HTTP execute 端点的幂等缓存层。
//!
//! ## 设计目标
//!
//! 同一 `request_id` 重试应命中缓存、复用上次产出的 [`crate::adapters::settlement::ChargeDecision`]，
//! 避免网络抖动导致：
//!
//! - 同一笔收费被多次执行（双计 / 重复扣款风险）
//! - 同一行 audit_traces 被多次写入（审计膨胀）
//! - 越界金额被多次触发护栏报警
//!
//! ## 源产品对照
//!
//! 源 `rbpf/src/lib.rs::EbpfVmMbuff::execute_program` 是纯函数式（无状态、无重试概念）；
//! 融合后产品在该边界外新增「幂等键 → 响应」的持久化映射层（HTTP API 标准做法）。
//!
//! ## 持久化策略
//!
//! - **SQLite 表 `idempotency_responses`**（migration v4 落地）：
//!   - PRIMARY KEY(`request_id`) —— 同一键重试直接命中；
//!   - `rule_id` / `version` 冗余记录"当时跑的是哪条规则"，便于审计溯源；
//!   - `response_json` 存上次产出的 `ChargeDecision` 完整 JSON（snake_case 形态）；
//!   - `created_at` Unix 秒字符串（与 `audit_traces.ts` / `failure.rs::now_iso8601` 同源）。
//! - **24 小时保留窗口**由应用层按需清理（task 28 main.rs 启动期扫表）；
//!   本模块**不**自动 DELETE —— 避免后台清理任务与正在执行的请求竞争。
//!
//! ## 与 spec.md 对齐
//!
//> - **闭维度「幂等 / 并发重试」**：同一 request_id 重试 100% 命中缓存，不重新跑沙箱、不重写 audit_traces。
//> - **闭维度「确认 / 撤回 / 重试」**：HIS 主流程 / 财务系统按 request_id 主动重试是常态；缓存命中保证幂等。

use std::fmt;
use std::str::FromStr;

use rusqlite::{params, Connection, Error as SqliteError};
use thiserror::Error;

use crate::ids::{RuleId, Version};

/// 幂等缓存条目。
///
/// 字段与 `idempotency_responses` 表行一一对应；`response_json` 是上次
/// [`crate::adapters::settlement::ChargeDecision`] 的 JSON 序列化结果（snake_case），
/// 由 HTTP 层反序列化后直接作为响应返回。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyRecord {
    /// 幂等键（uuid v4 字符串）。来自 HTTP `POST /execute` 请求体。
    pub request_id: String,
    /// 当次执行对应的规则 ID。
    pub rule_id: RuleId,
    /// 当次执行对应的规则版本。
    pub version: Version,
    /// 缓存的完整响应 JSON（`ChargeDecision` 序列化结果）。
    pub response_json: String,
    /// 创建时间（Unix 秒字符串，与 `audit_traces.ts` 同源）。
    pub created_at: String,
}

impl IdempotencyRecord {
    /// 构造一条幂等记录（`created_at` 默认填当前 Unix 秒）。
    pub fn new(request_id: String, rule_id: RuleId, version: Version, response_json: String) -> Self {
        Self {
            request_id,
            rule_id,
            version,
            response_json,
            created_at: now_unix_seconds(),
        }
    }

    /// 显式指定 `created_at`（测试 / 序列化重放场景）。
    pub fn with_created_at(mut self, created_at: String) -> Self {
        self.created_at = created_at;
        self
    }
}

/// 幂等缓存层错误。
#[derive(Debug, Error)]
pub enum IdempotencyError {
    /// SQLite 操作失败。
    #[error("幂等缓存读写失败：{0}")]
    Sqlite(#[from] SqliteError),

    /// JSON 序列化失败（写入侧把 `ChargeDecision` 转字符串时）。
    #[error("响应 JSON 序列化失败：{0}")]
    Json(#[from] serde_json::Error),
}

/// 按 `request_id` 取缓存的响应。
///
/// - 命中：返回 `Some(IdempotencyRecord)`（含上次产出的 `response_json`）；
/// - 未命中：返回 `Ok(None)`（不是错误 —— 第一次执行理应未命中）。
pub fn get_cached_response(
    conn: &Connection,
    request_id: &str,
) -> Result<Option<IdempotencyRecord>, IdempotencyError> {
    let mut stmt = conn.prepare_cached(
        "SELECT request_id, rule_id, version, response_json, created_at \
         FROM idempotency_responses WHERE request_id = ?1",
    )?;
    let mut rows = stmt.query(params![request_id])?;
    if let Some(row) = rows.next()? {
        Ok(Some(map_row(row)?))
    } else {
        Ok(None)
    }
}

/// 写入一条幂等缓存。同一 `request_id` 二次写入会触发 UNIQUE 约束 → 拒收
/// （重复写入通常意味着缓存逻辑有 bug；本任务不自动 UPSERT）。
pub fn store_response(
    conn: &Connection,
    record: &IdempotencyRecord,
) -> Result<(), IdempotencyError> {
    conn.execute(
        "INSERT INTO idempotency_responses (request_id, rule_id, version, response_json, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            record.request_id,
            record.rule_id.to_string(),
            record.version.value(),
            record.response_json,
            record.created_at,
        ],
    )?;
    Ok(())
}

/// 删除指定 `request_id` 的缓存条目（主要用于测试 / 运维清理）。
///
/// 实际生产环境不走此 API —— 24 小时保留窗口由 task 28 main.rs 启动期统一清理。
pub fn forget(conn: &Connection, request_id: &str) -> Result<usize, IdempotencyError> {
    let n = conn.execute(
        "DELETE FROM idempotency_responses WHERE request_id = ?1",
        params![request_id],
    )?;
    Ok(n)
}

/// 统计缓存条目数（启动 banner / 单元测试用）。
pub fn count(conn: &Connection) -> Result<i64, IdempotencyError> {
    let n: i64 =
        conn.query_row("SELECT COUNT(*) FROM idempotency_responses", [], |row| row.get(0))?;
    Ok(n)
}

// ---- 内部 helper ----

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<IdempotencyRecord> {
    let request_id: String = row.get(0)?;
    let rule_id_str: String = row.get(1)?;
    let version_int: u32 = row.get(2)?;
    let response_json: String = row.get(3)?;
    let created_at: String = row.get(4)?;

    let rule_id = RuleId::from_str(&rule_id_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Text,
            Box::new(IdempotencyRowDecode(format!("rule_id 解码失败：{e}"))),
        )
    })?;

    Ok(IdempotencyRecord {
        request_id,
        rule_id,
        version: Version(version_int),
        response_json,
        created_at,
    })
}

/// 当前 Unix 秒（与 `failure.rs::now_iso8601` / `audit.rs::now_iso8601` 形态不同：
/// 此处只取秒数用于排序 / 24 小时窗口判断）。
fn now_unix_seconds() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    secs.to_string()
}

#[derive(Debug)]
struct IdempotencyRowDecode(String);
impl fmt::Display for IdempotencyRowDecode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for IdempotencyRowDecode {}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn fresh_db() -> (Connection, tempfile::TempDir) {
        let dir = tempdir().expect("tempdir");
        let conn = crate::store::db::open(dir.path().join("idem.db")).expect("open");
        (conn, dir)
    }

    #[test]
    fn store_then_get_round_trips_record() {
        let (conn, _dir) = fresh_db();
        let rid = RuleId::new();
        let rec = IdempotencyRecord::new(
            "req-001".into(),
            rid,
            Version(1),
            r#"{"amount_cents":12000,"action":"charge"}"#.into(),
        );

        // 第一次写入
        store_response(&conn, &rec).expect("store");

        // 取回并比对
        let cached = get_cached_response(&conn, "req-001")
            .expect("get")
            .expect("cached");
        assert_eq!(cached.request_id, "req-001");
        assert_eq!(cached.rule_id, rid);
        assert_eq!(cached.version, Version(1));
        assert_eq!(cached.response_json, rec.response_json);
        assert_eq!(cached.created_at, rec.created_at);
    }

    #[test]
    fn get_returns_none_for_unknown_request_id() {
        let (conn, _dir) = fresh_db();
        let cached = get_cached_response(&conn, "unknown-req")
            .expect("get returns Ok");
        assert!(cached.is_none());
    }

    #[test]
    fn store_duplicate_request_id_returns_unique_violation() {
        let (conn, _dir) = fresh_db();
        let rid = RuleId::new();
        let rec1 = IdempotencyRecord::new("dup".into(), rid, Version(1), "x".into());
        let rec2 = IdempotencyRecord::new("dup".into(), rid, Version(2), "y".into());

        store_response(&conn, &rec1).expect("first store");
        let err = store_response(&conn, &rec2).expect_err("second store should fail");
        match err {
            IdempotencyError::Sqlite(e) => {
                assert!(
                    matches!(e, SqliteError::SqliteFailure(err, _) if err.code == rusqlite::ErrorCode::ConstraintViolation),
                    "expected UNIQUE violation, got: {e:?}"
                );
            }
            other => panic!("expected Sqlite error, got: {other:?}"),
        }
    }

    #[test]
    fn forget_removes_record() {
        let (conn, _dir) = fresh_db();
        let rid = RuleId::new();
        let rec = IdempotencyRecord::new("doomed".into(), rid, Version(1), "x".into());
        store_response(&conn, &rec).expect("store");
        assert_eq!(count(&conn).expect("count"), 1);

        let n = forget(&conn, "doomed").expect("forget");
        assert_eq!(n, 1);
        assert_eq!(count(&conn).expect("count"), 0);

        // 二次删除返回 0（不报错）
        let n = forget(&conn, "doomed").expect("forget again");
        assert_eq!(n, 0);
    }

    #[test]
    fn count_zero_for_empty_table() {
        let (conn, _dir) = fresh_db();
        assert_eq!(count(&conn).expect("count"), 0);
    }

    #[test]
    fn count_grows_after_multiple_writes() {
        let (conn, _dir) = fresh_db();
        let rid = RuleId::new();
        for i in 0..5 {
            let rec = IdempotencyRecord::new(
                format!("req-{i:03}"),
                rid,
                Version(1),
                format!(r#"{{"i":{i}}}"#),
            );
            store_response(&conn, &rec).expect("store");
        }
        assert_eq!(count(&conn).expect("count"), 5);
    }

    #[test]
    fn with_created_at_overrides_timestamp() {
        let (conn, _dir) = fresh_db();
        let rid = RuleId::new();
        let rec = IdempotencyRecord::new("ts-test".into(), rid, Version(1), "{}".into())
            .with_created_at("2026-08-14T12:34:56Z".into());
        store_response(&conn, &rec).expect("store");
        let cached = get_cached_response(&conn, "ts-test")
            .expect("get")
            .expect("cached");
        assert_eq!(cached.created_at, "2026-08-14T12:34:56Z");
    }
}
