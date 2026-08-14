//! 审计写入与 JSONL 导出（task 24 落地）。
//!
//! ## 设计原则
//!
//! - **每次执行 / publish / rollback 都落一行 `audit_traces`**：与 rules 表形成
//!   「元数据 vs 事件」分离的两张表；通过 `rule_id + version` 反向联查。
//! - **`trace_id` 由调用方生成 UUID v4**：避免同一 request_id 重复写入造成主键冲突。
//! - **JSONL 导出按 `rule_id` 过滤，可选 `version`**：与 spec.md「审计包导出」对齐。
//! - **导出 JOIN rules 拿 author**：`audit_traces` 表本身不含 author（schema 演进优先）；
//!   JOIN 后写入 JSONL 时附带 author，便于飞检 / 物价员复核「谁装的规则在什么时刻执行」。
//! - **`reason` 列**：task 22 failure policy 引入，本模块写入层支持可选 reason；
//!   旧调用方不传 reason 时落 `''`。
//!
//! ## 模块入口
//!
//! - [`AuditRecord`]：与 `audit_traces` 表行一一对应的内存结构（含 `reason` v2 列）。
//! - [`AuditAction`]：业务 action 枚举（`charge` / `refund` / `alert`），与
//!   [`crate::adapters::settlement::DecisionAction`] 对齐；JSON 序列化时输出小写字符串。
//! - [`write_audit`]：单行 INSERT，写入 `audit_traces` 表；`trace_id` 必须非空。
//! - [`export_audit_jsonl`]：按 `rule_id` [AND `version`] 查询并以 JSONL 写入 `out` 路径；
//!   JOIN rules 表把作者信息附在每条 JSON 行。
//! - [`count_traces`]：辅助函数，给 /healthz / 启动 banner 报告审计行数。

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::db::DbError;
use crate::ids::{RuleId, Version};

/// 审计动作枚举（与 `adapters::settlement::DecisionAction` 对齐）。
///
/// JSON 序列化时输出小写字符串 `"charge"` / `"refund"` / `"alert"`，与
/// `spec.md` 「`{ rule_id, version, action: charge|refund|alert, amount_cents, ... }`」
/// 完全对齐。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditAction {
    Charge,
    Refund,
    Alert,
}

impl AuditAction {
    /// 取字符串字面值（与 `audit_traces.action` 列直接对应）。
    pub const fn as_str(self) -> &'static str {
        match self {
            AuditAction::Charge => "charge",
            AuditAction::Refund => "refund",
            AuditAction::Alert => "alert",
        }
    }
}

impl std::fmt::Display for AuditAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for AuditAction {
    type Err = AuditActionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "charge" => Ok(AuditAction::Charge),
            "refund" => Ok(AuditAction::Refund),
            "alert" => Ok(AuditAction::Alert),
            other => Err(AuditActionError::Unknown(other.to_string())),
        }
    }
}

/// AuditAction 解析错误。
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuditActionError {
    #[error("未知 action 字面值：{0}")]
    Unknown(String),
}

/// 一条审计记录（与 `audit_traces` 表行一一对应）。
///
/// 字段命名与 JSONL 导出形态对齐：`trace_id` / `rule_id` / `version` / `request_id` /
/// `opc` / `action` / `amount_cents` / `adopted` / `helper_calls` / `ts` / `reason`。
///
/// `author` 不在 `audit_traces` 表中（schema 演进优先），由 [`export_audit_jsonl`]
/// JOIN rules 表填充；写入层不接收 author 字段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// 主键 UUID v4，由调用方（或 `AuditRecord::with_new_trace_id`）生成。
    pub trace_id: String,
    pub rule_id: RuleId,
    pub version: Version,
    /// request_id 可为空字符串（非幂等场景）。
    pub request_id: String,
    /// 触发该审计的 opcode（execute 场景下常用 `OP_EXIT=0x90`；publish / rollback 可写 0）。
    pub opc: u32,
    pub action: AuditAction,
    pub amount_cents: i64,
    pub adopted: bool,
    pub helper_calls: i32,
    /// RFC3339 / Unix-seconds 字符串（与 [`now_iso8601`] / 调用方约定一致）。
    pub ts: String,
    /// failure policy 写入的具体原因；普通执行场景留空。
    pub reason: String,
}

impl AuditRecord {
    /// 构造一条审计记录（不自动生成 trace_id）。
    ///
    /// 大多数调用方应使用 [`AuditRecord::with_new_trace_id`] 一步生成。
    pub fn new(
        rule_id: RuleId,
        version: Version,
        action: AuditAction,
        amount_cents: i64,
    ) -> Self {
        Self {
            trace_id: String::new(),
            rule_id,
            version,
            request_id: String::new(),
            opc: 0,
            action,
            amount_cents,
            adopted: false,
            helper_calls: 0,
            ts: now_iso8601(),
            reason: String::new(),
        }
    }

    /// 一步生成：自动生成 `trace_id` UUID v4 并填入当前时间戳。
    pub fn with_new_trace_id(
        rule_id: RuleId,
        version: Version,
        action: AuditAction,
        amount_cents: i64,
    ) -> Self {
        let mut rec = Self::new(rule_id, version, action, amount_cents);
        rec.trace_id = Uuid::new_v4().to_string();
        rec
    }

    /// 链式：设置 request_id（用于幂等键 / 重试追踪）。
    pub fn with_request_id(mut self, request_id: String) -> Self {
        self.request_id = request_id;
        self
    }

    /// 链式：设置 opc（触发该审计的 opcode）。
    pub fn with_opc(mut self, opc: u32) -> Self {
        self.opc = opc;
        self
    }

    /// 链式：设置 adopted（HIS 主流程是否采纳了建议值）。
    pub fn with_adopted(mut self, adopted: bool) -> Self {
        self.adopted = adopted;
        self
    }

    /// 链式：设置 helper_calls（沙箱内 helper 调用次数）。
    pub fn with_helper_calls(mut self, helper_calls: i32) -> Self {
        self.helper_calls = helper_calls;
        self
    }

    /// 链式：设置 ts（RFC3339 / Unix-seconds 字符串）。
    pub fn with_ts(mut self, ts: String) -> Self {
        self.ts = ts;
        self
    }

    /// 链式：设置 reason（failure policy 的具体原因）。
    pub fn with_reason(mut self, reason: String) -> Self {
        self.reason = reason;
        self
    }
}

/// 审计包导出 / 写入错误。
#[derive(Debug, Error)]
pub enum AuditExportError {
    /// SQLite 操作失败（INSERT / SELECT / 迁移）。
    #[error("审计表查询失败：{0}")]
    Db(#[source] DbError),

    /// SQLite 底层错误（rusqlite）。
    #[error("SQLite 操作失败：{0}")]
    Sqlite(#[from] rusqlite::Error),

    /// JSON 序列化失败（理论上 AuditRecord 字段不会触发，但留口）。
    #[error("审计行 JSON 序列化失败：{0}")]
    Json(#[from] serde_json::Error),

    /// 写出文件失败。
    #[error("写入审计包失败 {path:?}：{source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl From<DbError> for AuditExportError {
    fn from(e: DbError) -> Self {
        Self::Db(e)
    }
}

/// 写入一行审计记录到 `audit_traces` 表。
///
/// **要求 `trace_id` 非空**（主键约束）；调用方应使用
/// [`AuditRecord::with_new_trace_id`] 自动生成，或自行传入 UUID v4 字符串。
///
/// 写入策略：单条 INSERT；不显式开事务（SQLite 单语句即原子）。
pub fn write_audit(conn: &Connection, record: &AuditRecord) -> Result<(), AuditExportError> {
    if record.trace_id.is_empty() {
        return Err(AuditExportError::Write {
            path: PathBuf::from("<audit_traces table>"),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "trace_id 不能为空（请用 AuditRecord::with_new_trace_id 生成）",
            ),
        });
    }

    conn.execute(
        r#"
        INSERT INTO audit_traces (
            trace_id, rule_id, version, request_id, opc, action,
            amount_cents, adopted, helper_calls, ts, reason
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
        "#,
        params![
            record.trace_id,
            record.rule_id.to_string(),
            record.version.value(),
            record.request_id,
            record.opc as i64,
            record.action.as_str(),
            record.amount_cents,
            record.adopted as i64,
            record.helper_calls as i64,
            record.ts,
            record.reason,
        ],
    )?;

    Ok(())
}

/// 计数：返回 `audit_traces` 表的总行数（启动 banner / 健康检查用）。
pub fn count_traces(conn: &Connection) -> Result<i64, AuditExportError> {
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM audit_traces", [], |row| row.get(0))?;
    Ok(n)
}

/// 按 `rule_id` [AND `version`] 查询审计行，连同 rules.author 一起返回。
fn select_audit_rows(
    conn: &Connection,
    rule_id: &RuleId,
    version: Option<Version>,
) -> Result<Vec<AuditExportRow>, AuditExportError> {
    // SQL 设计：
    //   - LEFT JOIN rules 拿 author；规则若已被删除，author 留空字符串（不应发生
    //     ——rules 的 PK 是 (rule_id, version)，但 audit_traces 是「事件流」，
    //     在发布前清理 / 测试夹具场景下可能有悬挂）。
    //   - WHERE rule_id = ?1 [AND version = ?2]
    //   - 排序：单版本按 ts ASC, trace_id ASC（task 15 CLI replay-audit 已采用）；
    //     多版本按 version ASC, ts ASC, trace_id ASC（飞检复核的时间线稳定）。
    let (sql, has_version) = match version {
        Some(_) => (
            "SELECT t.trace_id, t.rule_id, t.version, t.request_id, t.opc, \
                    t.action, t.amount_cents, t.adopted, t.helper_calls, \
                    t.ts, t.reason, COALESCE(r.author, '') \
             FROM audit_traces t \
             LEFT JOIN rules r ON r.rule_id = t.rule_id AND r.version = t.version \
             WHERE t.rule_id = ?1 AND t.version = ?2 \
             ORDER BY t.ts ASC, t.trace_id ASC"
                .to_string(),
            true,
        ),
        None => (
            "SELECT t.trace_id, t.rule_id, t.version, t.request_id, t.opc, \
                    t.action, t.amount_cents, t.adopted, t.helper_calls, \
                    t.ts, t.reason, COALESCE(r.author, '') \
             FROM audit_traces t \
             LEFT JOIN rules r ON r.rule_id = t.rule_id AND r.version = t.version \
             WHERE t.rule_id = ?1 \
             ORDER BY t.version ASC, t.ts ASC, t.trace_id ASC"
                .to_string(),
            false,
        ),
    };

    let mut stmt = conn.prepare(&sql)?;
    let rows_iter = if has_version {
        stmt.query_map(
            params![rule_id.to_string(), version.unwrap().value()],
            map_export_row,
        )?
    } else {
        stmt.query_map(params![rule_id.to_string()], map_export_row)?
    };

    let mut out = Vec::new();
    for r in rows_iter {
        out.push(r?);
    }
    Ok(out)
}

fn map_export_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditExportRow> {
    let opc_int: i64 = row.get(4)?;
    let amount_cents: i64 = row.get(6)?;
    let adopted_int: i64 = row.get(7)?;
    let helper_calls_int: i64 = row.get(8)?;
    let version_int: i64 = row.get(2)?;
    Ok(AuditExportRow {
        trace_id: row.get(0)?,
        rule_id: row.get(1)?,
        version: Version(version_int as u32),
        request_id: row.get(3)?,
        opc: opc_int as u32,
        action_str: row.get(5)?,
        amount_cents,
        adopted: adopted_int != 0,
        helper_calls: helper_calls_int as i32,
        ts: row.get(9)?,
        reason: row.get(10)?,
        author: row.get(11)?,
    })
}

/// JOIN 后的导出行（含 author）；仅供 [`export_audit_jsonl`] 内部使用。
struct AuditExportRow {
    trace_id: String,
    rule_id: String,
    version: Version,
    request_id: String,
    opc: u32,
    action_str: String,
    amount_cents: i64,
    adopted: bool,
    helper_calls: i32,
    ts: String,
    reason: String,
    author: String,
}

impl AuditExportRow {
    /// 序列化为 JSONL 一行；字段顺序与 spec.md「审计包导出」一致。
    fn to_jsonl(&self) -> Result<String, AuditExportError> {
        // 用 serde_json::Value 显式组装，保证字段顺序与 task 24 spec 完全一致。
        // 同时确保 `adopted` 序列化为 JSON bool（不是 0/1 整数）。
        let action_value: &str = &self.action_str;
        let obj = serde_json::json!({
            "trace_id": self.trace_id,
            "rule_id": self.rule_id,
            "version": self.version.value() as i64,
            "request_id": self.request_id,
            "opc": self.opc as i64,
            "action": action_value,
            "amount_cents": self.amount_cents,
            "adopted": self.adopted,
            "helper_calls": self.helper_calls as i64,
            "ts": self.ts,
            "reason": self.reason,
            "author": self.author,
        });
        Ok(serde_json::to_string(&obj)?)
    }
}

/// 导出指定规则的审计记录为 JSONL 文件。
///
/// - `rule_id`：必填，按规则 ID 过滤。
/// - `version`：可选；不传则导出该规则全部版本（按 version ASC 排序）。
/// - `out`：输出文件路径（JSONL；每行一条审计记录）。
///
/// **返回值**：写入的总行数（用于调用方在 stderr / progress 中汇报）。
pub fn export_audit_jsonl(
    conn: &Connection,
    rule_id: &RuleId,
    version: Option<Version>,
    out: &Path,
) -> Result<usize, AuditExportError> {
    let rows = select_audit_rows(conn, rule_id, version)?;

    let file = File::create(out).map_err(|source| AuditExportError::Write {
        path: out.to_path_buf(),
        source,
    })?;
    let mut writer = BufWriter::new(file);

    let mut count = 0usize;
    for r in &rows {
        let line = r.to_jsonl()?;
        writeln!(writer, "{line}").map_err(|source| AuditExportError::Write {
            path: out.to_path_buf(),
            source,
        })?;
        count += 1;
    }
    writer.flush().map_err(|source| AuditExportError::Write {
        path: out.to_path_buf(),
        source,
    })?;
    Ok(count)
}

// ---- 时间戳 helper ----

/// 取当前 UTC 时间的 Unix-seconds 字符串。
///
/// 与 [`super::rules::now_iso8601`] 保持一致（避免引入 chrono / time 依赖）；
/// 飞检 / 复核场景下 Unix 秒字符串已足够定位时间窗口。
fn now_iso8601() -> String {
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
    use tempfile::tempdir;

    /// 一次性工具：开 DB 并迁到最新 schema。
    fn open_temp_db() -> Connection {
        let dir = tempdir().expect("tempdir");
        super::super::db::open(dir.path().join("audit.db")).expect("open")
    }

    /// 一次性工具：插入一条最小的 rule 记录（rules 表是 audit_traces JOIN 的对象，
    /// 没写规则就没法导出 author）。
    fn insert_minimal_rule(conn: &Connection, rule_id: &RuleId, version: Version, author: &str) {
        use super::super::rules::{insert, RuleRecord, RuleStatus};
        let rec = RuleRecord {
            rule_id: *rule_id,
            version,
            status: RuleStatus::Published,
            bytecode: vec![0x90, 0, 0, 0, 0, 0, 0, 0],
            bytecode_hash: "deadbeefcafebabe".into(),
            author: author.into(),
            published_at: String::new(),
            retired_at: String::new(),
            audit_log_ref: String::new(),
            prev_version: None,
        };
        insert(conn, &rec).expect("insert rule");
    }

    // ---- AuditAction enum ----

    #[test]
    fn audit_action_as_str_matches_spec() {
        assert_eq!(AuditAction::Charge.as_str(), "charge");
        assert_eq!(AuditAction::Refund.as_str(), "refund");
        assert_eq!(AuditAction::Alert.as_str(), "alert");
    }

    #[test]
    fn audit_action_serializes_as_lowercase_string() {
        let json = serde_json::to_string(&AuditAction::Charge).expect("serialize");
        assert_eq!(json, "\"charge\"");
        let json = serde_json::to_string(&AuditAction::Refund).expect("serialize");
        assert_eq!(json, "\"refund\"");
        let json = serde_json::to_string(&AuditAction::Alert).expect("serialize");
        assert_eq!(json, "\"alert\"");
    }

    #[test]
    fn audit_action_from_str_round_trip() {
        for a in [
            AuditAction::Charge,
            AuditAction::Refund,
            AuditAction::Alert,
        ] {
            let parsed: AuditAction = a.as_str().parse().expect("parse");
            assert_eq!(parsed, a);
        }
        let err = "not_a_kind".parse::<AuditAction>().unwrap_err();
        assert!(matches!(err, AuditActionError::Unknown(_)));
    }

    // ---- AuditRecord builder ----

    #[test]
    fn audit_record_with_new_trace_id_generates_uuid_and_sets_ts() {
        let rid = RuleId::new();
        let rec = AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Charge, 12_345);
        assert!(!rec.trace_id.is_empty(), "trace_id 必须由 UUID v4 填充");
        // UUID v4 字符串形如 "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx" (36 chars)
        assert_eq!(rec.trace_id.len(), 36);
        assert!(
            rec.trace_id.chars().filter(|c| *c == '-').count() == 4,
            "UUID v4 应有 4 个连字符"
        );
        assert!(!rec.ts.is_empty(), "ts 应由 now_iso8601 自动填充");
        assert_eq!(rec.amount_cents, 12_345);
        assert_eq!(rec.action, AuditAction::Charge);
        assert!(!rec.adopted);
        assert_eq!(rec.helper_calls, 0);
        assert!(rec.reason.is_empty());
        assert!(rec.request_id.is_empty());
        assert_eq!(rec.opc, 0);
    }

    #[test]
    fn audit_record_builder_chain_methods() {
        let rid = RuleId::new();
        let rec = AuditRecord::new(rid, Version(2), AuditAction::Refund, 5_000)
            .with_request_id("req-abc".into())
            .with_opc(0x90)
            .with_adopted(true)
            .with_helper_calls(4)
            .with_ts("2026-08-14T10:00:00Z".into())
            .with_reason("verifier rejected".into());
        assert_eq!(rec.request_id, "req-abc");
        assert_eq!(rec.opc, 0x90);
        assert!(rec.adopted);
        assert_eq!(rec.helper_calls, 4);
        assert_eq!(rec.ts, "2026-08-14T10:00:00Z");
        assert_eq!(rec.reason, "verifier rejected");
    }

    // ---- write_audit ----

    #[test]
    fn write_audit_persists_all_fields_round_trip() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_minimal_rule(&conn, &rid, Version(1), "物价员-张三");

        let rec = AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Charge, 12_345)
            .with_request_id("req-001".into())
            .with_opc(0x90)
            .with_adopted(true)
            .with_helper_calls(3)
            .with_ts("2026-08-14T10:00:00Z".into());

        write_audit(&conn, &rec).expect("write_audit");

        // 反查
        let row: (String, String, i64, String, i64, String, i64, i64, i64, String, String) =
            conn.query_row(
                "SELECT trace_id, rule_id, version, request_id, opc, action, \
                        amount_cents, adopted, helper_calls, ts, reason \
                 FROM audit_traces WHERE trace_id = ?1",
                params![rec.trace_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                        row.get(9)?,
                        row.get(10)?,
                    ))
                },
            )
            .expect("query_row");

        assert_eq!(row.0, rec.trace_id);
        assert_eq!(row.1, rid.to_string());
        assert_eq!(row.2, 1);
        assert_eq!(row.3, "req-001");
        assert_eq!(row.4, 0x90);
        assert_eq!(row.5, "charge");
        assert_eq!(row.6, 12_345);
        assert_eq!(row.7, 1, "adopted=true 应落 1");
        assert_eq!(row.8, 3);
        assert_eq!(row.9, "2026-08-14T10:00:00Z");
        assert_eq!(row.10, "", "未设 reason 应落空字符串");
    }

    #[test]
    fn write_audit_rejects_empty_trace_id() {
        let conn = open_temp_db();
        let mut rec = AuditRecord::new(RuleId::new(), Version(1), AuditAction::Charge, 0);
        rec.trace_id = String::new();
        let err = write_audit(&conn, &rec).expect_err("empty trace_id must fail");
        assert!(matches!(err, AuditExportError::Write { .. }));
    }

    #[test]
    fn write_audit_duplicate_trace_id_returns_sqlite_error() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_minimal_rule(&conn, &rid, Version(1), "物价员");

        let mut rec = AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Charge, 0);
        rec.trace_id = "duplicate-trace".into();
        write_audit(&conn, &rec).expect("first write");

        let err = write_audit(&conn, &rec).expect_err("duplicate must fail");
        assert!(matches!(err, AuditExportError::Sqlite(_)));
    }

    #[test]
    fn write_audit_persists_failure_policy_reason() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_minimal_rule(&conn, &rid, Version(1), "");

        let rec = AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Alert, 0)
            .with_reason("字段 99 不在白名单内".into());
        write_audit(&conn, &rec).expect("write_audit");

        let reason: String = conn
            .query_row(
                "SELECT reason FROM audit_traces WHERE trace_id = ?1",
                params![rec.trace_id],
                |row| row.get(0),
            )
            .expect("query_row");
        assert_eq!(reason, "字段 99 不在白名单内");
    }

    #[test]
    fn write_audit_amount_cents_can_be_negative_for_refund() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_minimal_rule(&conn, &rid, Version(1), "");

        let rec = AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Refund, -5_400);
        write_audit(&conn, &rec).expect("write_audit");

        let amount: i64 = conn
            .query_row(
                "SELECT amount_cents FROM audit_traces WHERE trace_id = ?1",
                params![rec.trace_id],
                |row| row.get(0),
            )
            .expect("query_row");
        assert_eq!(amount, -5_400, "应退金额允许负数");
    }

    // ---- count_traces ----

    #[test]
    fn count_traces_returns_zero_for_empty_table() {
        let conn = open_temp_db();
        assert_eq!(count_traces(&conn).expect("count"), 0);
    }

    #[test]
    fn count_traces_increments_after_writes() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_minimal_rule(&conn, &rid, Version(1), "");
        for i in 0..5 {
            let rec = AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Charge, i);
            write_audit(&conn, &rec).expect("write");
        }
        assert_eq!(count_traces(&conn).expect("count"), 5);
    }

    // ---- export_audit_jsonl ----

    #[test]
    fn export_audit_jsonl_writes_one_line_per_record() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_minimal_rule(&conn, &rid, Version(1), "物价员-张三");

        // 写 3 条 charge + 1 条 alert
        let cases = [
            (AuditAction::Charge, 1_000_i64, true),
            (AuditAction::Charge, 2_000, true),
            (AuditAction::Charge, 3_000, true),
            (AuditAction::Alert, 0, false),
        ];
        for (i, (action, amount, adopted)) in cases.iter().enumerate() {
            let mut r = AuditRecord::with_new_trace_id(rid, Version(1), *action, *amount);
            r.trace_id = format!("trace-uuid-{i}");
            r.ts = format!("2026-08-14T10:0{i}:00Z");
            r.request_id = format!("req-{i}");
            r.adopted = *adopted;
            write_audit(&conn, &r).expect("write");
        }

        let dir = tempdir().expect("tempdir out");
        let out_path = dir.path().join("audit.jsonl");
        let count = export_audit_jsonl(&conn, &rid, None, &out_path).expect("export");
        assert_eq!(count, 4);

        let content = std::fs::read_to_string(&out_path).expect("read");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 4, "JSONL 行数应等于审计行数");

        // 第一行应是 trace-uuid-0（按 ts ASC 排序）
        let first: serde_json::Value = serde_json::from_str(lines[0]).expect("parse first");
        assert_eq!(first["trace_id"], "trace-uuid-0");
        assert_eq!(first["rule_id"], rid.to_string());
        assert_eq!(first["action"], "charge");
        assert_eq!(first["amount_cents"], 1_000);
        assert_eq!(first["adopted"], serde_json::Value::Bool(true));
        assert_eq!(first["author"], "物价员-张三", "JOIN 应拿到 author");
        assert_eq!(first["ts"], "2026-08-14T10:00:00Z");
    }

    #[test]
    fn export_audit_jsonl_filters_by_version_when_provided() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_minimal_rule(&conn, &rid, Version(1), "");
        insert_minimal_rule(&conn, &rid, Version(2), "");

        // v1 写 2 条，v2 写 3 条
        for i in 0..2 {
            let mut r = AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Charge, i);
            r.trace_id = format!("v1-{i}");
            r.ts = format!("2026-08-14T10:0{i}:00Z");
            write_audit(&conn, &r).expect("write v1");
        }
        for i in 0..3 {
            let mut r = AuditRecord::with_new_trace_id(rid, Version(2), AuditAction::Refund, i);
            r.trace_id = format!("v2-{i}");
            r.ts = format!("2026-08-14T10:0{i}:00Z");
            write_audit(&conn, &r).expect("write v2");
        }

        let dir = tempdir().expect("tempdir");
        let out_v1 = dir.path().join("v1.jsonl");
        let count_v1 =
            export_audit_jsonl(&conn, &rid, Some(Version(1)), &out_v1).expect("export v1");
        assert_eq!(count_v1, 2);

        let out_all = dir.path().join("all.jsonl");
        let count_all = export_audit_jsonl(&conn, &rid, None, &out_all).expect("export all");
        assert_eq!(count_all, 5);

        // 检查 v1 导出只含 v1 行
        let v1_content = std::fs::read_to_string(&out_v1).expect("read");
        for line in v1_content.lines() {
            let v: serde_json::Value = serde_json::from_str(line).expect("parse");
            assert_eq!(v["version"], 1);
        }
    }

    #[test]
    fn export_audit_jsonl_returns_zero_for_unknown_rule() {
        let conn = open_temp_db();
        let dir = tempdir().expect("tempdir");
        let out = dir.path().join("empty.jsonl");
        let count =
            export_audit_jsonl(&conn, &RuleId::new(), None, &out).expect("export empty");
        assert_eq!(count, 0, "未知 rule_id 应返回 0 行而非报错");
        let content = std::fs::read_to_string(&out).expect("read");
        assert!(content.is_empty(), "空导出文件应是 0 字节");
    }

    #[test]
    fn export_audit_jsonl_file_can_be_reparsed_into_structs() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_minimal_rule(&conn, &rid, Version(1), "物价员-李四");

        let rec = AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Charge, 9_999)
            .with_request_id("req-reparse".into())
            .with_opc(0x90)
            .with_adopted(true)
            .with_helper_calls(2)
            .with_ts("2026-08-14T11:00:00Z".into())
            .with_reason("".into());
        write_audit(&conn, &rec).expect("write");

        let dir = tempdir().expect("tempdir");
        let out = dir.path().join("audit.jsonl");
        export_audit_jsonl(&conn, &rid, None, &out).expect("export");

        let content = std::fs::read_to_string(&out).expect("read");
        let parsed: serde_json::Value = serde_json::from_str(content.trim()).expect("parse");
        assert_eq!(parsed["trace_id"], rec.trace_id);
        assert_eq!(parsed["rule_id"], rid.to_string());
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["request_id"], "req-reparse");
        assert_eq!(parsed["opc"], 0x90);
        assert_eq!(parsed["action"], "charge");
        assert_eq!(parsed["amount_cents"], 9_999);
        assert_eq!(parsed["adopted"], serde_json::Value::Bool(true));
        assert_eq!(parsed["helper_calls"], 2);
        assert_eq!(parsed["ts"], "2026-08-14T11:00:00Z");
        assert_eq!(parsed["reason"], "");
        assert_eq!(parsed["author"], "物价员-李四");
    }

    #[test]
    fn export_audit_jsonl_sorts_by_version_then_ts_then_trace_id() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_minimal_rule(&conn, &rid, Version(1), "");
        insert_minimal_rule(&conn, &rid, Version(2), "");

        // 故意乱序写入：v2 的 ts 早于 v1 的 ts
        let cases = [
            (2_u32, "trace-v2-a", "2026-08-14T09:00:00Z"),
            (1, "trace-v1-z", "2026-08-14T10:00:00Z"),
            (1, "trace-v1-a", "2026-08-14T10:00:00Z"),
            (2, "trace-v2-b", "2026-08-14T11:00:00Z"),
        ];
        for (v, tid, ts) in cases.iter() {
            let mut r = AuditRecord::with_new_trace_id(rid, Version(*v), AuditAction::Charge, 0);
            r.trace_id = (*tid).into();
            r.ts = (*ts).into();
            write_audit(&conn, &r).expect("write");
        }

        let dir = tempdir().expect("tempdir");
        let out = dir.path().join("sorted.jsonl");
        export_audit_jsonl(&conn, &rid, None, &out).expect("export");

        let content = std::fs::read_to_string(&out).expect("read");
        let trace_order: Vec<String> = content
            .lines()
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).expect("parse");
                v["trace_id"].as_str().unwrap().to_string()
            })
            .collect();
        // 期望顺序：v1 先（按 ts ASC, trace_id ASC）→ v1-a, v1-z；再 v2（按 ts ASC）→ v2-a, v2-b
        assert_eq!(
            trace_order,
            vec![
                "trace-v1-a".to_string(),
                "trace-v1-z".to_string(),
                "trace-v2-a".to_string(),
                "trace-v2-b".to_string(),
            ]
        );
    }

    #[test]
    fn export_audit_jsonl_handles_missing_author_with_left_join() {
        // 当 rules 行被删除（悬挂 audit_traces），LEFT JOIN 应让 author 落空字符串而非报错。
        let conn = open_temp_db();
        let rid = RuleId::new();

        // 仅写审计，不写 rule
        let rec = AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Charge, 100);
        write_audit(&conn, &rec).expect("write");

        let dir = tempdir().expect("tempdir");
        let out = dir.path().join("orphan.jsonl");
        export_audit_jsonl(&conn, &rid, None, &out).expect("export should not fail");

        let content = std::fs::read_to_string(&out).expect("read");
        let parsed: serde_json::Value = serde_json::from_str(content.trim()).expect("parse");
        assert_eq!(parsed["author"], "", "悬挂审计行 author 应为空字符串");
    }

    #[test]
    fn export_audit_jsonl_io_error_when_path_invalid() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_minimal_rule(&conn, &rid, Version(1), "");

        let rec = AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Charge, 0);
        write_audit(&conn, &rec).expect("write");

        // 写到不存在的目录（应 IO 失败）
        let bogus = PathBuf::from("/nonexistent-xyz/audit.jsonl");
        let err = export_audit_jsonl(&conn, &rid, None, &bogus).expect_err("must fail");
        assert!(matches!(err, AuditExportError::Write { .. }));
    }

    // ---- 端到端 round-trip：write → export → 反序列化 ----

    #[test]
    fn end_to_end_write_export_reparse_round_trip() {
        let conn = open_temp_db();
        let rid = RuleId::new();
        insert_minimal_rule(&conn, &rid, Version(1), "财务-王五");

        // 写 5 条记录
        let originals = vec![
            AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Charge, 1_000)
                .with_request_id("req-A".into())
                .with_adopted(true)
                .with_helper_calls(1),
            AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Charge, 2_500)
                .with_request_id("req-B".into())
                .with_adopted(true)
                .with_helper_calls(1),
            AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Refund, -800)
                .with_request_id("req-C".into())
                .with_adopted(false),
            AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Alert, 0)
                .with_reason("字段越界".into()),
            AuditRecord::with_new_trace_id(rid, Version(1), AuditAction::Charge, 3_200)
                .with_request_id("req-E".into())
                .with_adopted(true)
                .with_helper_calls(2),
        ];
        for r in &originals {
            write_audit(&conn, r).expect("write");
        }

        // 导出
        let dir = tempdir().expect("tempdir");
        let out = dir.path().join("e2e.jsonl");
        let count = export_audit_jsonl(&conn, &rid, None, &out).expect("export");
        assert_eq!(count, originals.len());

        // 反序列化每条 JSONL 行；断言 trace_id / amount_cents / adopted / author 等关键字段一致
        let content = std::fs::read_to_string(&out).expect("read");
        let reparsed: Vec<serde_json::Value> = content
            .lines()
            .map(|l| serde_json::from_str(l).expect("parse"))
            .collect();

        assert_eq!(reparsed.len(), originals.len());
        // 按 ts ASC 排序后第一行应是写入顺序的第一条（控制 ts 时间）
        // 这里我们用 trace_id 集合断言完整性而非顺序（端到端验证足够）
        let parsed_trace_ids: std::collections::HashSet<&str> = reparsed
            .iter()
            .map(|v| v["trace_id"].as_str().unwrap())
            .collect();
        let original_trace_ids: std::collections::HashSet<&str> = originals
            .iter()
            .map(|r| r.trace_id.as_str())
            .collect();
        assert_eq!(
            parsed_trace_ids, original_trace_ids,
            "导出 trace_id 集合必须与写入集合一致"
        );

        // 任选第一条断言关键字段
        let sample = reparsed
            .iter()
            .find(|v| v["trace_id"] == originals[0].trace_id)
            .expect("first record");
        assert_eq!(sample["rule_id"], rid.to_string());
        assert_eq!(sample["version"], 1);
        assert_eq!(sample["action"], "charge");
        assert_eq!(sample["amount_cents"], 1_000);
        assert_eq!(sample["adopted"], serde_json::Value::Bool(true));
        assert_eq!(sample["helper_calls"], 1);
        assert_eq!(sample["request_id"], "req-A");
        assert_eq!(sample["author"], "财务-王五");
    }
}