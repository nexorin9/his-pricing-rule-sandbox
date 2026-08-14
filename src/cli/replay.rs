//! CLI `replay-audit` 子命令：导出 `audit_traces` 表为 JSONL 审计包。
//!
//! ## 设计原则
//!
//! - **直接查询 `audit_traces` 表**：本 task 15 先于 task 24（审计写入层）落地，
//!   但 `audit_traces` 表 schema 已由 task 13 落地，故 CLI 可直接 SELECT。
//! - **JSONL 行结构与 spec.md 一致**：每行 = 一条 audit_traces 行的 JSON 表达，
//!   便于下游消费（grep / jq / pandas）。
//! - **可选 `--rule-id` / `--version` 过滤**：避免一次导出全部历史；CLI 默认按 rule_id 过滤。
//! - **`--out` 默认 stdout**：便于管道组合（`replay-audit ... > audit.jsonl`）。

use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Args;

use crate::open_db;
use crate::RuleId;
use crate::Version;

/// `replay-audit` 子命令参数。
#[derive(Debug, Args)]
pub struct ReplayAuditArgs {
    /// 规则 ID（必填；spec 中「按 rule_id 导出」是主流场景）。
    #[arg(long)]
    pub rule_id: String,

    /// 版本号（可选；不传则导出该 rule_id 的所有版本）。
    #[arg(long)]
    pub version: Option<u32>,

    /// 导出文件路径；传 `-` 或省略则写到 stdout。
    #[arg(long, default_value = "-")]
    pub out: String,

    /// 覆盖默认 DB 路径（默认 `./data/sandbox.db`）。
    #[arg(long)]
    pub db_path: Option<PathBuf>,
}

/// 一条 `audit_traces` 行的 JSON 镜像（与 db.rs v1 迁移的字段顺序一致）。
///
/// 字段命名与 HTTP `AuditRecord` 对齐，便于下游消费；时间戳直接以 `ts` 字符串承载
/// （task 24 写入层会用 RFC3339 格式；本 CLI 不做格式假设，原样透传）。
#[derive(Debug, serde::Serialize)]
struct AuditRecord {
    trace_id: String,
    rule_id: String,
    version: i64,
    request_id: String,
    opc: i64,
    action: String,
    amount_cents: i64,
    adopted: bool,
    helper_calls: i64,
    ts: String,
}

pub fn replay_audit(args: ReplayAuditArgs) -> Result<()> {
    let rule_id: RuleId = args
        .rule_id
        .parse()
        .with_context(|| format!("rule_id '{}' 不是合法的 uuid v4 字符串", args.rule_id))?;

    let conn = open_db(
        args.db_path
            .clone()
            .unwrap_or_else(|| PathBuf::from("./data/sandbox.db")),
    )
    .context("打开数据库失败")?;

    // 构造 SQL：WHERE rule_id = ?1 [AND version = ?2] ORDER BY ts ASC, trace_id ASC
    let (sql, version_filter): (String, Option<Version>) = match args.version {
        Some(v) => (
            "SELECT trace_id, rule_id, version, request_id, opc, action, \
                    amount_cents, adopted, helper_calls, ts \
             FROM audit_traces WHERE rule_id = ?1 AND version = ?2 \
             ORDER BY ts ASC, trace_id ASC"
                .to_string(),
            Some(Version(v)),
        ),
        None => (
            "SELECT trace_id, rule_id, version, request_id, opc, action, \
                    amount_cents, adopted, helper_calls, ts \
             FROM audit_traces WHERE rule_id = ?1 \
             ORDER BY version ASC, ts ASC, trace_id ASC"
                .to_string(),
            None,
        ),
    };

    // 执行查询
    let mut stmt = conn.prepare(&sql).context("构造查询语句失败")?;
    let rows: Vec<AuditRecord> = if let Some(v) = version_filter {
        stmt.query_map(
            rusqlite::params![rule_id.to_string(), v.value()],
            map_audit_row,
        )
        .context("执行查询失败")?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("读取审计行失败")?
    } else {
        stmt.query_map(rusqlite::params![rule_id.to_string()], map_audit_row)
            .context("执行查询失败")?
            .collect::<rusqlite::Result<Vec<_>>>()
            .context("读取审计行失败")?
    };

    if rows.is_empty() {
        eprintln!(
            "提示：规则 {} 的审计表为空（task 24 审计写入层落地后才有数据；当前 task 15 仅提供导出管道）",
            rule_id
        );
    }

    // 输出 JSONL
    let mut writer: Box<dyn Write> = if args.out == "-" {
        Box::new(BufWriter::new(std::io::stdout().lock()))
    } else {
        let path = Path::new(&args.out);
        Box::new(BufWriter::new(
            std::fs::File::create(path)
                .with_context(|| format!("创建导出文件 {:?} 失败", path))?,
        ))
    };

    let mut count = 0usize;
    for r in &rows {
        let line = serde_json::to_string(r).context("审计行 JSON 序列化失败")?;
        writeln!(writer, "{line}").context("写 JSONL 行失败")?;
        count += 1;
    }
    writer.flush().context("flush 输出失败")?;

    // stdout 时不打印摘要（避免污染管道）；写文件时打到 stderr
    if args.out != "-" {
        println!(
            "✓ 已导出 {} 条审计记录到 {:?}（rule_id={}{}）",
            count,
            args.out,
            rule_id,
            args.version
                .map(|v| format!(", version={v}"))
                .unwrap_or_default()
        );
    }
    Ok(())
}

fn map_audit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditRecord> {
    let adopted_int: i64 = row.get(7)?;
    Ok(AuditRecord {
        trace_id: row.get(0)?,
        rule_id: row.get(1)?,
        version: row.get(2)?,
        request_id: row.get(3)?,
        opc: row.get(4)?,
        action: row.get(5)?,
        amount_cents: row.get(6)?,
        adopted: adopted_int != 0,
        helper_calls: row.get(8)?,
        ts: row.get(9)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `AuditRecord` JSON 序列化符合预期（JSONL 行结构稳定）。
    #[test]
    fn audit_record_serializes_to_expected_jsonl_shape() {
        let rec = AuditRecord {
            trace_id: "trace-uuid-1".into(),
            rule_id: "rule-uuid-1".into(),
            version: 1,
            request_id: "req-uuid-1".into(),
            opc: 0,
            action: "charge".into(),
            amount_cents: 32776,
            adopted: true,
            helper_calls: 1,
            ts: "2026-08-14T09:42:00Z".into(),
        };
        let json = serde_json::to_string(&rec).expect("serialize");
        // adopted 必须以 JSON bool 序列化（不是 0/1 整数）
        assert!(json.contains("\"adopted\":true"));
        assert!(json.contains("\"amount_cents\":32776"));
        assert!(json.contains("\"action\":\"charge\""));
        assert!(json.contains("\"ts\":\"2026-08-14T09:42:00Z\""));
    }

    /// `AuditRecord` 序列化 adopted=false 同样稳定。
    #[test]
    fn audit_record_serializes_adopted_false() {
        let rec = AuditRecord {
            trace_id: "trace-uuid-2".into(),
            rule_id: "rule-uuid-2".into(),
            version: 2,
            request_id: "".into(),
            opc: 0,
            action: "alert".into(),
            amount_cents: 0,
            adopted: false,
            helper_calls: 0,
            ts: "".into(),
        };
        let json = serde_json::to_string(&rec).expect("serialize");
        assert!(json.contains("\"adopted\":false"));
        assert!(json.contains("\"action\":\"alert\""));
    }

    /// 端到端：从 audit_traces 表 SELECT 一行后用 map_audit_row 转 AuditRecord。
    #[test]
    fn map_audit_row_round_trip_via_sqlite() {
        use crate::open_db;
        use tempfile::tempdir;

        let dir = tempdir().expect("tempdir");
        let conn = open_db(dir.path().join("audit.db")).expect("open");

        // 直接 INSERT 一行 audit_traces（task 24 落地后由 store::audit 写入）
        conn.execute(
            "INSERT INTO audit_traces
             (trace_id, rule_id, version, request_id, opc, action,
              amount_cents, adopted, helper_calls, ts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![
                "trace-1",
                "rule-1",
                1i64,
                "req-1",
                0x90i64,
                "charge",
                12_345i64,
                1i64, // adopted=true
                3i64,
                "2026-08-14T10:00:00Z",
            ],
        )
        .expect("insert");

        // 反向 SELECT → map_audit_row → AuditRecord
        let mut stmt = conn
            .prepare("SELECT trace_id, rule_id, version, request_id, opc, action, \
                     amount_cents, adopted, helper_calls, ts FROM audit_traces WHERE trace_id='trace-1'")
            .expect("prepare");
        let rec: AuditRecord = stmt
            .query_row([], map_audit_row)
            .expect("query_row");

        assert_eq!(rec.trace_id, "trace-1");
        assert_eq!(rec.rule_id, "rule-1");
        assert_eq!(rec.version, 1);
        assert_eq!(rec.request_id, "req-1");
        assert_eq!(rec.action, "charge");
        assert_eq!(rec.amount_cents, 12_345);
        assert!(rec.adopted);
        assert_eq!(rec.helper_calls, 3);
        assert_eq!(rec.ts, "2026-08-14T10:00:00Z");
    }

    /// 端到端：adopted=0（数字）→ JSON adopted=false（bool）。
    #[test]
    fn map_audit_row_adopted_zero_becomes_false() {
        use crate::open_db;
        use tempfile::tempdir;

        let dir = tempdir().expect("tempdir");
        let conn = open_db(dir.path().join("audit.db")).expect("open");

        conn.execute(
            "INSERT INTO audit_traces
             (trace_id, rule_id, version, opc, action, amount_cents, adopted, helper_calls)
             VALUES ('t2', 'r2', 1, 0, 'alert', 0, 0, 0)",
            [],
        )
        .expect("insert");

        let mut stmt = conn
            .prepare("SELECT trace_id, rule_id, version, request_id, opc, action, \
                     amount_cents, adopted, helper_calls, ts FROM audit_traces WHERE trace_id='t2'")
            .expect("prepare");
        let rec: AuditRecord = stmt.query_row([], map_audit_row).expect("query_row");
        assert!(!rec.adopted, "adopted=0 在 i64 层为 0，应映射为 false");

        let json = serde_json::to_string(&rec).expect("json");
        assert!(json.contains("\"adopted\":false"));
    }
}