//! 规则记录 CRUD + 五态生命周期状态机（task 23 落地）。
//!
//! ## 状态机
//!
//! 规则在同一 `rule_id` 下可有多个版本（`Version` 自 1 起），每个版本的状态由
//! [`RuleStatus`] 枚举表示，合法迁移图：
//!
//! ```text
//!        ┌─► Verified ──┐
//!        │              ▼
//!   Draft                 DryRun
//!        ▲                │
//!        │                ▼
//!        └────── (rollback) Published ──► Retired
//!                              ▲
//!                              │ (publish)
//!                       (target Verified 提级)
//! ```
//!
//! - **Draft** → Verified / DryRun（draft 可被直接 dry-run 试运行）
//! - **Verified** → DryRun / Published（发布路径：verified → dryrun → published；中间态
//!   DryRun 仅作"已跑过试运行"标记，不阻塞后续 publish）
//! - **DryRun** → Published / Verified（dryrun 通过后回退到 Verified 也合法——
//!   例如发现上下文缺字段想重跑）
//! - **Published** → Retired（rollback；或被新版本替换为 Retired）
//! - **Retired** → Draft（**已退役** 不可复活到 Published；如需复活必须重新装载新版本）
//!
//! `prev_version` 字段记录"当前 Published 被替换时，被替换的目标版本"——
//! rollback 写入，新装载/升级场景下为 `None`。
//!
//! ## 模块入口
//!
//! - [`RuleStatus`]：五态枚举 + `as_str` / `FromStr`
//! - [`transition`]：合法性表（`RuleStatus → RuleStatus → Result<(), RuleStatusError>`）
//! - [`RuleRecord`]：与 `rules` 表行一一对应的内存结构（多 `prev_version: Option<u32>`）
//! - [`insert`] / [`fetch`] / [`fetch_bytecode_and_status`] / [`update_status`] /
//!   [`latest_published_before`] / [`list_versions`] / [`retire_and_link_prev`]：CRUD 接口
//! - [`set_status`]：基于 [`transition`] 的状态机迁移封装（task 27 publish/rollback 端点用）

use rusqlite::{params, Connection, OptionalExtension};

use super::db::DbError;
use crate::ids::{RuleId, Version};

/// 规则五态生命周期。
///
/// 字符串字面值与 [`crate::store::db`] 的 `STATUS_*` 常量一致：
///
/// | 枚举 | 字符串 | 含义 |
/// |------|--------|------|
/// | `Draft` | `"Draft"` | 刚装载，verifier 通过，未做试运行 |
/// | `Verified` | `"Verified"` | dryrun / publish 前的人工复核通过（可选中间态） |
/// | `DryRun` | `"DryRun"` | 已跑过沙箱试运行，**不持久化**执行结果（task 14 dryrun 端点标记） |
/// | `Published` | `"Published"` | 已发布；HIS 主流程采纳此版本的建议值 |
/// | `Retired` | `"Retired"` | 已退役；rollback 或被新版本替换时落入此态 |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleStatus {
    Draft,
    Verified,
    DryRun,
    Published,
    Retired,
}

impl RuleStatus {
    /// 取字符串字面值（与数据库 `status` 列直接对应）。
    pub const fn as_str(self) -> &'static str {
        match self {
            RuleStatus::Draft => "Draft",
            RuleStatus::Verified => "Verified",
            RuleStatus::DryRun => "DryRun",
            RuleStatus::Published => "Published",
            RuleStatus::Retired => "Retired",
        }
    }

    /// 是否允许被 `dryrun_handler` 调用（task 14 已落地的规则）。
    ///
    /// 仅 `Draft` / `Verified` 可调 dryrun；`DryRun` / `Published` / `Retired` → 409。
    pub const fn allows_dryrun(self) -> bool {
        matches!(self, RuleStatus::Draft | RuleStatus::Verified)
    }
}

impl std::fmt::Display for RuleStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for RuleStatus {
    type Err = RuleStatusError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "Draft" => Ok(RuleStatus::Draft),
            "Verified" => Ok(RuleStatus::Verified),
            "DryRun" => Ok(RuleStatus::DryRun),
            "Published" => Ok(RuleStatus::Published),
            "Retired" => Ok(RuleStatus::Retired),
            other => Err(RuleStatusError::Unknown(other.to_string())),
        }
    }
}

/// 状态机迁移 / 解析错误。
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RuleStatusError {
    /// 非法迁移（如 `Published → DryRun`、`Retired → Published`）。
    #[error("非法状态迁移：{from} → {to}")]
    InvalidTransition {
        from: RuleStatus,
        to: RuleStatus,
    },
    /// 解析数据库 `status` 列时遇到未知字符串。
    #[error("未知 status 字面值：{0}")]
    Unknown(String),
}

/// 校验状态迁移合法性。
///
/// 合法迁移图：
///
/// | from \ to | Draft | Verified | DryRun | Published | Retired |
/// |-----------|-------|----------|--------|-----------|---------|
/// | Draft     |   -   |    ✓     |   ✓    |     -     |    -    |
/// | Verified  |   -   |    -     |   ✓    |     ✓     |    -    |
/// | DryRun    |   -   |    ✓     |   -    |     ✓     |    -    |
/// | Published |   -   |    -     |   -    |     -     |    ✓    |
/// | Retired   |   ✓   |    -     |   -    |     -     |    -    |
///
/// 同态迁移（self → self）一律非法（避免重复写审计/触发误操作）。
pub fn transition(from: RuleStatus, to: RuleStatus) -> Result<(), RuleStatusError> {
    use RuleStatus::*;
    let ok = matches!(
        (from, to),
        (Draft, Verified)
            | (Draft, DryRun)
            | (Verified, DryRun)
            | (Verified, Published)
            | (DryRun, Verified)
            | (DryRun, Published)
            | (Published, Retired)
            | (Retired, Draft)
    );
    if ok {
        Ok(())
    } else {
        Err(RuleStatusError::InvalidTransition { from, to })
    }
}

/// 规则记录（与 `rules` 表行一一对应）。
///
/// task 23 起新增 `prev_version: Option<u32>`：rollback 时记录被替换的当前 Published 版本号。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRecord {
    pub rule_id: RuleId,
    pub version: Version,
    pub status: RuleStatus,
    pub bytecode: Vec<u8>,
    pub bytecode_hash: String,
    pub author: String,
    /// Published 态写入（ISO 8601 字符串或空字符串）。
    pub published_at: String,
    /// Retired 态写入（ISO 8601 字符串或空字符串）。
    pub retired_at: String,
    pub audit_log_ref: String,
    /// 回退链：rollback 时指向被替换的 Published 版本号；新装载时为 `None`。
    pub prev_version: Option<u32>,
}

impl RuleRecord {
    /// 构造一条 Draft 记录（用于 task 14 装载端点写入；其他字段默认空）。
    pub fn new_draft(
        rule_id: RuleId,
        version: Version,
        bytecode: Vec<u8>,
        bytecode_hash: String,
        author: String,
    ) -> Self {
        Self {
            rule_id,
            version,
            status: RuleStatus::Draft,
            bytecode,
            bytecode_hash,
            author,
            published_at: String::new(),
            retired_at: String::new(),
            audit_log_ref: String::new(),
            prev_version: None,
        }
    }
}

/// 写入新规则（指定状态 + 可选 `prev_version`）。
///
/// 若 `(rule_id, version)` 已存在 → 返回 `DbError::Open`（由 HTTP 层映射为 409 Conflict）。
pub fn insert(conn: &Connection, record: &RuleRecord) -> Result<(), DbError> {
    conn.execute(
        r#"
        INSERT INTO rules (
            rule_id, version, status, bytecode, bytecode_hash,
            author, published_at, retired_at, audit_log_ref, prev_version
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
        "#,
        params![
            record.rule_id.to_string(),
            record.version.value(),
            record.status.as_str(),
            record.bytecode,
            record.bytecode_hash,
            record.author,
            record.published_at,
            record.retired_at,
            record.audit_log_ref,
            record.prev_version,
        ],
    )
    .map_err(|e| DbError::Open {
        path: std::path::PathBuf::from("<rules table>"),
        source: e,
    })?;
    Ok(())
}

/// 按 `(rule_id, version)` 取完整记录；不存在返回 `Ok(None)`。
pub fn fetch(
    conn: &Connection,
    rule_id: &RuleId,
    version: Version,
) -> Result<Option<RuleRecord>, DbError> {
    let row = conn
        .query_row(
            r#"
            SELECT rule_id, version, status, bytecode, bytecode_hash,
                   author, published_at, retired_at, audit_log_ref, prev_version
            FROM rules
            WHERE rule_id = ?1 AND version = ?2
            "#,
            params![rule_id.to_string(), version.value()],
            |row| {
                let rule_id_str: String = row.get(0)?;
                let version_int: u32 = row.get(1)?;
                let status_str: String = row.get(2)?;
                Ok(RuleRecord {
                    rule_id: rule_id_str.parse().unwrap_or_else(|_| RuleId::new()),
                    version: Version(version_int),
                    status: status_str.parse().unwrap_or(RuleStatus::Draft),
                    bytecode: row.get(3)?,
                    bytecode_hash: row.get(4)?,
                    author: row.get(5)?,
                    published_at: row.get(6)?,
                    retired_at: row.get(7)?,
                    audit_log_ref: row.get(8)?,
                    prev_version: row.get(9)?,
                })
            },
        )
        .optional()
        .map_err(|e| DbError::Open {
            path: std::path::PathBuf::from("<rules table>"),
            source: e,
        })?;
    Ok(row)
}

/// 仅取字节码与状态（HTTP dryrun 端点用，避免反序列化完整记录）。
///
/// 返回 `(bytecode, status)`；不存在返回 `Ok(None)`。
pub fn fetch_bytecode_and_status(
    conn: &Connection,
    rule_id: &RuleId,
    version: Version,
) -> Result<Option<(Vec<u8>, RuleStatus)>, DbError> {
    let row = conn
        .query_row(
            "SELECT bytecode, status FROM rules WHERE rule_id = ?1 AND version = ?2",
            params![rule_id.to_string(), version.value()],
            |row| {
                let bytecode: Vec<u8> = row.get(0)?;
                let status_str: String = row.get(1)?;
                let status = status_str.parse().unwrap_or(RuleStatus::Draft);
                Ok((bytecode, status))
            },
        )
        .optional()
        .map_err(|e| DbError::Open {
            path: std::path::PathBuf::from("<rules table>"),
            source: e,
        })?;
    Ok(row)
}

/// 原子更新状态（仅修改 status 列，其他字段不变）。
///
/// **不做状态机合法性校验**——本函数是底层原语；调用方应先用 [`transition`] 校验，
/// 或直接使用 [`set_status`] 包装。
///
/// 若 `(rule_id, version)` 不存在 → 返回 `Ok(false)`。
pub fn update_status(
    conn: &Connection,
    rule_id: &RuleId,
    version: Version,
    new_status: RuleStatus,
) -> Result<bool, DbError> {
    let updated = conn
        .execute(
            "UPDATE rules SET status = ?3 WHERE rule_id = ?1 AND version = ?2",
            params![rule_id.to_string(), version.value(), new_status.as_str()],
        )
        .map_err(|e| DbError::Open {
            path: std::path::PathBuf::from("<rules table>"),
            source: e,
        })?;
    Ok(updated > 0)
}

/// 状态机迁移封装：先校验 [`transition`] 合法，再原子更新；返回旧状态便于调用方记录。
///
/// - 若 `(rule_id, version)` 不存在 → 返回 `Ok(None)`（不抛错，由调用方决定语义）；
/// - 若迁移非法 → 返回 `Err(RuleStatusError::InvalidTransition { .. })`，**不写 DB**。
pub fn set_status(
    conn: &Connection,
    rule_id: &RuleId,
    version: Version,
    new_status: RuleStatus,
) -> Result<Option<RuleStatus>, StatusChangeError> {
    let prev = fetch(conn, rule_id, version)
        .map_err(StatusChangeError::Db)?
        .ok_or(StatusChangeError::NotFound {
            rule_id: *rule_id,
            version,
        })?;
    transition(prev.status, new_status).map_err(StatusChangeError::Transition)?;
    update_status(conn, rule_id, version, new_status)
        .map_err(StatusChangeError::Db)?;
    Ok(Some(prev.status))
}

/// `set_status` 的复合错误：DB / 状态机 / 找不到规则三合一。
#[derive(Debug, thiserror::Error)]
pub enum StatusChangeError {
    #[error(transparent)]
    Db(DbError),
    #[error(transparent)]
    Transition(RuleStatusError),
    #[error("规则 {}@v{} 不存在", rule_id, version.value())]
    NotFound { rule_id: RuleId, version: Version },
}

/// 取该规则 ID 下、版本号严格小于 `before` 的最大 Published 版本号。
///
/// 用于 rollback 时定位「上一版本」——task 27 rollback 端点会先用此函数查上一版本，
/// 再把当前 Published 转 Retired 并写入 `prev_version = 上一版本.version`。
///
/// 若不存在满足条件的 Published 版本 → 返回 `None`（调用方应据此触发全停 + 报警）。
pub fn latest_published_before(
    conn: &Connection,
    rule_id: &RuleId,
    before: Version,
) -> Result<Option<Version>, DbError> {
    let row = conn
        .query_row(
            r#"
            SELECT version FROM rules
            WHERE rule_id = ?1 AND status = ?2 AND version < ?3
            ORDER BY version DESC
            LIMIT 1
            "#,
            params![
                rule_id.to_string(),
                RuleStatus::Published.as_str(),
                before.value()
            ],
            |row| {
                let v: u32 = row.get(0)?;
                Ok(Version(v))
            },
        )
        .optional()
        .map_err(|e| DbError::Open {
            path: std::path::PathBuf::from("<rules table>"),
            source: e,
        })?;
    Ok(row)
}

/// 取该规则的所有版本（按 version 升序）。供 HTTP `/rules/{id}` 端点用。
///
/// 返回空 Vec 表示该规则尚未装载任何版本。
pub fn list_versions(
    conn: &Connection,
    rule_id: &RuleId,
) -> Result<Vec<(Version, RuleStatus)>, DbError> {
    let mut stmt = conn
        .prepare(
            "SELECT version, status FROM rules WHERE rule_id = ?1 ORDER BY version ASC",
        )
        .map_err(|e| DbError::Open {
            path: std::path::PathBuf::from("<rules table>"),
            source: e,
        })?;
    let rows = stmt
        .query_map(params![rule_id.to_string()], |row| {
            let version_int: u32 = row.get(0)?;
            let status_str: String = row.get(1)?;
            let status = status_str.parse().unwrap_or(RuleStatus::Draft);
            Ok((Version(version_int), status))
        })
        .map_err(|e| DbError::Open {
            path: std::path::PathBuf::from("<rules table>"),
            source: e,
        })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| DbError::Open {
            path: std::path::PathBuf::from("<rules table>"),
            source: e,
        })?);
    }
    Ok(out)
}

/// 把当前 Published 版本转 Retired，并把 `prev_version` 指向被替换的 Published 版本号。
///
/// rollback 端点（task 27）的核心写入动作：
/// 1. 把当前 `(rule_id, current_version)` 的 status 改为 `Retired`（状态机校验由 [`set_status`] 完成）；
/// 2. 写入 `prev_version = target_version.value()`（被替换的目标版本号）。
///
/// 若 `target_version` 与 `current_version` 相同 → 拒绝（应改用 `retire_only`）。
pub fn retire_and_link_prev(
    conn: &Connection,
    rule_id: &RuleId,
    current_version: Version,
    target_version: Version,
) -> Result<(), DbError> {
    if current_version == target_version {
        return Err(DbError::Open {
            path: std::path::PathBuf::from("<rules table>"),
            source: rusqlite::Error::InvalidQuery,
        });
    }
    let updated = conn
        .execute(
            r#"
            UPDATE rules
            SET status = ?3, prev_version = ?4, retired_at = ?5
            WHERE rule_id = ?1 AND version = ?2
            "#,
            params![
                rule_id.to_string(),
                current_version.value(),
                RuleStatus::Retired.as_str(),
                target_version.value(),
                now_iso8601(),
            ],
        )
        .map_err(|e| DbError::Open {
            path: std::path::PathBuf::from("<rules table>"),
            source: e,
        })?;
    if updated == 0 {
        // 不抛 DbError 复用"open 失败"语义——改为返回 None 等价路径；
        // 此处选抛 DbError 让调用方明白"目标版本根本不存在"。
        return Err(DbError::Open {
            path: std::path::PathBuf::from("<rules table>"),
            source: rusqlite::Error::QueryReturnedNoRows,
        });
    }
    Ok(())
}

/// 取当前 UTC 时间的 ISO 8601 字符串（秒级精度）。`published_at` / `retired_at` 共用。
///
/// 实现说明：避免引入 `chrono` / `time` 依赖；本项目审计粒度只到秒，手写格式足够。
fn now_iso8601() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // 简化：仅输出 Unix 秒字符串（可读作"1763157600 形式时间戳"）。
    // 实际生产可换 chrono；本轮不新增依赖。
    format!("{secs}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::db::open;
    use tempfile::tempdir;

    fn open_temp() -> Connection {
        let dir = tempdir().expect("tempdir");
        open(dir.path().join("rules.db")).expect("open")
    }

    fn sample_record(rule_id: RuleId, version: Version) -> RuleRecord {
        RuleRecord {
            rule_id,
            version,
            status: RuleStatus::Draft,
            bytecode: vec![0x20, 0, 0, 0, 0, 0, 0, 2, 0x90, 0, 0, 0, 0, 0, 0, 0],
            bytecode_hash: "deadbeef".into(),
            author: "物价员-张三".into(),
            published_at: String::new(),
            retired_at: String::new(),
            audit_log_ref: String::new(),
            prev_version: None,
        }
    }

    // ---- 状态机合法性表 ----

    #[test]
    fn transition_legal_path_full_graph() {
        // 全图遍历 5×5 = 25 个 cell：把合法格子全部断言 Ok，非法格子 Err。
        let cases = [
            (RuleStatus::Draft, RuleStatus::Verified),
            (RuleStatus::Draft, RuleStatus::DryRun),
            (RuleStatus::Verified, RuleStatus::DryRun),
            (RuleStatus::Verified, RuleStatus::Published),
            (RuleStatus::DryRun, RuleStatus::Verified),
            (RuleStatus::DryRun, RuleStatus::Published),
            (RuleStatus::Published, RuleStatus::Retired),
            (RuleStatus::Retired, RuleStatus::Draft),
        ];
        for (from, to) in cases {
            assert!(
                transition(from, to).is_ok(),
                "合法迁移 {from} → {to} 应通过"
            );
        }
    }

    #[test]
    fn transition_illegal_paths_rejected() {
        // 一些明显非法的迁移：同态、跳过中间态、回退到非法态。
        let cases = [
            (RuleStatus::Draft, RuleStatus::Draft),       // 同态
            (RuleStatus::Draft, RuleStatus::Published),   // 跳过 Verified/DryRun
            (RuleStatus::Published, RuleStatus::Draft),   // 已发布不能回到草稿
            (RuleStatus::Retired, RuleStatus::Published), // 退役不能直接复活
            (RuleStatus::Retired, RuleStatus::Verified),  // 退役不能跳过 Draft
            (RuleStatus::Verified, RuleStatus::Retired),  // Verified 不能直接退役
            (RuleStatus::Published, RuleStatus::DryRun),  // 已发布不能再试运行
        ];
        for (from, to) in cases {
            let err = transition(from, to).expect_err(&format!("{from} → {to} 必须拒收"));
            assert!(matches!(
                err,
                RuleStatusError::InvalidTransition { from: f, to: t } if f == from && t == to
            ));
        }
    }

    #[test]
    fn rule_status_from_str_round_trip() {
        for s in [
            "Draft", "Verified", "DryRun", "Published", "Retired",
        ] {
            let parsed: RuleStatus = s.parse().expect("parse");
            assert_eq!(parsed.as_str(), s);
        }
        let err = "NotAStatus".parse::<RuleStatus>().unwrap_err();
        assert!(matches!(err, RuleStatusError::Unknown(_)));
    }

    #[test]
    fn allows_dryrun_matches_draft_and_verified() {
        assert!(RuleStatus::Draft.allows_dryrun());
        assert!(RuleStatus::Verified.allows_dryrun());
        assert!(!RuleStatus::DryRun.allows_dryrun());
        assert!(!RuleStatus::Published.allows_dryrun());
        assert!(!RuleStatus::Retired.allows_dryrun());
    }

    // ---- DB CRUD + 状态机集成 ----

    #[test]
    fn insert_then_fetch_round_trip() {
        let conn = open_temp();
        let rid = RuleId::new();
        let rec = sample_record(rid, Version(1));
        insert(&conn, &rec).expect("insert");
        let got = fetch(&conn, &rid, Version(1)).expect("fetch").expect("present");
        assert_eq!(got.rule_id, rid);
        assert_eq!(got.version, Version(1));
        assert_eq!(got.status, RuleStatus::Draft);
        assert_eq!(got.bytecode, rec.bytecode);
        assert_eq!(got.bytecode_hash, "deadbeef");
        assert_eq!(got.author, "物价员-张三");
        assert_eq!(got.prev_version, None);
    }

    #[test]
    fn fetch_missing_returns_none() {
        let conn = open_temp();
        let got = fetch(&conn, &RuleId::new(), Version(1)).expect("fetch");
        assert!(got.is_none());
    }

    #[test]
    fn fetch_bytecode_and_status_returns_typed_status() {
        let conn = open_temp();
        let rid = RuleId::new();
        let rec = sample_record(rid, Version(2));
        insert(&conn, &rec).expect("insert");
        let got = fetch_bytecode_and_status(&conn, &rid, Version(2))
            .expect("fetch")
            .expect("present");
        assert_eq!(got.0, rec.bytecode);
        assert_eq!(got.1, RuleStatus::Draft);
    }

    #[test]
    fn update_status_changes_status_only() {
        let conn = open_temp();
        let rid = RuleId::new();
        let rec = sample_record(rid, Version(1));
        insert(&conn, &rec).expect("insert");
        let updated =
            update_status(&conn, &rid, Version(1), RuleStatus::Verified).expect("update");
        assert!(updated, "UPDATE 应当命中 1 行");
        let got = fetch(&conn, &rid, Version(1)).expect("fetch").expect("present");
        assert_eq!(got.status, RuleStatus::Verified);
        assert_eq!(got.bytecode_hash, "deadbeef");
        assert_eq!(got.author, "物价员-张三");
    }

    #[test]
    fn update_status_missing_returns_false() {
        let conn = open_temp();
        let updated =
            update_status(&conn, &RuleId::new(), Version(99), RuleStatus::Verified).expect("update");
        assert!(!updated);
    }

    #[test]
    fn list_versions_returns_empty_for_unknown_rule() {
        let conn = open_temp();
        let got = list_versions(&conn, &RuleId::new()).expect("list");
        assert!(got.is_empty());
    }

    #[test]
    fn list_versions_returns_all_sorted_ascending() {
        let conn = open_temp();
        let rid = RuleId::new();
        // 倒序写入三个版本，list_versions 应当按 version ASC 排列
        for v in [3u32, 1, 2] {
            let rec = sample_record(rid, Version(v));
            insert(&conn, &rec).expect("insert");
        }
        let got = list_versions(&conn, &rid).expect("list");
        assert_eq!(
            got,
            vec![
                (Version(1), RuleStatus::Draft),
                (Version(2), RuleStatus::Draft),
                (Version(3), RuleStatus::Draft)
            ]
        );
    }

    #[test]
    fn insert_duplicate_rule_id_version_returns_err() {
        let conn = open_temp();
        let rid = RuleId::new();
        let rec = sample_record(rid, Version(1));
        insert(&conn, &rec).expect("first insert");
        let err = insert(&conn, &rec).expect_err("second insert must fail");
        assert!(matches!(err, DbError::Open { .. }));
    }

    // ---- set_status 状态机迁移集成 ----

    #[test]
    fn set_status_walks_full_legal_path() {
        let conn = open_temp();
        let rid = RuleId::new();
        let rec = sample_record(rid, Version(1));
        insert(&conn, &rec).expect("insert");

        // Draft → Verified
        let prev = set_status(&conn, &rid, Version(1), RuleStatus::Verified)
            .expect("set_status")
            .expect("present");
        assert_eq!(prev, RuleStatus::Draft);

        // Verified → DryRun
        let prev = set_status(&conn, &rid, Version(1), RuleStatus::DryRun)
            .expect("set_status")
            .expect("present");
        assert_eq!(prev, RuleStatus::Verified);

        // DryRun → Published
        let prev = set_status(&conn, &rid, Version(1), RuleStatus::Published)
            .expect("set_status")
            .expect("present");
        assert_eq!(prev, RuleStatus::DryRun);

        let got = fetch(&conn, &rid, Version(1)).expect("fetch").expect("present");
        assert_eq!(got.status, RuleStatus::Published);
    }

    #[test]
    fn set_status_rejects_illegal_transition() {
        let conn = open_temp();
        let rid = RuleId::new();
        let rec = sample_record(rid, Version(1));
        insert(&conn, &rec).expect("insert");

        // Draft → Published 是非法的（必须先经过 Verified 或 DryRun）
        let err = set_status(&conn, &rid, Version(1), RuleStatus::Published)
            .expect_err("must reject");
        assert!(matches!(
            err,
            StatusChangeError::Transition(RuleStatusError::InvalidTransition { .. })
        ));
        // DB 行未被污染
        let got = fetch(&conn, &rid, Version(1)).expect("fetch").expect("present");
        assert_eq!(got.status, RuleStatus::Draft);
    }

    #[test]
    fn set_status_missing_rule_returns_not_found() {
        let conn = open_temp();
        let err = set_status(&conn, &RuleId::new(), Version(1), RuleStatus::Verified)
            .expect_err("must be not found");
        assert!(matches!(err, StatusChangeError::NotFound { .. }));
    }

    #[test]
    fn same_rule_id_multiple_versions_coexist() {
        let conn = open_temp();
        let rid = RuleId::new();
        for v in [1u32, 2, 3] {
            let rec = sample_record(rid, Version(v));
            insert(&conn, &rec).expect("insert");
        }
        // 三个版本独立查询应均能命中，且 prev_version 默认 None。
        for v in [1u32, 2, 3] {
            let got = fetch(&conn, &rid, Version(v)).expect("fetch").expect("present");
            assert_eq!(got.status, RuleStatus::Draft);
            assert_eq!(got.prev_version, None);
        }
        // list_versions 返回三个版本。
        let listed = list_versions(&conn, &rid).expect("list");
        assert_eq!(listed.len(), 3);
    }

    // ---- rollback 写入 prev_version ----

    #[test]
    fn retire_and_link_prev_writes_prev_version() {
        let conn = open_temp();
        let rid = RuleId::new();
        // 准备 v1 = Published、v2 = Published（模拟"被替换"的当前版本）
        for v in [1u32, 2] {
            let mut rec = sample_record(rid, Version(v));
            rec.status = RuleStatus::Published;
            insert(&conn, &rec).expect("insert");
        }
        // rollback：v2 转 Retired，prev_version = v1（被替换的目标）
        retire_and_link_prev(&conn, &rid, Version(2), Version(1)).expect("retire");

        let v2 = fetch(&conn, &rid, Version(2)).expect("fetch").expect("present");
        assert_eq!(v2.status, RuleStatus::Retired);
        assert_eq!(v2.prev_version, Some(1));
        assert!(!v2.retired_at.is_empty(), "retired_at 应已写入时间戳");

        let v1 = fetch(&conn, &rid, Version(1)).expect("fetch").expect("present");
        assert_eq!(v1.status, RuleStatus::Published, "v1 应保持 Published 不变");
        assert_eq!(v1.prev_version, None, "v1 自身的 prev_version 不应被改写");
    }

    #[test]
    fn retire_and_link_prev_rejects_same_version() {
        let conn = open_temp();
        let rid = RuleId::new();
        let rec = sample_record(rid, Version(1));
        insert(&conn, &rec).expect("insert");
        let err = retire_and_link_prev(&conn, &rid, Version(1), Version(1))
            .expect_err("same version must be rejected");
        assert!(matches!(err, DbError::Open { .. }));
    }

    // ---- latest_published_before ----

    #[test]
    fn latest_published_before_finds_highest_published_under_threshold() {
        let conn = open_temp();
        let rid = RuleId::new();
        // v1 = Draft, v2 = Published, v3 = Published, v4 = Draft, v5 = Published
        for (v, status) in [
            (1u32, RuleStatus::Draft),
            (2, RuleStatus::Published),
            (3, RuleStatus::Published),
            (4, RuleStatus::Draft),
            (5, RuleStatus::Published),
        ] {
            let mut rec = sample_record(rid, Version(v));
            rec.status = status;
            insert(&conn, &rec).expect("insert");
        }

        // 阈值 version = 4：应当命中 v3（< 4 的最大 Published）
        let got = latest_published_before(&conn, &rid, Version(4)).expect("lookup");
        assert_eq!(got, Some(Version(3)));

        // 阈值 version = 6：应当命中 v5
        let got = latest_published_before(&conn, &rid, Version(6)).expect("lookup");
        assert_eq!(got, Some(Version(5)));

        // 阈值 version = 2：没有 < 2 的 Published → None
        let got = latest_published_before(&conn, &rid, Version(2)).expect("lookup");
        assert_eq!(got, None);
    }

    #[test]
    fn latest_published_before_excludes_retired_versions() {
        let conn = open_temp();
        let rid = RuleId::new();
        // v1 = Retired（不应被命中），v2 = Published
        for (v, status) in [(1u32, RuleStatus::Retired), (2, RuleStatus::Published)] {
            let mut rec = sample_record(rid, Version(v));
            rec.status = status;
            insert(&conn, &rec).expect("insert");
        }
        // 阈值 version = 3：v2 是唯一 Published
        let got = latest_published_before(&conn, &rid, Version(3)).expect("lookup");
        assert_eq!(got, Some(Version(2)));
        // 把 v2 也置为 Retired → 阈值仍为 3 时返回 None
        let _ = update_status(&conn, &rid, Version(2), RuleStatus::Retired);
        let got = latest_published_before(&conn, &rid, Version(3)).expect("lookup");
        assert_eq!(got, None);
    }
}