//! 把 SQLite `rules` 表包装成 [`RuleProgramSource`] trait。
//!
//! ## 设计动机
//!
//! [`crate::adapters::settlement::ChargeApplyService`] 需要 `Arc<dyn RuleProgramSource>`
//! 取规则字节码。task 12 落地的 `InMemoryRuleSource` 只在测试场景使用；HTTP execute
//! 端点必须读「已持久化」的规则（来自 `POST /rules` 装载流水线），所以需要把 SQLite 连接
//! 包成同一 trait。
//!
//! ## 源产品对照
//!
//! 源 `rbpf` 是纯函数式沙箱，宿主自带规则字节码；本融合后产品把「宿主」拆成「持久化层 +
//! 业务层」，因此需要这个 adapter。trait 形态（`fetch` + `previous_version`）与
//! `InMemoryRuleSource` 100% 对齐，可直接互替。
//!
//! ## 共享策略
//!
//! `Arc<Mutex<Connection>>` 与 `AppState.db` 同源 —— HTTP handler 持有锁期间，
//! `SqliteRuleSource::fetch` 同步等锁；保证「读规则 → 调沙箱 → 写审计 → 写幂等缓存」
//! 整段流水线不会出现"读到规则后又被人删"的歧义。

use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use super::settlement::RuleProgramSource;
use super::AdapterError;
use crate::ids::{RuleId, Version};

/// SQLite-backed 规则源 —— 适配 [`crate::store::rules`] 的 `rules` 表。
///
/// 内部用 `Arc<Mutex<Connection>>` 共享 axum 端的 DB 连接；锁的粒度由 axum handler 控制。
#[derive(Clone)]
pub struct SqliteRuleSource {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteRuleSource {
    /// 从 `Arc<Mutex<Connection>>` 构造（与 `AppState.db` 同源；**生产路径唯一入口**）。
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    /// 列某条规则的所有已装载版本号（升序）。
    ///
    /// **不属于** `RuleProgramSource` trait；提供独立 API 是为后续测试 / 健康检查 /
    /// task 26 `/rules/{id}` 查询端点复用。
    pub fn list_versions(&self, rule_id: &RuleId) -> Result<Vec<u32>, AdapterError> {
        let conn = self.conn.lock().map_err(|e| AdapterError::Internal {
            detail: format!("DB 互斥锁中毒：{e}"),
        })?;
        let mut stmt =
            conn.prepare("SELECT version FROM rules WHERE rule_id = ?1 ORDER BY version ASC")
                .map_err(|e| AdapterError::ServiceUnavailable {
                    resource: "rules_table".into(),
                    detail: format!("SQL 准备失败：{e}"),
                })?;
        let rows = stmt
            .query_map(params![rule_id.to_string()], |row| row.get::<_, u32>(0))
            .map_err(|e| AdapterError::ServiceUnavailable {
                resource: "rules_table".into(),
                detail: format!("SQL 执行失败：{e}"),
            })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| AdapterError::ServiceUnavailable {
                resource: "rules_table".into(),
                detail: format!("row decode failed: {e}"),
            })?);
        }
        Ok(out)
    }

    /// 取某条规则某版本的字节码 + 状态（**仅**测试场景；HTTP 端点请走 store::rules）。
    pub fn fetch_with_status(
        &self,
        rule_id: &RuleId,
        version: Version,
    ) -> Result<(Vec<u8>, String), AdapterError> {
        let conn = self.conn.lock().map_err(|e| AdapterError::Internal {
            detail: format!("DB 互斥锁中毒：{e}"),
        })?;
        conn.query_row(
            "SELECT bytecode, status FROM rules WHERE rule_id = ?1 AND version = ?2",
            params![rule_id.to_string(), version.value()],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => AdapterError::NotFound {
                resource: "rule_with_status".into(),
                key: format!("{}@v{}", rule_id, version.value()),
            },
            other => AdapterError::ServiceUnavailable {
                resource: "rules_table".into(),
                detail: format!("查询失败：{other}"),
            },
        })
    }
}

impl RuleProgramSource for SqliteRuleSource {
    fn fetch(&self, rule_id: &RuleId, version: Version) -> Result<Vec<u8>, AdapterError> {
        let conn = self.conn.lock().map_err(|e| AdapterError::Internal {
            detail: format!("DB 互斥锁中毒：{e}"),
        })?;
        let mut stmt = conn
            .prepare("SELECT bytecode FROM rules WHERE rule_id = ?1 AND version = ?2")
            .map_err(|e| AdapterError::ServiceUnavailable {
                resource: "rules_table".into(),
                detail: format!("SQL 准备失败：{e}"),
            })?;
        let row = stmt
            .query_row(params![rule_id.to_string(), version.value()], |row| {
                row.get::<_, Vec<u8>>(0)
            })
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => AdapterError::NotFound {
                    resource: "rule_program".into(),
                    key: format!("{}@v{}", rule_id, version.value()),
                },
                other => AdapterError::ServiceUnavailable {
                    resource: "rules_table".into(),
                    detail: format!("SQL 执行失败：{other}"),
                },
            })?;
        Ok(row)
    }

    fn previous_version(&self, rule_id: &RuleId, version: Version) -> Option<Version> {
        let conn = self.conn.lock().ok()?;
        // 选 Published 态 + version < 当前的最大版本号；Retired/Draft/Verified/DryRun
        // 不参与回退链（与 store::rules::latest_published_before 语义一致）。
        let max_version: Option<u32> = conn
            .query_row(
                "SELECT MAX(version) FROM rules \
                 WHERE rule_id = ?1 AND status = 'Published' AND version < ?2",
                params![rule_id.to_string(), version.value()],
                |row| row.get(0),
            )
            .ok()
            .flatten();
        max_version.map(Version)
    }
}

/// 调试 / 审计：序列化规则源当前可见的规则版本集合。
///
/// 不属于 `RuleProgramSource` trait；仅供测试 / 健康检查使用。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SqliteRuleSourceListing {
    pub rule_id: RuleId,
    pub versions: Vec<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::db::open as open_db;
    use tempfile::tempdir;

    fn fresh_source() -> (SqliteRuleSource, tempfile::TempDir, Arc<Mutex<Connection>>) {
        let dir = tempdir().expect("tempdir");
        let conn = open_db(dir.path().join("rs.db")).expect("open_db");
        let conn = Arc::new(Mutex::new(conn));
        let source = SqliteRuleSource::new(Arc::clone(&conn));
        (source, dir, conn)
    }

    fn insert_rule(
        conn: &Connection,
        rid: &RuleId,
        version: u32,
        status: &str,
        bytecode: &[u8],
    ) {
        conn.execute(
            "INSERT INTO rules (rule_id, version, status, bytecode, bytecode_hash) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rid.to_string(),
                version,
                status,
                bytecode,
                format!("hash-{version}"),
            ],
        )
        .expect("insert rule");
    }

    #[test]
    fn fetch_returns_bytecode_for_existing_rule() {
        let (source, dir, conn) = fresh_source();
        let rid = RuleId::new();
        {
            let c = conn.lock().expect("lock");
            insert_rule(&c, &rid, 1, "Published", b"PROG-v1");
            insert_rule(&c, &rid, 2, "Draft", b"PROG-v2");
        }

        let v1 = source.fetch(&rid, Version(1)).expect("v1 fetch");
        assert_eq!(v1, b"PROG-v1");
        let v2 = source.fetch(&rid, Version(2)).expect("v2 fetch");
        assert_eq!(v2, b"PROG-v2");
        drop(dir);
    }

    #[test]
    fn fetch_returns_not_found_for_missing_rule() {
        let (source, _dir, _conn) = fresh_source();
        let rid = RuleId::new();
        let err = source.fetch(&rid, Version(99)).expect_err("missing");
        match err {
            AdapterError::NotFound { resource, key } => {
                assert_eq!(resource, "rule_program");
                assert!(key.contains("v99"));
            }
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[test]
    fn previous_version_returns_highest_published_below() {
        let (source, dir, conn) = fresh_source();
        let rid = RuleId::new();
        {
            let c = conn.lock().expect("lock");
            insert_rule(&c, &rid, 1, "Published", b"v1");
            insert_rule(&c, &rid, 2, "Retired", b"v2");
            insert_rule(&c, &rid, 3, "Published", b"v3");
            insert_rule(&c, &rid, 4, "Draft", b"v4");
            insert_rule(&c, &rid, 5, "Verified", b"v5");
        }

        // 当前 = v5：候选是 v3（Published 且 version<5），v2 是 Retired 不算
        assert_eq!(source.previous_version(&rid, Version(5)), Some(Version(3)));
        // 当前 = v4：候选是 v3
        assert_eq!(source.previous_version(&rid, Version(4)), Some(Version(3)));
        // 当前 = v3：候选是 v1（v2 是 Retired 不算）
        assert_eq!(source.previous_version(&rid, Version(3)), Some(Version(1)));
        // 当前 = v1：再早无 Published
        assert_eq!(source.previous_version(&rid, Version(1)), None);
        // 不存在的规则
        let unknown = RuleId::new();
        assert_eq!(source.previous_version(&unknown, Version(5)), None);
        drop(dir);
    }

    #[test]
    fn list_versions_returns_all_versions_ascending() {
        let (source, dir, conn) = fresh_source();
        let rid = RuleId::new();
        {
            let c = conn.lock().expect("lock");
            insert_rule(&c, &rid, 3, "Published", b"v3");
            insert_rule(&c, &rid, 1, "Retired", b"v1");
            insert_rule(&c, &rid, 2, "Published", b"v2");
        }
        let versions = source.list_versions(&rid).expect("list_versions");
        assert_eq!(versions, vec![1, 2, 3]);
        drop(dir);
    }

    #[test]
    fn list_versions_empty_for_unknown_rule() {
        let (source, _dir, _conn) = fresh_source();
        let rid = RuleId::new();
        let versions = source.list_versions(&rid).expect("list_versions");
        assert!(versions.is_empty());
    }

    #[test]
    fn fetch_with_status_returns_bytecode_and_status() {
        let (source, dir, conn) = fresh_source();
        let rid = RuleId::new();
        {
            let c = conn.lock().expect("lock");
            insert_rule(&c, &rid, 7, "Published", b"PAYLOAD-v7");
        }
        let (bc, status) = source.fetch_with_status(&rid, Version(7)).expect("fetch_with_status");
        assert_eq!(bc, b"PAYLOAD-v7");
        assert_eq!(status, "Published");
        drop(dir);
    }
}
