//! 持久化层连接工厂与启动期迁移。
//!
//! ## 源产品对照
//!
//! 源产品 `rbpf` 是纯函数式沙箱执行引擎，无持久化层；本任务在「沙箱边界 + 受控 helper」
//! 之外再增加「SQLite 持久化」一道闸门，使字节码规则可版本化、可回退、可审计。
//! 这与源产品架构是叠加而非替换 —— 沙箱解释器依旧无 unsafe / 无 DB 直连。
//!
//! ## schema 概览
//!
//! ```text
//! rules(rule_id TEXT, version INTEGER, status TEXT, bytecode BLOB, bytecode_hash TEXT,
//!       author TEXT, published_at TEXT, retired_at TEXT, audit_log_ref TEXT,
//!       PRIMARY KEY(rule_id, version))
//! audit_traces(trace_id TEXT PRIMARY KEY, rule_id TEXT, version INTEGER, request_id TEXT,
//!              opc INTEGER, action TEXT, amount_cents INTEGER, adopted INTEGER,
//!              helper_calls INTEGER, ts TEXT)
//! ```
//!
//! ## 关键索引
//!
//! - `idx_rules_rule_id`：按 rule_id 查所有版本（query 端点 task 26 会用到）
//! - `idx_rules_status`：按 status 过滤（task 23 五态生命周期会用到）
//! - `idx_audit_traces_rule_version`：按 rule_id + version 查审计（task 24 导出 JSONL）

use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, Error as SqliteError};
use thiserror::Error;

/// 规则状态机取值（字符串常量；task 23 会引入强类型 RuleStatus 枚举）。
///
/// 现阶段先在 db 层用字符串常量写死，与 task 23 的枚举共存而不重复定义：
/// task 23 的 `RuleStatus` 会实现 `as_str` / `from_str` 与此处常量字面值一致，
/// db 层只接收字符串以避免 `store::db → engine::rules` 的反向依赖。
pub const STATUS_DRAFT: &str = "Draft";
pub const STATUS_VERIFIED: &str = "Verified";
pub const STATUS_DRY_RUN: &str = "DryRun";
pub const STATUS_PUBLISHED: &str = "Published";
pub const STATUS_RETIRED: &str = "Retired";

/// 当前 schema 版本号。每次新加迁移，递增该常量并在 `migrations` 表追加新条目。
///
/// - v1：初版（rules / audit_traces / 索引）。
/// - v2：增加 `audit_traces.reason TEXT NOT NULL DEFAULT ''` 列（task 22 failure policy
///   需要把回退原因写入审计行；不与 task 24 的 JSONL 导出字段冲突——reason 是新增列，
///   不替换任何旧列）。
/// - v3：增加 `rules.prev_version INTEGER` 列（task 23 五态生命周期状态机）。
///   回退时写入被替换的当前版本号；同 rule_id 多版本之间由 prev_version 链相连。
/// - v4：增加 `idempotency_responses` 表（task 25 HTTP execute 端点的幂等缓存）。
///   同一 `request_id` 重试应命中缓存、复用上次产出的 `ChargeDecision`；避免网络抖动
///   导致同一笔收费被多次执行 / 多次写审计。
pub const CURRENT_SCHEMA_VERSION: i64 = 4;

/// 启动期沙箱持久化层错误。
#[derive(Debug, Error)]
pub enum DbError {
    /// 父目录创建失败（权限 / 路径非法）。
    #[error("无法创建数据库父目录 {path:?}：{source}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// 打开 / 创建数据库文件失败。
    #[error("无法打开数据库 {path:?}：{source}")]
    Open {
        path: PathBuf,
        #[source]
        source: SqliteError,
    },
    /// 启动迁移执行失败。
    #[error("迁移失败（schema_version={version}）：{source}")]
    Migrate {
        version: i64,
        #[source]
        source: SqliteError,
    },
    /// schema 已损坏（user_version 不在合法递增序列中）。
    #[error("schema 损坏：user_version={found} 不在已知迁移序列内")]
    CorruptSchema { found: i64 },
}

/// 连接统计（迁移后回报）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbStats {
    /// 实际应用到的 schema 版本。
    pub schema_version: i64,
    /// 当前数据库文件中是否已有 `rules` 表。
    pub rules_table_present: bool,
    /// 当前数据库文件中是否已有 `audit_traces` 表。
    pub audit_traces_table_present: bool,
    /// 索引数量（`sqlite_master` 中 type='index' 且非自动）。
    pub index_count: i64,
}

/// 默认 DB 路径，与 .env.example 中的 `DB_PATH` 默认值一致。
pub fn default_db_path() -> PathBuf {
    PathBuf::from("./data/sandbox.db")
}

/// 打开 SQLite 数据库连接并完成启动迁移。
///
/// - 若 `path` 父目录缺失，自动创建；
/// - 启动期迁移幂等：调用一次与调用 N 次结果一致；
/// - 返回的 `Connection` 可由调用方持有并立即投入业务使用。
pub fn open<P: AsRef<Path>>(path: P) -> Result<Connection, DbError> {
    let path = path.as_ref().to_path_buf();
    ensure_parent_dir(&path)?;
    let conn = Connection::open(&path).map_err(|source| DbError::Open {
        path: path.clone(),
        source,
    })?;
    conn.pragma_update(None, "journal_mode", "WAL")
        .map_err(|source| DbError::Migrate {
            version: CURRENT_SCHEMA_VERSION,
            source,
        })?;
    conn.pragma_update(None, "synchronous", "NORMAL")
        .map_err(|source| DbError::Migrate {
            version: CURRENT_SCHEMA_VERSION,
            source,
        })?;
    migrate(&conn)?;
    Ok(conn)
}

/// 在已打开的连接上执行启动期迁移（幂等）。
///
/// 迁移策略：
/// 1. 读 `PRAGMA user_version`（初始为 0）；
/// 2. 若小于 `CURRENT_SCHEMA_VERSION`，按顺序追加缺失迁移；
/// 3. 每条迁移以事务方式执行，失败立即回滚并返回 `DbError::Migrate`；
/// 4. 迁移成功后 `PRAGMA user_version = CURRENT_SCHEMA_VERSION`。
///
/// 已落库 schema 不允许 `user_version` 跳跃（损坏防御）；一旦发现「未知大版本」
/// 视为不可恢复错误，由运维人工介入（不可静默回退以免静默丢审计）。
pub fn migrate(conn: &Connection) -> Result<(), DbError> {
    let current_version: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|source| DbError::Migrate {
            version: 0,
            source,
        })?;

    if current_version > CURRENT_SCHEMA_VERSION {
        return Err(DbError::CorruptSchema {
            found: current_version,
        });
    }

    for migration in MIGRATIONS.iter().take(CURRENT_SCHEMA_VERSION as usize) {
        if migration.version <= current_version {
            continue;
        }
        conn.execute_batch("BEGIN")
            .map_err(|source| DbError::Migrate {
                version: migration.version,
                source,
            })?;
        match conn.execute_batch(migration.sql) {
            Ok(()) => {
                conn.pragma_update(None, "user_version", migration.version)
                    .map_err(|source| DbError::Migrate {
                        version: migration.version,
                        source,
                    })?;
                conn.execute_batch("COMMIT").map_err(|source| DbError::Migrate {
                    version: migration.version,
                    source,
                })?;
            }
            Err(source) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(DbError::Migrate {
                    version: migration.version,
                    source,
                });
            }
        }
    }

    Ok(())
}

/// 读取 schema 状态（用于自检 / 启动 banner / 单元测试）。
pub fn db_stats(conn: &Connection) -> Result<DbStats, DbError> {
    let schema_version: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|source| DbError::Migrate {
            version: CURRENT_SCHEMA_VERSION,
            source,
        })?;

    let rules_table_present = table_exists(conn, "rules")?;
    let audit_traces_table_present = table_exists(conn, "audit_traces")?;

    let index_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'",
            [],
            |row| row.get(0),
        )
        .map_err(|source| DbError::Migrate {
            version: CURRENT_SCHEMA_VERSION,
            source,
        })?;

    Ok(DbStats {
        schema_version,
        rules_table_present,
        audit_traces_table_present,
        index_count,
    })
}

/// 内部迁移条目（每个版本对应一组 DDL）。
struct Migration {
    version: i64,
    sql: &'static str,
}

/// 所有迁移按 version 升序排列。新增迁移请追加到末尾，**禁止修改已落地版本**。
const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        sql: r#"
            -- 规则表：一行 = 一个 (rule_id, version) 版本。
            -- 同一 rule_id 可有多个版本（v1 Draft、v2 Verified、v3 Published），
            -- 状态机演进由 task 23 引入；此处仅落 schema。
            CREATE TABLE IF NOT EXISTS rules (
                rule_id         TEXT    NOT NULL,
                version         INTEGER NOT NULL,
                status          TEXT    NOT NULL DEFAULT 'Draft',
                bytecode        BLOB    NOT NULL,
                bytecode_hash   TEXT    NOT NULL,
                author          TEXT    NOT NULL DEFAULT '',
                published_at    TEXT    NOT NULL DEFAULT '',
                retired_at      TEXT    NOT NULL DEFAULT '',
                audit_log_ref   TEXT    NOT NULL DEFAULT '',
                PRIMARY KEY(rule_id, version)
            );

            CREATE INDEX IF NOT EXISTS idx_rules_rule_id
                ON rules(rule_id);
            CREATE INDEX IF NOT EXISTS idx_rules_status
                ON rules(status);

            -- 审计表：每次 execute / publish / rollback 写一行。
            -- 主键 trace_id 由调用方（task 25 HTTP 层）生成 UUID v4，
            -- 避免同一 request_id 重复写入造成主键冲突。
            CREATE TABLE IF NOT EXISTS audit_traces (
                trace_id        TEXT    PRIMARY KEY,
                rule_id         TEXT    NOT NULL,
                version         INTEGER NOT NULL,
                request_id      TEXT    NOT NULL DEFAULT '',
                opc             INTEGER NOT NULL DEFAULT 0,
                action          TEXT    NOT NULL,
                amount_cents     INTEGER NOT NULL DEFAULT 0,
                adopted         INTEGER NOT NULL DEFAULT 0,
                helper_calls    INTEGER NOT NULL DEFAULT 0,
                ts              TEXT    NOT NULL DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_audit_traces_rule_version
                ON audit_traces(rule_id, version);
            CREATE INDEX IF NOT EXISTS idx_audit_traces_request_id
                ON audit_traces(request_id);
        "#,
    },
    // v2：failure policy（task 22）需要把"verifier 拒收 / helper 超时 / 字段越界"
    // 等具体原因写到 audit_traces 行里。
    //
    // 增加 `reason TEXT NOT NULL DEFAULT ''` 列：
    // - DEFAULT '' 让旧行不受影响（迁移平滑，无须 backfill）；
    // - 不替换任何旧列；task 24 的 JSONL 导出可选择是否带 reason。
    Migration {
        version: 2,
        sql: r#"
            ALTER TABLE audit_traces ADD COLUMN reason TEXT NOT NULL DEFAULT '';
        "#,
    },
    // v3：task 23 五态生命周期状态机。
    //
    // 增加 `prev_version INTEGER` 列：
    // - DEFAULT NULL（旧行不受影响，平滑迁移）；
    // - rollback 时把"被替换的当前 Published 版本号"写入；新装载写入时通常为 NULL；
    // - 该列与 audit_traces 不冲突，是独立维度（prev_version 是回退链，reason 是失败原因）。
    Migration {
        version: 3,
        sql: r#"
            ALTER TABLE rules ADD COLUMN prev_version INTEGER;
        "#,
    },
    // v4：task 25 HTTP execute 端点的幂等缓存。
    //
    // 新增 `idempotency_responses` 表：
    // - PRIMARY KEY(request_id) —— 同一 request_id 重试直接命中；
    // - rule_id / version 冗余记录"当时跑的是哪条规则"，便于审计溯源；
    // - response_json 存上次产出的 ChargeDecision JSON 序列化结果；
    // - created_at 用 Unix 秒字符串（与 audit_traces.ts / failure.rs::now_iso8601 同源）；
    // - 24 小时保留窗口由应用层按需清理，本任务**不**自动删除（运维可手清）。
    Migration {
        version: 4,
        sql: r#"
            CREATE TABLE IF NOT EXISTS idempotency_responses (
                request_id     TEXT    PRIMARY KEY,
                rule_id        TEXT    NOT NULL,
                version        INTEGER NOT NULL,
                response_json  TEXT    NOT NULL,
                created_at     TEXT    NOT NULL DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_idempotency_rule_version
                ON idempotency_responses(rule_id, version);
        "#,
    },
];

// ---- 内部 helper ----

fn ensure_parent_dir(path: &Path) -> Result<(), DbError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent).map_err(|source| DbError::CreateDir {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    Ok(())
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool, DbError> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
            params![name],
            |row| row.get(0),
        )
        .map_err(|source| DbError::Migrate {
            version: CURRENT_SCHEMA_VERSION,
            source,
        })?;
    Ok(count > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn open_creates_db_file_and_runs_migrations() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("sandbox.db");

        // 第一次打开：文件不存在，应被创建
        let conn = open(&db_path).expect("open creates db");
        let stats = db_stats(&conn).expect("db_stats");

        assert_eq!(stats.schema_version, CURRENT_SCHEMA_VERSION);
        assert!(stats.rules_table_present, "rules 表必须已建");
        assert!(
            stats.audit_traces_table_present,
            "audit_traces 表必须已建"
        );
        assert!(
            stats.index_count >= 5,
            "应至少有 5 条索引（2 rules + 2 audit_traces + 1 idempotency_responses），实际 {}",
            stats.index_count
        );
    }

    #[test]
    fn open_is_idempotent_and_schema_unchanged() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("sandbox.db");

        let conn1 = open(&db_path).expect("first open");
        let stats1 = db_stats(&conn1).expect("stats1");

        // 模拟「启动两次」：先关闭，再重新打开同一文件
        drop(conn1);
        let conn2 = open(&db_path).expect("second open");
        let stats2 = db_stats(&conn2).expect("stats2");

        assert_eq!(stats1, stats2, "二次打开 schema 应一致（幂等迁移）");
        assert_eq!(stats1.schema_version, CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn open_creates_missing_parent_directory() {
        let dir = tempdir().expect("tempdir");
        // ./data 子目录必须自动创建
        let nested = dir.path().join("nested/sub/dir/sandbox.db");

        let conn = open(&nested).expect("open creates parent dirs");
        let stats = db_stats(&conn).expect("db_stats");

        assert!(nested.exists(), "DB 文件应已创建");
        assert!(nested.parent().unwrap().is_dir(), "父目录应已建");
        assert_eq!(stats.schema_version, CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn schema_columns_match_spec() {
        let dir = tempdir().expect("tempdir");
        let conn = open(dir.path().join("schema_check.db")).expect("open");

        // rules 表字段顺序与 task 13 + task 23 描述一致（rule_id, version, status, bytecode,
        // bytecode_hash, author, published_at, retired_at, audit_log_ref, prev_version）
        let rules_columns: Vec<String> = conn
            .prepare("PRAGMA table_info(rules)")
            .expect("prepare rules pragma")
            .query_map([], |row| row.get::<_, String>(1))
            .expect("query rules pragma")
            .map(|r| r.expect("col name"))
            .collect();
        assert_eq!(
            rules_columns,
            vec![
                "rule_id".to_string(),
                "version".to_string(),
                "status".to_string(),
                "bytecode".to_string(),
                "bytecode_hash".to_string(),
                "author".to_string(),
                "published_at".to_string(),
                "retired_at".to_string(),
                "audit_log_ref".to_string(),
                "prev_version".to_string(), // task 23 五态生命周期状态机引入
            ],
            "rules 表字段名 / 顺序必须与 spec 一致"
        );

        // audit_traces 表字段顺序与 task 13 + task 22 描述一致（v2 新增 reason 列）
        let audit_columns: Vec<String> = conn
            .prepare("PRAGMA table_info(audit_traces)")
            .expect("prepare audit pragma")
            .query_map([], |row| row.get::<_, String>(1))
            .expect("query audit pragma")
            .map(|r| r.expect("col name"))
            .collect();
        assert_eq!(
            audit_columns,
            vec![
                "trace_id".to_string(),
                "rule_id".to_string(),
                "version".to_string(),
                "request_id".to_string(),
                "opc".to_string(),
                "action".to_string(),
                "amount_cents".to_string(),
                "adopted".to_string(),
                "helper_calls".to_string(),
                "ts".to_string(),
                "reason".to_string(), // task 22 failure policy 引入
            ],
            "audit_traces 表字段名 / 顺序必须与 spec 一致（task 22 新增 reason 列）"
        );

        // task 25：idempotency_responses 表字段顺序校验
        let idem_columns: Vec<String> = conn
            .prepare("PRAGMA table_info(idempotency_responses)")
            .expect("prepare idempotency pragma")
            .query_map([], |row| row.get::<_, String>(1))
            .expect("query idempotency pragma")
            .map(|r| r.expect("col name"))
            .collect();
        assert_eq!(
            idem_columns,
            vec![
                "request_id".to_string(),
                "rule_id".to_string(),
                "version".to_string(),
                "response_json".to_string(),
                "created_at".to_string(),
            ],
            "idempotency_responses 表字段名 / 顺序必须与 spec 一致"
        );
    }

    #[test]
    fn corrupt_schema_with_higher_user_version_is_rejected() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("corrupt.db");

        // 先正常打开一次，触发 v1+v2 迁移落地（task 22 failure policy 加 v2）
        {
            let conn = open(&db_path).expect("initial open");
            let stats = db_stats(&conn).expect("stats");
            assert_eq!(
                stats.schema_version,
                CURRENT_SCHEMA_VERSION,
                "落地后 schema_version 应为当前常量（CURRENT_SCHEMA_VERSION = {CURRENT_SCHEMA_VERSION}）"
            );
        }

        // 手工把 user_version 改到未来版本，模拟「被人改 schema」
        let conn = Connection::open(&db_path).expect("raw open");
        conn.pragma_update(None, "user_version", 999_i64)
            .expect("bump user_version");
        drop(conn);

        // 再次 open 应拒绝（不允许静默回退）
        let err = open(&db_path).expect_err("open should reject future schema");
        match err {
            DbError::CorruptSchema { found } => assert_eq!(found, 999),
            other => panic!("expected CorruptSchema, got {:?}", other),
        }
    }

    #[test]
    fn default_db_path_matches_env_example() {
        // 与 .env.example 中 DB_PATH 默认值一致
        let p = default_db_path();
        assert_eq!(p, PathBuf::from("./data/sandbox.db"));
    }

    #[test]
    fn status_constants_match_engine_state_machine_strings() {
        // task 23 的 RuleStatus 枚举将复用这些常量字面值
        assert_eq!(STATUS_DRAFT, "Draft");
        assert_eq!(STATUS_VERIFIED, "Verified");
        assert_eq!(STATUS_DRY_RUN, "DryRun");
        assert_eq!(STATUS_PUBLISHED, "Published");
        assert_eq!(STATUS_RETIRED, "Retired");
    }
}