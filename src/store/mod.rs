//! HIS 价表规则沙箱执行管理系统 · 持久化层
//!
//! ## 设计原则
//!
//! - **启动期一次性迁移**：连接工厂 `open(path)` 自动 ensure `rules` 与 `audit_traces`
//!   两张表与必要索引已存在；调用方拿到的是「已就绪」连接。
//! - **幂等迁移**：每次 `open` 都执行迁移 SQL；迁移语句用 `IF NOT EXISTS`，重复执行不报错。
//! - **目录自创建**：`./data/sandbox.db` 的父目录缺失时自动 `mkdir -p`，
//!   避免「沙箱连不上」是部署期最常见的阻塞。
//! - **schema 演进留口**：迁移以 `schema_version` 表 + `user_version` PRAGMA 双轨记录；
//!   后续 task（24/25）加表 / 加列只在本文件追加新迁移条目，不改旧迁移。
//!
//! ## 后续接入
//!
//! - task 23（已落地）：`store::rules::RuleStatus` 五态状态机 + `RuleRecord` CRUD
//!   + `transition` / `set_status` / `latest_published_before` / `retire_and_link_prev`
//! - task 24：`store::audit::write_audit` + `export_audit_jsonl` 写入与导出
//! - task 25：`store::idempotency::get_cached_response` + `store_response`
//!   用于 HTTP `/execute` 端点的幂等缓存

pub mod audit;
pub mod db;
pub mod idempotency;
pub mod rules;

// 后续 task 在此处追加子模块声明

pub use audit::{
    count_traces, export_audit_jsonl, write_audit, AuditAction, AuditActionError,
    AuditExportError, AuditRecord,
};
pub use db::{open, migrate, DbError, DbStats};
pub use idempotency::{
    count as idempotency_count, forget as idempotency_forget, get_cached_response,
    store_response as idempotency_store, IdempotencyError, IdempotencyRecord,
};
pub use rules::{
    fetch, fetch_bytecode_and_status, insert, latest_published_before, list_versions,
    retire_and_link_prev, set_status, transition, update_status, RuleRecord, RuleStatus,
    RuleStatusError, StatusChangeError,
};