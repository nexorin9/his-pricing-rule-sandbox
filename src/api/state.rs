//! HTTP API 共享状态。
//!
//! ## 设计原则
//!
//! - **单连接 + `Mutex`**：axum 0.7 单进程跑 SQLite 单连接足够；并发量大时升级到 r2d2 / deadpool。
//! - **helper 注册表只读**：放进 `Arc` 让所有 handler 共享同一份 fn 指针表。
//! - **默认白名单 `EMPTY`**：调用方须在每个请求显式传 `allow_fields`，避免"全局默认放行"事故。
//! - **`max_steps` 兜底**：单条规则最多执行多少步（与 `engine::interpreter::DEFAULT_MAX_STEPS` 对齐）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rusqlite::Connection;

use crate::engine::verifier::FieldAllowlist;
use crate::helpers::Helper;

/// HTTP handler 共享状态。注入到 axum `State<AppState>`。
///
/// `Clone` 是廉价的（`Arc` 内部 + `Mutex` 内部都是引用计数共享）。
#[derive(Clone)]
pub struct AppState {
    /// SQLite 连接（task 13 已建表 + 索引）。
    pub db: Arc<Mutex<Connection>>,
    /// 已注册的 helper fn 指针表（task 14 暂用 stub，task 20 装配真实业务实现）。
    pub helpers: Arc<HashMap<u32, Helper>>,
    /// 单次执行的指令步数上限（与 `.env` `MAX_INSNS` 对齐）。
    pub max_steps: usize,
}

impl AppState {
    /// 构造 HTTP state。`db` 由 `store::db::open(...)` 一次性打开。
    ///
    /// `helpers` 通常由调用方先用 `HelperRegistry::as_hashmap()` 转成 `HashMap` 再传入；
    /// 测试场景可直接 `HashMap::new()`（dryrun 时 `OP_LOAD_PRICE` / `OP_LOAD_INSURANCE` 等
    /// 隐式 helper 会返回 0，业务语义等价于"价表为空"——本 task 14 不强求真实 helper 实现）。
    pub fn new(db: Connection, helpers: HashMap<u32, Helper>, max_steps: usize) -> Self {
        Self {
            db: Arc::new(Mutex::new(db)),
            helpers: Arc::new(helpers),
            max_steps,
        }
    }

    /// 构造一个空白白名单（仅供单元测试 / sanity check）。
    pub fn empty_allowlist() -> FieldAllowlist {
        FieldAllowlist::new()
    }
}