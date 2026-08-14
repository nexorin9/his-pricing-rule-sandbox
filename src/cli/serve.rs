//! `serve` 子命令：装配 [`Config`] + 业务 helper + axum router，启动 HTTP 服务。
//!
//! ## 设计原则
//!
//! - **业务装配一次到位**：`Config::load_from_env()` → `open_db` → 注册 helper →
//!   构造 `AppState` → 装配 router（含鉴权层）。任何一步失败立即返回 `anyhow::Error`。
//! - **公开 `/healthz` + 鉴权内部端点**：用 `Router::merge` 拼接两棵子树。
//! - **真实业务 helper**：调 [`crate::helpers::context::HelperContext::install_global`]
//!   后再 [`crate::helpers::register_default`] 注册四个标准 helper。
//!   Mock adapter 来自 `tests/fixtures/`（后续 task 31 demo 脚本复用）。
//! - **.env.example 对齐**：bind_addr / db_path / helper_timeout / max_insns /
//!   max_call_depth / internal_token 全部从环境读取；启动 banner 列出 bind + token 摘要。
//!
//! ## 后续接入
//!
//! - task 29 / 30 落地后，`tests/http_api.rs` 直接调本模块启动测试服务。
//! - task 31 demo.sh 调 `cargo run -- serve` 复现 README「快速开始」。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context, Result};
use axum::middleware::from_fn_with_state;
use axum::routing::{get, post};
use axum::Router;
use rusqlite::Connection;
use tokio::net::TcpListener;

use crate::adapters::insurance::MockInsuranceCatalog;
use crate::adapters::price_service::MockPriceService;
use crate::adapters::settlement::MockSettlementService;
use crate::api::{
    dryrun_handler, execute_handler, load_handler, publish_handler, query_audit_handler,
    query_rules_handler, require_internal_token, rollback_handler, AppState,
};
use crate::config::Config;

/// `serve` 子命令参数。
///
/// 当前无参数；保留 `--print-config` 用于排查配置装配（不实际启动服务）。
#[derive(Debug, clap::Args, Clone, Default)]
#[command(
    name = "serve",
    about = "启动 axum HTTP 服务（旁路服务，供 HIS 主流程调用）",
    long_about = "装配 Config → SQLite → 业务 helper → axum router（含 X-Internal-Token 鉴权），绑定 BIND_ADDR 阻塞监听。"
)]
pub struct ServeArgs {
    /// 仅打印装配后的 Config 与启动 banner 后退出（不实际 bind）。
    #[arg(long, default_value_t = false)]
    pub print_config: bool,
}
use crate::helpers::audit::TraceBuffer;
use crate::helpers::context::HelperContext;
use crate::helpers::{
    register_default, register_default_stubs, Helper, H_CALC_PREPAYMENT,
    H_GET_INSURANCE_RATIO, H_GET_ITEM_PRICE, H_LOG_AUDIT,
};
use crate::store::db::open as open_db;

/// fixtures 目录默认路径（与 `tests/fixtures/` 共享）。
///
/// `serve` 启动时若该路径不存在 → 走 stub helper（不依赖任何外部数据）。
fn fixtures_dir() -> std::path::PathBuf {
    // CARGO_MANIFEST_DIR 是 cargo 注入的绝对路径
    let manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
    let p = std::path::PathBuf::from(manifest_dir).join("tests").join("fixtures");
    p
}

/// 装配四个真实业务 helper（mock 实现 + 全局 context）。
///
/// 找不到 fixture 时回退到 stub helper，保证服务仍可启动但所有
/// `OP_LOAD_*` / `call` 取值固定 0；启动 banner 会标注。
fn build_helpers(_config: &Config) -> Result<HashMap<u32, Helper>> {
    let fix = fixtures_dir();
    let price_path = fix.join("sample_price_table.json");
    let insurance_path = fix.join("sample_insurance.json");
    let settlement_path = fix.join("sample_settlement.json");

    let have_price = price_path.exists();
    let have_insurance = insurance_path.exists();
    let have_settlement = settlement_path.exists();
    let use_real = have_price && have_insurance;

    if use_real {
        let price = MockPriceService::from_fixture(&price_path)
            .context("装载 sample_price_table.json 失败")?;
        let insurance = MockInsuranceCatalog::from_fixture(&insurance_path)
            .context("装载 sample_insurance.json 失败")?;
        let settlement = if have_settlement {
            MockSettlementService::from_fixture(&settlement_path)
                .context("装载 sample_settlement.json 失败")?
        } else {
            eprintln!(
                "[serve] 找不到 {}，改用空余额的 MockSettlementService",
                settlement_path.display()
            );
            MockSettlementService::from_balance_map(std::collections::HashMap::new())
                .context("构造空余额 MockSettlementService 失败")?
        };
        let audit = std::sync::Arc::new(TraceBuffer::new());

        let ctx = std::sync::Arc::new(HelperContext::new(
            std::sync::Arc::new(price),
            std::sync::Arc::new(insurance),
            std::sync::Arc::new(settlement),
            audit,
        ));
        ctx.install_global();

        let mut reg = crate::helpers::registry::HelperRegistry::new();
        register_default(&mut reg);
        Ok(reg.as_hashmap().clone())
    } else {
        let mut missing = Vec::new();
        if !have_price {
            missing.push(price_path.display().to_string());
        }
        if !have_insurance {
            missing.push(insurance_path.display().to_string());
        }
        eprintln!(
            "[serve] 找不到真实 fixture（{}），改用 stub helper；所有 OP_LOAD_* 返回 0。",
            missing.join(", ")
        );
        let mut reg = crate::helpers::registry::HelperRegistry::new();
        register_default_stubs(&mut reg);
        Ok(reg.as_hashmap().clone())
    }
}

/// 装配 SQLite 连接。
fn build_db(config: &Config) -> Result<Connection> {
    let conn = open_db(&config.db_path).context("打开 SQLite 失败")?;
    Ok(conn)
}

/// 装配 HTTP router：
/// - 公开：`/healthz`
/// - 鉴权：`/rules` / `/rules/:id/dryrun` / `/execute` / `/rules/:id/publish` /
///         `/rules/:id/rollback` / `/rules/:id` / `/audit/:id`
fn build_router(state: AppState, config: &Config) -> Router {
    let public = Router::new().route("/healthz", get(healthz));

    let internal = Router::new()
        .route("/rules", post(load_handler))
        .route("/rules/:rule_id/dryrun", post(dryrun_handler))
        .route("/rules/:rule_id/publish", post(publish_handler))
        .route("/rules/:rule_id/rollback", post(rollback_handler))
        .route("/rules/:rule_id", get(query_rules_handler))
        .route("/execute", post(execute_handler))
        .route("/audit/:rule_id", get(query_audit_handler))
        .layer(from_fn_with_state(config.clone(), require_internal_token));

    public.merge(internal).with_state(state)
}

/// `/healthz` 公开端点（无需鉴权）。
async fn healthz() -> &'static str {
    "ok"
}

/// 启动 axum 服务（阻塞直到 Ctrl-C / 服务关闭）。
pub async fn run(config: Config) -> Result<()> {
    let db = build_db(&config).context("装配数据库失败")?;
    let helpers = build_helpers(&config).context("装配 helper 失败")?;
    let state = AppState::new(db, helpers, config.max_insns);
    let router = build_router(state, &config);

    let bind = config.bind_addr;
    eprintln!(
        "[serve] listening on http://{bind} (token={}…)",
        summarize_token(&config.internal_token)
    );

    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("绑定 {bind} 失败"))?;
    axum::serve(listener, router)
        .await
        .context("axum serve 异常退出")?;
    Ok(())
}

/// 不输出真实 token，仅显示前后各 2 个字符 + …；避免日志泄漏全 token。
fn summarize_token(token: &str) -> String {
    if token.len() <= 4 {
        "***".into()
    } else {
        let head = &token[..2];
        let tail = &token[token.len() - 2..];
        format!("{head}…{tail}")
    }
}

/// 同步入口：装配 + 启动 tokio runtime。
pub fn serve(config: Config) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("构建 tokio runtime 失败")?;
    rt.block_on(run(config))
}

/// 同步入口（接受 CLI 参数）：装配 Config → 启动服务。
pub fn run_with_args(args: ServeArgs) -> Result<()> {
    let config = Config::load_from_env().context("加载 Config 失败")?;
    print_banner(&config);
    if args.print_config {
        eprintln!("[serve] --print-config 已设置，不启动服务，直接退出");
        return Ok(());
    }
    serve(config)
}

/// 让 [`Path`] 用于 `from_fixture` 时输出脱敏样例路径（便于日志）。
#[allow(dead_code)]
fn fixture_exists(p: &Path) -> bool {
    p.exists()
}

/// 把「期望的 helper key」汇总成调试字符串（启动 banner 校验通过时打印）。
#[allow(dead_code)]
fn summarize_helpers(h: &HashMap<u32, Helper>) -> String {
    let mut keys: Vec<u32> = h.keys().copied().collect();
    keys.sort();
    let labels: Vec<String> = keys
        .into_iter()
        .map(|k| match k {
            H_GET_ITEM_PRICE => "GET_ITEM_PRICE(1)".to_string(),
            H_GET_INSURANCE_RATIO => "GET_INSURANCE_RATIO(2)".to_string(),
            H_CALC_PREPAYMENT => "CALC_PREPAYMENT(3)".to_string(),
            H_LOG_AUDIT => "LOG_AUDIT(4)".to_string(),
            other => format!("key({other})"),
        })
        .collect();
    format!("[{}]", labels.join(", "))
}

/// 打印一次启动 banner（开发期排查用）。
pub fn print_banner(config: &Config) {
    let bind: SocketAddr = config.bind_addr;
    eprintln!("== his-pricing-rule-sandbox (serve) ==");
    eprintln!("  bind_addr        : {bind}");
    eprintln!("  db_path          : {}", config.db_path.display());
    eprintln!("  rule_dir         : {}", config.rule_dir.display());
    eprintln!("  helper_timeout   : {:?}", config.helper_timeout);
    eprintln!("  max_insns        : {}", config.max_insns);
    eprintln!("  max_call_depth   : {}", config.max_call_depth);
    eprintln!(
        "  internal_token   : {}…",
        summarize_token(&config.internal_token)
    );
    eprintln!("  rust_log         : {}", config.rust_log);
    eprintln!("=========================================");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_token_short_inputs() {
        assert_eq!(summarize_token(""), "***");
        assert_eq!(summarize_token("ab"), "***");
        assert_eq!(summarize_token("abcd"), "***");
    }

    #[test]
    fn summarize_token_long_inputs() {
        let s = summarize_token("abcdefghij");
        assert_eq!(s, "ab…ij");
    }

    #[test]
    fn summarize_helpers_lists_known_keys() {
        let mut h: HashMap<u32, Helper> = HashMap::new();
        h.insert(H_GET_ITEM_PRICE, stub_helper);
        h.insert(H_LOG_AUDIT, stub_helper);
        let s = summarize_helpers(&h);
        assert!(s.contains("GET_ITEM_PRICE(1)"));
        assert!(s.contains("LOG_AUDIT(4)"));
        // 未注册的 key 不应出现
        assert!(!s.contains("GET_INSURANCE_RATIO"));
    }

    fn stub_helper(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
        0
    }

    #[test]
    fn fixtures_dir_is_relative_to_manifest() {
        // 不依赖具体环境，仅断言返回路径以 tests/fixtures 结尾
        let p = fixtures_dir();
        assert!(p.ends_with("tests/fixtures"));
    }
}