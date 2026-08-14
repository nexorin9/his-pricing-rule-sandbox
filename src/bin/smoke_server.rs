//! task 14 curl 烟雾测试：启动 axum 服务，绑定 127.0.0.1:<BIND_ADDR>。
//!
//! 配套 bash 脚本（`scripts/task14-smoke.sh`）启动本 binary 后用 curl 跑 8 个用例。
//!
//! 运行：`cargo run --bin smoke_server`
//! 默认端口：BIND_ADDR 环境变量（fallback 127.0.0.1:18099）

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::routing::{get, post};
use axum::Router;
use his_pricing_rule_sandbox::{
    dryrun_handler, load_handler, open_db, AppState, Helper, H_CALC_PREPAYMENT,
    H_GET_INSURANCE_RATIO, H_GET_ITEM_PRICE, H_LOG_AUDIT,
};
use tokio::net::TcpListener;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind: SocketAddr = std::env::var("BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:18099".into())
        .parse()
        .expect("BIND_ADDR 解析失败");

    // 用 BIND_ADDR 推导 DB 路径：与 bind 同目录，文件名 smoke.db
    let db_path = std::env::var("DB_PATH")
        .unwrap_or_else(|_| "./data/smoke.db".into());
    let conn = open_db(&db_path)?;

    let mut helpers: HashMap<u32, Helper> = HashMap::new();
    helpers.insert(H_GET_ITEM_PRICE, stub_price as Helper);
    helpers.insert(H_GET_INSURANCE_RATIO, stub_insurance as Helper);
    helpers.insert(H_CALC_PREPAYMENT, stub_prepayment as Helper);
    helpers.insert(H_LOG_AUDIT, stub_log_audit as Helper);

    let state = AppState::new(conn, helpers, 1_000_000);

    let app: Router = Router::new()
        .route("/rules", post(load_handler))
        .route("/rules/:rule_id/dryrun", post(dryrun_handler))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state);

    let listener = TcpListener::bind(bind).await?;
    eprintln!("smoke_server listening on http://{bind}");
    axum::serve(listener, app).await?;
    Ok(())
}

fn stub_price(a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    a.saturating_mul(10)
}
fn stub_insurance(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    100
}
fn stub_prepayment(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    0
}
fn stub_log_audit(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    1
}