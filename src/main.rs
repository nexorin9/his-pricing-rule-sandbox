//! 二进制入口：clap 4 子命令分发。
//!
//! ## 当前子命令
//!
//! - `serve <...>`：启动 axum HTTP 服务（[cli::serve::run_with_args]）
//! - `load-rule <...>`：把字节码文件装入 store（[cli::load::load_rule]）
//! - `dryrun <...>`：按 RuleContext 试运行规则（[cli::load::dryrun]）
//! - `replay-audit <...>`：从 audit_traces 表导出 JSONL 审计包（[cli::replay::replay_audit]）
//!
//! ## 设计原则
//!
//! - **默认装载 .env**：每个子命令入口都先调 `Config::load_from_env()`（CLI 子命令
//!   不显式接 Config 时通过子命令内部装配）。
//! - **serve 启动 axum 服务**：含 X-Internal-Token 鉴权；其他子命令是同步 lib 调用，
//!   不走 HTTP 层。

use anyhow::Result;
use clap::Parser;
use his_pricing_rule_sandbox::cli::{load, replay, serve, Cli, Command};

fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();
    match cli.command {
        Command::Serve(args) => serve::run_with_args(args),
        Command::LoadRule(args) => load::load_rule(args),
        Command::Dryrun(args) => load::dryrun(args),
        Command::ReplayAudit(args) => replay::replay_audit(args),
    }
}

/// 初始化 tracing（仅在 RUST_LOG 已设置时启动；默认静默）。
///
/// CLI 进程不输出结构化日志，但允许 RUST_LOG=info 等环境变量开启诊断信息；
/// 业务输出走 stdout / stderr 的 println! / eprintln!。
fn init_tracing() {
    if std::env::var("RUST_LOG").is_ok() {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .with_target(false)
            .init();
    }
}