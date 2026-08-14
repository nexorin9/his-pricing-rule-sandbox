//! HIS 价表规则沙箱 · 命令行工具（clap 4 derive）。
//!
//! ## 子模块
//!
//! - [`load`]：两条业务子命令 —— `load-rule`（把字节码文件装入 store）和
//!   `dryrun`（按 RuleContext 试运行，返回沙箱执行结果）。
//! - [`replay`]：`replay-audit`，从 `audit_traces` 表导出 JSONL 审计包。
//!
//! ## 与 `src/api` 的关系
//!
//! CLI 不走 axum HTTP，直接调用 lib 入口函数（`verify_with_allowlist` /
//! `execute_for_view_traced` / `rules::insert` / `rules::update_status`），
//! 避免 `axum::extract::State` 在 CLI 进程内构建一次性 Router 的开销。
//! 业务约束（verifier 白名单 / 状态机合法性）与 HTTP 端点完全一致。
//!
//! ## 后续接入
//!
//! - `serve` 子命令（启动 axum 服务）与 `X-Internal-Token` 中间件在 task 28 落地。
//! - `replay-audit` 当前直接查 `audit_traces` 表；task 24 的 `store::audit::export_audit_jsonl`
//!   落地后，CLI 自动复用其结构化导出（不影响 CLI 参数面）。

pub mod load;
pub mod replay;
pub mod serve;
pub mod stubs;

use clap::{Parser, Subcommand};

/// CLI 顶层解析：`his-pricing-rule-sandbox <subcommand> [...]`。
#[derive(Debug, Parser)]
#[command(
    name = "his-pricing-rule-sandbox",
    version,
    about = "HIS 价表规则沙箱执行管理系统：CLI",
    long_about = "把字节码 + 沙箱 + 校验器 + 受控 helper + 字段白名单原生写进 HIS 价表 / 收费 / 日结流程的旁路服务"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// 子命令枚举（dispatch 到 [`load::load_rule`] / [`load::dryrun`] / [`replay::replay_audit`] / [`serve::serve`]）。
#[derive(Debug, Subcommand)]
pub enum Command {
    /// 启动 axum HTTP 服务（装配 Config + 业务 helper + 鉴权层；task 28）。
    #[command(name = "serve")]
    Serve(serve::ServeArgs),
    /// 把字节码文件装入 store（调 verifier → 写入 Draft 态）。
    #[command(name = "load-rule")]
    LoadRule(load::LoadRuleArgs),
    /// 按 RuleContext 试运行规则（仅 Draft / Verified 可调）。
    #[command(name = "dryrun")]
    Dryrun(load::DryrunArgs),
    /// 从 audit_traces 表导出 JSONL 审计包。
    #[command(name = "replay-audit")]
    ReplayAudit(replay::ReplayAuditArgs),
}