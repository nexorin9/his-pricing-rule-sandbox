//! 全局 [`HelperContext`]：把 `Arc<dyn ...>` 注入到 fn 指针 helper 内部。
//!
//! ## 为什么需要这个模块
//!
//! helper ABI 是裸 `fn` 指针（`pub type Helper = fn(u64,u64,u64,u64,u64) -> u64`），
//! 闭包不能捕获环境（fn 指针 ≠ 闭包）。因此"业务侧真实实现"无法在签名层面拿到
//! `Arc<dyn PriceService>` 等共享状态。
//!
//! 本模块提供**进程级单例 + OnceLock 注入**：
//!
//! 1. 启动期（task 28）调 [`HelperContext::install_global`]，把四个 `Arc<dyn ...>`
//!    写入全局 [`HELPER_CONTEXT`]；
//! 2. 解释器热路径上调 `helpers::pricing::h_get_item_price(...)`（fn 指针），
//!    函数内部 [`HelperContext::current`] 读出 `Arc<HelperContext>`，再走真实 adapter。
//!
//! ## 设计取舍
//!
//! - **进程级单例而非 thread_local**：fn 指针 helper 调用站点遍布解释器主循环、
//!   interpreter `load_field`、`apply_charge_rule`，跨线程共享同一份 adapter 才有意义。
//! - **OnceLock 而非 lazy_static**：`OnceLock::set` 幂等；`OnceLock::get` 是无锁读，
//!   在 hot path 上零开销。
//! - **install_global 静默幂等**：单进程沙箱生命周期内只装一次；重复安装返回
//!   [`InstallOutcome::AlreadyInstalled`] 让调用方选择是否告警。
//! - **未安装时 helper 返 0**：与既有 stub 一致——沙箱不 panic，让 failure policy
//!   决定是否回退（task 22）。
//!
//! ## 后续接入
//!
//! - task 22：把"未安装"作为 [`AdapterError::ServiceUnavailable`] 的一种情形纳入失败回退。
//! - task 28：`main.rs serve` 子命令在 axum 启动前调 [`HelperContext::install_global`]。

use std::sync::{Arc, OnceLock};

use crate::adapters::insurance::InsuranceCatalog;
use crate::adapters::price_service::PriceService;
use crate::adapters::settlement::SettlementService;

use super::audit::TraceBuffer;

/// 业务侧对接层 + 审计缓冲的全局容器。
///
/// `helper` fn 指针通过本结构拿真实 adapter；安装一次，进程内复用。
#[derive(Clone)]
pub struct HelperContext {
    /// HIS 价格服务（trait + Arc<dyn>）。
    pub price: Arc<dyn PriceService>,
    /// 医保目录（trait + Arc<dyn>）。
    pub insurance: Arc<dyn InsuranceCatalog>,
    /// HIS 预交金 / 结算服务（trait + Arc<dyn>）。
    pub settlement: Arc<dyn SettlementService>,
    /// 审计缓冲：每次 `h_log_audit` 调用追加一条 trace；可由 store::audit 周期落库。
    pub audit: Arc<TraceBuffer>,
}

impl std::fmt::Debug for HelperContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperContext")
            .field("price", &"<dyn PriceService>")
            .field("insurance", &"<dyn InsuranceCatalog>")
            .field("settlement", &"<dyn SettlementService>")
            .field("audit", &self.audit)
            .finish()
    }
}

/// 全局 OnceLock：装好后所有 fn 指针 helper 都能读到。
static HELPER_CONTEXT: OnceLock<Arc<HelperContext>> = OnceLock::new();

/// 测试用 mutex：序列化所有"调用 install_global 后读取 context"的测试，
/// 避免 cargo test 并行运行时多份 context 抢占 OnceLock 导致读取时拿到非本测试预期值。
///
/// **生产代码不依赖此 mutex**——`install_global` 一旦装好即长期生效。
#[cfg(test)]
pub static TEST_INSTALL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 测试场景下拿到 TEST_INSTALL_LOCK 的"中毒安全"版本：若上一个持锁测试 panic
/// 导致 lock 中毒，本函数仍能拿到 guard，确保后续测试可继续。
#[cfg(test)]
pub fn lock_for_test() -> std::sync::MutexGuard<'static, ()> {
    TEST_INSTALL_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// 测试场景下：拿到全局 lock 后再调 install_global。
///
/// **关键约定**：所有 helper 测试**必须**通过本函数（而不是直接 `ctx.install_global()`）
/// 装 context，并且**所有测试**必须使用同一份 [`shared_sample_ctx`] 数据；
/// 否则先装入的测试抢占 OnceLock，后装测试的断言会失败。
#[cfg(test)]
pub fn install_for_test(ctx: Arc<HelperContext>) {
    let _ = HELPER_CONTEXT.set(ctx);
}

/// **所有 helper 测试共用的 sample_ctx**——必须保持各 helper 测试期望值一致：
///
/// - PriceService：fixture (`sample_price_table.json`) 中的已知项目
///   - 1001 → 12_000 分
///   - 1003 → 80_000 分
/// - InsuranceCatalog：fixture (`sample_insurance.json`) — class A=100%, B=80%, 自付=0%
/// - SettlementService：from_balance_map — visit 70001=50000, 70002=200000
/// - TraceBuffer：空
///
/// **关键不变量**：各测试若调用 `install_for_test`，必须用本函数构造 ctx，
/// 否则断言会因并发抢占 OnceLock 而读到非预期值。
#[cfg(test)]
pub fn shared_sample_ctx() -> Arc<HelperContext> {
    use crate::adapters::insurance::MockInsuranceCatalog;
    use crate::adapters::price_service::MockPriceService;
    use crate::adapters::settlement::MockSettlementService;
    use crate::helpers::audit::TraceBuffer;

    let price = Arc::new(
        MockPriceService::from_fixture(std::path::Path::new(
            "tests/fixtures/sample_price_table.json",
        ))
        .unwrap(),
    );
    let insurance = Arc::new(
        MockInsuranceCatalog::from_fixture(std::path::Path::new(
            "tests/fixtures/sample_insurance.json",
        ))
        .unwrap(),
    );
    let settlement = Arc::new(
        MockSettlementService::from_balance_map(
            [(70001u64, 50000i64), (70002u64, 200000i64)]
                .into_iter()
                .collect(),
        )
        .unwrap(),
    );
    let audit = Arc::new(TraceBuffer::new());
    Arc::new(HelperContext::new(
        price,
        insurance,
        settlement,
        audit,
    ))
}

/// 装入 [`HelperContext`] 的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallOutcome {
    /// 首次安装，进程内全部 helper 后续读这份 context。
    Installed,
    /// 此前已经装过，本次 install 被忽略（fn 指针依旧读旧 context）。
    AlreadyInstalled,
}

impl HelperContext {
    /// 构造一个 [`HelperContext`]。
    pub fn new(
        price: Arc<dyn PriceService>,
        insurance: Arc<dyn InsuranceCatalog>,
        settlement: Arc<dyn SettlementService>,
        audit: Arc<TraceBuffer>,
    ) -> Self {
        Self {
            price,
            insurance,
            settlement,
            audit,
        }
    }

    /// 一次性安装到进程全局。
    ///
    /// **语义**：进程级首次调用成功，后续调用被忽略（fn 指针 helper 仍读首份），
    /// 返回 [`InstallOutcome::Installed`] / [`InstallOutcome::AlreadyInstalled`]。
    /// 这与源产品"helper 表一次性装配"的工程节奏一致：避免多份 context 在 hot path
    /// 上交替引发非确定性结果。
    pub fn install_global(self: Arc<Self>) -> InstallOutcome {
        match HELPER_CONTEXT.set(self) {
            Ok(()) => InstallOutcome::Installed,
            Err(_) => InstallOutcome::AlreadyInstalled,
        }
    }

    /// 读出当前全局 context（仅在 `install_global` 之后才有值）。
    ///
    /// **调用方约束**：必须先 [`install_global`]；未装时 helper 路径应走"未安装 → 返 0"
    /// 的兜底，不应在 helper 热路径上 panic。
    pub fn current() -> Option<Arc<HelperContext>> {
        HELPER_CONTEXT.get().cloned()
    }

    /// 读 price adapter 引用（测试 / 审计用）。
    pub fn price(&self) -> &Arc<dyn PriceService> {
        &self.price
    }

    /// 读 insurance adapter 引用。
    pub fn insurance(&self) -> &Arc<dyn InsuranceCatalog> {
        &self.insurance
    }

    /// 读 settlement adapter 引用。
    pub fn settlement(&self) -> &Arc<dyn SettlementService> {
        &self.settlement
    }

    /// 读 audit buffer 引用。
    pub fn audit(&self) -> &Arc<TraceBuffer> {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::audit::TraceRecord;

    fn sample_ctx() -> Arc<HelperContext> {
        shared_sample_ctx()
    }

    #[test]
    fn current_returns_some_after_install() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        install_for_test(ctx.clone());
        assert!(HelperContext::current().is_some());
    }

    #[test]
    fn install_global_is_idempotent() {
        let _guard = crate::helpers::context::lock_for_test();
        // 本测试只能断言"已经装了"或"首次装入成功"两种情形中的一种；
        // 由于 cargo test 并行 / OnceLock 进程级，**别的测试可能已经装过**，
        // 故不强求首次一定 Installed。
        let ctx_a = sample_ctx();
        let outcome_a = ctx_a.clone().install_global();
        let outcome_b = ctx_b_for_install_test().install_global();
        // 两次连续安装：第二次必须返回 AlreadyInstalled（幂等覆盖语义）
        assert_eq!(outcome_b, InstallOutcome::AlreadyInstalled);
        // 第一次可以是 Installed（独享）或 AlreadyInstalled（已装）—— 都有效
        assert!(outcome_a == InstallOutcome::Installed || outcome_a == InstallOutcome::AlreadyInstalled);
        assert!(HelperContext::current().is_some());
    }

    /// 独立构造 ctx_b 用于断言幂等（不能用 ctx_a.clone()，否则同一指针）。
    fn ctx_b_for_install_test() -> Arc<HelperContext> {
        sample_ctx()
    }

    #[test]
    fn helper_context_accessors_expose_inner_arcs() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        install_for_test(ctx.clone());
        let cur = HelperContext::current().unwrap();
        assert!(Arc::strong_count(cur.price()) >= 1);
        assert!(Arc::strong_count(cur.insurance()) >= 1);
        assert!(Arc::strong_count(cur.settlement()) >= 1);
        assert!(Arc::strong_count(cur.audit()) >= 1);
    }

    #[test]
    fn helper_context_debug_includes_field_names() {
        let ctx = sample_ctx();
        let s = format!("{ctx:?}");
        assert!(s.contains("HelperContext"));
        assert!(s.contains("price"));
        assert!(s.contains("insurance"));
        assert!(s.contains("settlement"));
        assert!(s.contains("audit"));
    }

    #[test]
    fn trace_buffer_round_trip_via_helper_context() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        install_for_test(ctx.clone());
        let cur = HelperContext::current().unwrap();
        cur.audit().push(TraceRecord {
            rule_id: "R1".into(),
            version: 1,
            request_id: "Q1".into(),
            action: "charge".into(),
            amount_cents: 12345,
            adopted: false,
            ts: "2026-08-14T00:00:00Z".into(),
            note: "smoke".into(),
        });
        assert_eq!(cur.audit().len(), 1);
        let rec = cur.audit().snapshot().into_iter().next().unwrap();
        assert_eq!(rec.amount_cents, 12345);
    }
}