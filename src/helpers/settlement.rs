//! 预交金 / 结算 helper 包装：把 `OP_CALL H_CALC_PREPAYMENT`（key=3）调度到
//! `Arc<dyn SettlementService>`。
//!
//! ## 源产品对照（github_ref/rbpf/src/helpers.rs）
//!
//! 源产品的内置 helper 模板（`bpf_time_getns` 等）是"零参函数 + 全局可读状态"。
//! 本实现保持"`fn(u64,u64,u64,u64,u64) -> u64` 五参一返"的 ABI（见
//! [`crate::helpers::Helper`]），但**通过捕获 `Arc<dyn SettlementService>` 的方式**
//! 拿到真实的 HIS 结算——这是与源产品最大的形态差异：
//!
//! - 源产品：helper 直接调裸 syscall / 静态变量；
//! - 本实现：helper 调 `Arc<dyn SettlementService>`（trait + mock + 真实 HTTP 三种实现）。
//!
//! ## 为什么需要 `make_helper` 工厂
//!
//! 由于 helper ABI 是裸 `fn` 指针（`Helper = fn(...)`），无法直接闭包捕获
//! `Arc<dyn SettlementService>`。本模块提供两种使用方式：
//!
//! 1. **工厂式** [`h_calc_prepayment`]：调用方传入 `Arc<dyn SettlementService>` 与
//!    helper 入参 `args`，函数内部走 `calc_prepayment` 并把余额（分）返回到 `u64`。
//!    **这是当前 task 11 的契约形状**——便于测试与单元验证，**不要求 fn 指针语义**。
//!
//! 2. **fn 指针 stub** [`h_calc_prepayment_stub`]：返回固定 0，仅用于解释器内部
//!    测试 / 启动期 sanity check；真实 Arc<dyn> 注入在 task 20 启动器中完成
//!    （配合 [`crate::helpers::registry::HelperRegistry::register_silent`]）。
//!
//! ## 错误处理
//!
//! helper 调度层（registry / interpreter）拿到的是 `u64`，因此本层把 [`AdapterError`]
//! 收口成"返回 0 + 后续审计位"。这是与价表 / 医保 helper 一致的策略：
//! helper 内部异常**不 panic**、**不**经 [`HelperError`] 抛出（[`HelperError`] 留给
//! 未注册 / 超时这类不可恢复错误），由 task 22 failure policy 决定是否回退。
//!
//! ## ABI 说明
//!
//! helper 入参 `args: [u64; 5]` 的语义（与解释器 `OP_CALL H_CALC_PREPAYMENT` 派发位对齐）：
//!
//! - `args[0]` = visit_id（按就诊维度查预交金）
//! - `args[1..=4]` = 保留字段（预留给多就诊对账 / 套餐拆分等扩展）；当前未用。

use std::sync::Arc;

use crate::adapters::settlement::SettlementService;
use crate::adapters::AdapterError;
use crate::helpers::Helper;

/// 把 [`crate::adapters::settlement::SettlementService`] 的预交金查询结果折成 `u64`
/// 供 helper 调用方使用。
///
/// **注意**：本函数**不**是 `Helper`（fn 指针）——它接受 `Arc<dyn SettlementService>`，
/// 由调用方传入（解释器内部不可见状态；测试场景下显式构造）。
///
/// # 返回
///
/// - `Ok(amount_cents)`：成功返回余额整数（单位：分；≥ 0）。
/// - `Err(AdapterError)`：服务抛错（NotFound / InvalidArgument / ...），
///   由调用方决定是否走 task 22 failure policy。
pub fn lookup_prepayment(
    service: &dyn SettlementService,
    args: [u64; 5],
) -> Result<u64, AdapterError> {
    let visit_id = args[0];
    let amount = service.calc_prepayment(visit_id)?;
    Ok(amount.value() as u64)
}

/// helper 入口函数（按 task 11 契约命名）：接受 `&dyn SettlementService` 与
/// helper 入参 `args`，按 `args[0] = visit_id` 查余额，返回整数（单位：分；≥ 0）。
///
/// **失败语义**：服务抛错 → 返回 0（**不 panic**、**不**经 [`HelperError`]），
/// 由 task 22 failure policy 决定是否回退到上一版本规则。
///
/// # 调用约定
///
/// - 不修改传入的 `service`；
/// - 不发起额外 I/O（mock 在内存里取；生产实现由 trait 实现控制并发）；
/// - 调用方负责把 `Arc<dyn SettlementService>` 转 `&dyn` 后传入。
pub fn h_calc_prepayment(service: &dyn SettlementService, args: [u64; 5]) -> u64 {
    lookup_prepayment(service, args).unwrap_or(0)
}

/// helper 工厂：把 `Arc<dyn SettlementService>` 注入到 helper 闭包，
/// 返回一个**带捕获状态**的"伪 fn 指针"——由于 Rust 不允许 `fn` 指针持有捕获，
/// 这里返回 [`SettlementHelperImpl`]，由调用方在 `execute_program` 调用前显式持有。
///
/// **设计取舍**：保留 [`Helper`] 的 `fn` 指针语义（解释器仍消费 `&HashMap<u32, Helper>`），
/// 同时允许"helper 携带业务上下文"。在 task 20 启动器中，业务 helper 会走
/// `thread_local!` / `OnceLock<Arc<dyn ...>>` 把 Arc 注入到 fn 指针内部；
/// 本 task（task 11）只把"工厂式 + 直接调用"路径落地。
#[derive(Clone)]
pub struct SettlementHelperImpl {
    service: Arc<dyn SettlementService>,
}

impl SettlementHelperImpl {
    pub fn new(service: Arc<dyn SettlementService>) -> Self {
        Self { service }
    }

    /// 与 [`Helper`] 同形 ABI：五参一返；返回值为 `u64`（预交金余额，单位：分）。
    pub fn invoke(&self, args: [u64; 5]) -> u64 {
        // helper 内部异常 → 返回 0；由调用方（task 22 failure policy）按
        // AdapterError 决定是否回退 / 报警。**不 panic**。
        lookup_prepayment(self.service.as_ref(), args).unwrap_or(0)
    }

    /// `Arc<dyn SettlementService>` 共享访问（用于审计 / 调试）。
    pub fn service(&self) -> &Arc<dyn SettlementService> {
        &self.service
    }
}

/// fn 指针 stub：返回固定 0。
///
/// 仅用于解释器内部测试 / 启动期 sanity check；真实 Arc<dyn SettlementService>
/// 注入在 task 20 启动器中完成。
///
/// 在解释器走 `OP_CALL H_CALC_PREPAYMENT` 时，fn 指针 stub 默认返 0；若调用方希望走真实
/// HIS 结算服务，须改用 [`SettlementHelperImpl`]（见 [`crate::helpers::registry`] 的注释）。
pub fn h_calc_prepayment_stub(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    0
}

/// fn 指针 helper 入口（task 20 装配形态）：访问全局
/// [`crate::helpers::context::HelperContext`]，读取 `Arc<dyn SettlementService>`，
/// 按 `args[0]=visit_id` 查余额返回（单位：分；≥ 0）。
///
/// **失败语义**：
///
/// - 全局 context 未安装 → 返 0
/// - adapter 抛 [`AdapterError`] → 返 0（**不 panic**）
///
/// 由 task 22 failure policy 决定是否回退到上一版本规则。
///
/// **命名**：本函数取名 `h_calc_prepayment_fn`，与同模块工厂式入口
/// `h_calc_prepayment(service, args)` 区分；后者接收 `&dyn SettlementService`
/// 入参（**不是** `Helper` fn 指针签名），仅供测试与显式 service 注入场景。
pub fn h_calc_prepayment_fn(a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    let Some(ctx) = crate::helpers::context::HelperContext::current() else {
        return 0;
    };
    lookup_prepayment(ctx.settlement().as_ref(), [a, _b, _c, _d, _e]).unwrap_or(0)
}

/// 给 [`crate::helpers::registry::HelperRegistry`] 注册 `H_CALC_PREPAYMENT`
/// key 时使用的便捷函数：默认注册 [`h_calc_prepayment_fn`]（依赖全局
/// [`crate::helpers::context::HelperContext`]）。
pub fn register(reg: &mut crate::helpers::registry::HelperRegistry) {
    use crate::helpers::H_CALC_PREPAYMENT;
    reg.register_silent(H_CALC_PREPAYMENT, h_calc_prepayment_fn);
}

/// 注册 stub 版本（永远返 0）——供测试场景使用。
pub fn register_stub(reg: &mut crate::helpers::registry::HelperRegistry) {
    use crate::helpers::H_CALC_PREPAYMENT;
    reg.register_silent(H_CALC_PREPAYMENT, h_calc_prepayment_stub);
}

/// fn 指针签名约束：本模块提供的 stub 必须能被 cast 为 [`Helper`]。
///
/// 编译期保证 `h_calc_prepayment_stub` 的 ABI 形态正确。
#[allow(dead_code)]
fn _assert_helper_abi(h: Helper) {
    let _ = h;
}

/// 给 `HelperRegistry` 注册 H_CALC_PREPAYMENT key 时使用的便捷函数：
///
/// ```ignore
/// use his_pricing_rule_sandbox::helpers::registry::HelperRegistry;
/// use his_pricing_rule_sandbox::helpers::settlement::h_calc_prepayment_stub;
/// use his_pricing_rule_sandbox::helpers::H_CALC_PREPAYMENT;
///
/// let mut reg = HelperRegistry::new();
/// reg.register_silent(H_CALC_PREPAYMENT, h_calc_prepayment_stub);
/// ```
///
/// **本 task（task 11）契约**：仅完成 fn 指针 stub + factory；真实 Arc<dyn> 注入
/// 在 task 20 启动器中完成。解释器对 `OP_CALL 3` 的调用路径已经走 `HelperRegistry::dispatch`
/// → `fn` 指针，与 `H_GET_INSURANCE_RATIO` 的注入点对称。
pub fn register_default_stub(reg: &mut crate::helpers::registry::HelperRegistry) {
    use crate::helpers::H_CALC_PREPAYMENT;
    reg.register_silent(H_CALC_PREPAYMENT, h_calc_prepayment_stub);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::settlement::{MockSettlementService, PrepaymentAccount, SettlementSnapshot};
    use crate::helpers::registry::HelperRegistry;
    use crate::helpers::H_CALC_PREPAYMENT;
    use std::collections::HashMap;

    fn sample_snapshot() -> SettlementSnapshot {
        let mut accounts = HashMap::new();
        accounts.insert(
            70001,
            PrepaymentAccount {
                visit_type: "outpatient".into(),
                current_balance_cents: 50000,
                entries: vec![],
            },
        );
        accounts.insert(
            70002,
            PrepaymentAccount {
                visit_type: "inpatient".into(),
                current_balance_cents: 200000,
                entries: vec![],
            },
        );
        SettlementSnapshot {
            version: "2026-Q3".into(),
            accounts,
        }
    }

    // ================= lookup_prepayment 基础 round-trip =================

    #[test]
    fn lookup_prepayment_returns_balance_for_known_visit() {
        let svc = MockSettlementService::from_snapshot(sample_snapshot()).unwrap();
        let v = lookup_prepayment(&svc, [70001, 0, 0, 0, 0]).unwrap();
        assert_eq!(v, 50000);
    }

    #[test]
    fn lookup_prepayment_returns_err_for_unknown_visit() {
        let svc = MockSettlementService::from_snapshot(sample_snapshot()).unwrap();
        let err = lookup_prepayment(&svc, [79999, 0, 0, 0, 0]).unwrap_err();
        assert!(matches!(err, AdapterError::NotFound { .. }));
    }

    #[test]
    fn lookup_prepayment_rejects_zero_visit_id() {
        let svc = MockSettlementService::from_snapshot(sample_snapshot()).unwrap();
        let err = lookup_prepayment(&svc, [0, 0, 0, 0, 0]).unwrap_err();
        assert!(matches!(err, AdapterError::InvalidArgument { .. }));
    }

    // ================= h_calc_prepayment 工厂式入口 =================

    #[test]
    fn h_calc_prepayment_uses_arg0_as_visit_id() {
        let svc = MockSettlementService::from_snapshot(sample_snapshot()).unwrap();
        // task 11 契约：h_calc_prepayment 接受 &dyn SettlementService，按 visit_id 查余额
        assert_eq!(h_calc_prepayment(&svc, [70001, 0, 0, 0, 0]), 50000);
        assert_eq!(h_calc_prepayment(&svc, [70002, 0, 0, 0, 0]), 200000);
        assert_eq!(h_calc_prepayment(&svc, [70003, 0, 0, 0, 0]), 0);
    }

    #[test]
    fn h_calc_prepayment_returns_zero_on_error() {
        let svc = MockSettlementService::from_snapshot(sample_snapshot()).unwrap();
        // 未知 visit_id → AdapterError::NotFound → 函数返回 0（不 panic）
        assert_eq!(h_calc_prepayment(&svc, [79999, 0, 0, 0, 0]), 0);
        // visit_id=0 → InvalidArgument → 同样返回 0
        assert_eq!(h_calc_prepayment(&svc, [0, 0, 0, 0, 0]), 0);
    }

    #[test]
    fn h_calc_prepayment_ignores_trailing_args() {
        let svc = MockSettlementService::from_snapshot(sample_snapshot()).unwrap();
        // 故意把"无关参数"填大，确认 ABI 只读 args[0]
        assert_eq!(
            h_calc_prepayment(&svc, [70001, u64::MAX, u64::MAX, u64::MAX, u64::MAX]),
            50000
        );
    }

    // ================= SettlementHelperImpl factory 模式 =================

    #[test]
    fn settlement_helper_impl_invoke_dispatches_to_service() {
        let svc = Arc::new(MockSettlementService::from_snapshot(sample_snapshot()).unwrap());
        let helper = SettlementHelperImpl::new(svc.clone());
        // 已建账户
        assert_eq!(helper.invoke([70001, 0, 0, 0, 0]), 50000);
        assert_eq!(helper.invoke([70002, 0, 0, 0, 0]), 200000);
    }

    #[test]
    fn settlement_helper_impl_returns_zero_on_error_instead_of_panicking() {
        let svc = Arc::new(MockSettlementService::from_snapshot(sample_snapshot()).unwrap());
        let helper = SettlementHelperImpl::new(svc.clone());
        // 未知 visit_id → 返回 0（**不** panic，由 failure policy 决定是否回退）
        assert_eq!(helper.invoke([79999, 0, 0, 0, 0]), 0);
        // visit_id=0 → InvalidArgument → 同样返回 0
        assert_eq!(helper.invoke([0, 0, 0, 0, 0]), 0);
    }

    #[test]
    fn settlement_helper_impl_arc_can_be_cloned() {
        let svc = Arc::new(MockSettlementService::from_snapshot(sample_snapshot()).unwrap());
        let h1 = SettlementHelperImpl::new(svc.clone());
        let h2 = h1.clone();
        // 两个 SettlementHelperImpl 共享同一份 service（Arc 引用计数 +1）；
        // 调用结果一致即可证明 Arc 共享。
        assert_eq!(h1.invoke([70001, 0, 0, 0, 0]), 50000);
        assert_eq!(h2.invoke([70001, 0, 0, 0, 0]), 50000);
    }

    #[test]
    fn settlement_helper_impl_service_accessor_returns_same_arc() {
        let svc: Arc<dyn SettlementService> =
            Arc::new(MockSettlementService::from_snapshot(sample_snapshot()).unwrap());
        let helper = SettlementHelperImpl::new(svc.clone());
        // 共享同一 Arc（指针相等）
        assert!(Arc::ptr_eq(helper.service(), &svc));
    }

    // ================= fn 指针 stub + 注册表集成 =================

    #[test]
    fn stub_helper_is_castable_to_helper_fn_pointer() {
        let f: Helper = h_calc_prepayment_stub;
        // fn 指针签名约束：可作为 Helper 注册
        assert_eq!(f(70001, 0, 0, 0, 0), 0);
        _assert_helper_abi(h_calc_prepayment_stub);
    }

    #[test]
    fn register_default_stub_wires_h_calc_prepayment_into_registry() {
        let mut reg = HelperRegistry::new();
        // 注册前应判定为"缺失"
        assert!(reg.missing_standard_helpers().contains(&H_CALC_PREPAYMENT));

        // 注册 stub
        register_default_stub(&mut reg);
        assert!(reg.contains(H_CALC_PREPAYMENT));

        // 走 dispatch 路径确认 fn 指针 stub 实跑得通
        let result = reg.dispatch(H_CALC_PREPAYMENT, [70001, 0, 0, 0, 0]).unwrap();
        assert_eq!(result, 0); // stub 永远返回 0

        // 注册后 H_CALC_PREPAYMENT 不再是 missing
        assert!(!reg.missing_standard_helpers().contains(&H_CALC_PREPAYMENT));
    }

    #[test]
    fn registry_dispatch_for_calc_prepayment_stub_returns_zero() {
        // 完整链路：registry.register → dispatch → fn 指针 stub → 0
        let mut reg = HelperRegistry::new();
        register_default_stub(&mut reg);

        let result = reg.dispatch(H_CALC_PREPAYMENT, [70001, 0, 0, 0, 0]);
        assert_eq!(result.unwrap(), 0);
        let result2 = reg.dispatch(H_CALC_PREPAYMENT, [0, 0, 0, 0, 0]);
        assert_eq!(result2.unwrap(), 0);
    }

    // ================= task 20: fn 指针 helper 通过全局 HelperContext =================

    fn sample_ctx() -> std::sync::Arc<crate::helpers::context::HelperContext> {
        crate::helpers::context::shared_sample_ctx()
    }

    #[test]
    fn fn_ptr_h_calc_prepayment_uses_global_context() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        // shared fixture: visit 70001=50000, 70002=200000, 70003=0
        assert_eq!(h_calc_prepayment_fn(70001, 0, 0, 0, 0), 50000);
        assert_eq!(h_calc_prepayment_fn(70002, 0, 0, 0, 0), 200000);
        assert_eq!(h_calc_prepayment_fn(70003, 0, 0, 0, 0), 0);
    }

    #[test]
    fn fn_ptr_h_calc_prepayment_returns_zero_for_unknown_visit() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        // 未知 visit_id → NotFound → 0
        assert_eq!(h_calc_prepayment_fn(79999, 0, 0, 0, 0), 0);
    }

    #[test]
    fn fn_ptr_h_calc_prepayment_returns_zero_for_zero_visit_id() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        // visit_id=0 → InvalidArgument → 0
        assert_eq!(h_calc_prepayment_fn(0, 0, 0, 0, 0), 0);
    }

    #[test]
    fn fn_ptr_register_wires_h_calc_prepayment_into_registry() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        let mut reg = HelperRegistry::new();
        use crate::helpers::H_CALC_PREPAYMENT;
        register(&mut reg);
        assert!(reg.contains(H_CALC_PREPAYMENT));
        let result = reg.dispatch(H_CALC_PREPAYMENT, [70001, 0, 0, 0, 0]).unwrap();
        assert_eq!(result, 50000);
    }

    #[test]
    fn fn_ptr_register_stub_always_zero() {
        let mut reg = HelperRegistry::new();
        use crate::helpers::H_CALC_PREPAYMENT;
        register_stub(&mut reg);
        let result = reg.dispatch(H_CALC_PREPAYMENT, [70001, 0, 0, 0, 0]).unwrap();
        assert_eq!(result, 0);
    }

    #[test]
    fn fn_ptr_h_calc_prepayment_is_castable_to_helper_fn_pointer() {
        let f: Helper = h_calc_prepayment_fn;
        let _ = f(1, 2, 3, 4, 5);
        _assert_helper_abi(h_calc_prepayment_fn);
    }
}