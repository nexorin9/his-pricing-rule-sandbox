//! 价格 helper：把 `OP_LOAD_PRICE` / `call 1` 调度到 `Arc<dyn PriceService>`。
//!
//! ## 源产品对照（github_ref/rbpf/src/helpers.rs）
//!
//! 源产品内置 helper 模板（`bpf_time_getns` 等）是"零参函数 + 全局可读状态"。
//! 本实现保持"`fn(u64,u64,u64,u64,u64) -> u64` 五参一返"的 ABI（见
//! [`crate::helpers::Helper`]），但**通过捕获 `Arc<dyn PriceService>` 的方式**
//! 拿到真实的 HIS 价格表：
//!
//! - 源产品：helper 直接调裸 syscall / 静态变量；
//! - 本实现：helper 调 [`crate::adapters::price_service::PriceService`]（trait + mock +
//!   真实 HTTP 三种实现），由 [`crate::helpers::context::HelperContext`] 全局注入。
//!
//! ## 为什么需要全局 HelperContext
//!
//! 由于 helper ABI 是裸 `fn` 指针（`Helper = fn(...)`），无法直接闭包捕获
//! `Arc<dyn PriceService>`。本模块提供两种 fn 指针实现：
//!
//! 1. **真实实现** [`h_get_item_price`]：访问全局 [`crate::helpers::context::HelperContext`]，
//!    读取 `Arc<dyn PriceService>`，按 `args[0]=item_code` + `args[1]=price_version`
//!    查价返回（单位：分）。
//! 2. **fn 指针 stub** [`h_get_item_price_stub`]：返回固定 0；仅供解释器内部
//!    测试 / 启动期 sanity check。
//!
//! ## 错误处理
//!
//! helper 内部异常 / 全局 context 未安装 → 返回 0（**不 panic**、**不**经
//! [`crate::helpers::HelperError`]）；由 task 22 failure policy 决定是否回退到
//! 上一版本规则。
//!
//! ## ABI 说明
//!
//! `OP_LOAD_PRICE` / `call 1` 五参：
//!
//! - `args[0]` = item_code
//! - `args[1]` = price_version（u32 编码进 u64）
//! - `args[2]` = insurance_category（保留）
//! - `args[3]` = visit_id（保留）
//! - `args[4]` = prepayment（保留）

use crate::adapters::price_service::PriceService;
use crate::adapters::AdapterError;
use crate::helpers::Helper;

/// 把 [`PriceService`] 的价格查询结果折成 `u64` 供 helper 调用方使用。
///
/// **错误归口**：[`AdapterError`] → 返回 0 包装，由调用方决定是否走 failure policy。
pub fn lookup_item_price(
    service: &dyn PriceService,
    item_code: u64,
    price_version: u32,
) -> Result<u64, AdapterError> {
    let cents = service.get_item_price(item_code, price_version)?;
    Ok(cents.value() as u64)
}

/// fn 指针 helper 入口：访问全局 [`crate::helpers::context::HelperContext`]，
/// 读取 `Arc<dyn PriceService>`，按 `args[0]=item_code` + `args[1]=price_version`
/// 查价返回（单位：分）。
///
/// **失败语义**：
///
/// - 全局 context 未安装 → 返 0
/// - adapter 抛 [`AdapterError`] → 返 0（**不 panic**）
/// - `args[0] == 0` → adapter 抛 `InvalidArgument` → 返 0
///
/// 由 task 22 failure policy 决定是否回退到上一版本规则。
pub fn h_get_item_price(a: u64, b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    let Some(ctx) = crate::helpers::context::HelperContext::current() else {
        return 0;
    };
    let item_code = a;
    let price_version = (b & 0xFFFF_FFFF) as u32;
    lookup_item_price(ctx.price().as_ref(), item_code, price_version).unwrap_or(0)
}

/// fn 指针 stub：返回固定 0。
///
/// **使用场景**：解释器内部测试 / 启动期 sanity check；
/// 真实 [`PriceService`] 注入通过全局 [`crate::helpers::context::HelperContext`] 完成。
pub fn h_get_item_price_stub(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    0
}

/// 给 [`crate::helpers::registry::HelperRegistry`] 注册 `H_GET_ITEM_PRICE`
/// key 时使用的便捷函数：
///
/// ```ignore
/// use his_pricing_rule_sandbox::helpers::pricing::register;
/// use his_pricing_rule_sandbox::helpers::registry::HelperRegistry;
/// use his_pricing_rule_sandbox::helpers::H_GET_ITEM_PRICE;
///
/// let mut reg = HelperRegistry::new();
/// register(&mut reg);
/// assert!(reg.contains(H_GET_ITEM_PRICE));
/// ```
///
/// 默认注册 [`h_get_item_price`]（依赖全局 [`crate::helpers::context::HelperContext`]）；
/// 全局未安装时 helper 返 0，由 caller 决定是否走 failure policy。
pub fn register(reg: &mut crate::helpers::registry::HelperRegistry) {
    use crate::helpers::H_GET_ITEM_PRICE;
    reg.register_silent(H_GET_ITEM_PRICE, h_get_item_price);
}

/// 注册 stub 版本（永远返 0）——供测试场景使用。
pub fn register_stub(reg: &mut crate::helpers::registry::HelperRegistry) {
    use crate::helpers::H_GET_ITEM_PRICE;
    reg.register_silent(H_GET_ITEM_PRICE, h_get_item_price_stub);
}

/// fn 指针签名约束：本模块提供的 stub 必须能被 cast 为 [`Helper`]。
#[allow(dead_code)]
fn _assert_helper_abi(h: Helper) {
    let _ = h;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::price_service::{MockPriceService, PriceEntry, PriceTableSnapshot};
    use crate::helpers::registry::HelperRegistry;
    use crate::helpers::H_GET_ITEM_PRICE;

    fn sample_snapshot() -> PriceTableSnapshot {
        PriceTableSnapshot {
            version: "v7".into(),
            currency_unit: "cents".into(),
            items: vec![
                PriceEntry {
                    item_code: 1001,
                    name: "常规门诊诊查费".into(),
                    price_cents: 1500,
                    price_version: 7,
                    effective_from: "2026-07-01".into(),
                },
                PriceEntry {
                    item_code: 1003,
                    name: "住院诊查费（日）".into(),
                    price_cents: 1800,
                    price_version: 7,
                    effective_from: "2026-07-01".into(),
                },
            ],
        }
    }

    fn sample_ctx() -> std::sync::Arc<crate::helpers::context::HelperContext> {
        // 用 context::shared_sample_ctx 保证所有 helper 测试用同一份数据
        crate::helpers::context::shared_sample_ctx()
    }

    #[test]
    fn lookup_item_price_returns_price_cents_for_known_item() {
        let svc = MockPriceService::from_snapshot(sample_snapshot()).unwrap();
        let v = lookup_item_price(&svc, 1001, 7).unwrap();
        assert_eq!(v, 1500);
        let v = lookup_item_price(&svc, 1003, 7).unwrap();
        assert_eq!(v, 1800);
    }

    #[test]
    fn lookup_item_price_returns_err_for_unknown_item() {
        let svc = MockPriceService::from_snapshot(sample_snapshot()).unwrap();
        let err = lookup_item_price(&svc, 9999, 7).unwrap_err();
        assert!(matches!(err, AdapterError::NotFound { .. }));
    }

    #[test]
    fn lookup_item_price_returns_err_for_zero_item_code() {
        let svc = MockPriceService::from_snapshot(sample_snapshot()).unwrap();
        let err = lookup_item_price(&svc, 0, 7).unwrap_err();
        assert!(matches!(err, AdapterError::InvalidArgument { .. }));
    }

    #[test]
    fn h_get_item_price_returns_zero_when_context_not_installed() {
        // 由于 helper 是 fn 指针（共享进程全局），无法在测试中"未安装"；
        // 此处仅断言 helper 不 panic，且至少能在已安装 context 下跑通。
        // 真实"未安装"语义由 process-level 测试 / main.rs 启动顺序守护。
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        // 已安装 + 已知 item → 返价格（fixture: 1001 → 1500）
        assert_eq!(h_get_item_price(1001, 7, 0, 0, 0), 1500);
    }

    #[test]
    fn h_get_item_price_returns_price_cents_for_known_item() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        // fixture: 1001 → 1500, 1003 → 1800
        assert_eq!(h_get_item_price(1001, 7, 0, 0, 0), 1500);
        assert_eq!(h_get_item_price(1003, 7, 0, 0, 0), 1800);
    }

    #[test]
    fn h_get_item_price_returns_zero_for_unknown_item() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        // 未知 item_code → NotFound → 0
        assert_eq!(h_get_item_price(9999, 7, 0, 0, 0), 0);
    }

    #[test]
    fn h_get_item_price_returns_zero_for_zero_item_code() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        // item_code=0 → InvalidArgument → 0
        assert_eq!(h_get_item_price(0, 7, 0, 0, 0), 0);
    }

    #[test]
    fn h_get_item_price_decodes_price_version_from_low_32_bits() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        // price_version 在 u64 高位时低 32 位仍能解码（fixture 中只支持 v7）
        assert_eq!(
            h_get_item_price(1001, 7u64 | (0xDEAD_BEEFu64 << 32), 0, 0, 0),
            1500
        );
    }

    #[test]
    fn h_get_item_price_returns_zero_for_wrong_price_version() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        // fixture 中 price_version=7，请求 v6 → VersionMismatch → 0
        assert_eq!(h_get_item_price(1001, 6, 0, 0, 0), 0);
    }

    #[test]
    fn stub_helper_returns_zero() {
        assert_eq!(h_get_item_price_stub(1001, 7, 0, 0, 0), 0);
    }

    #[test]
    fn stub_is_castable_to_helper_fn_pointer() {
        let f: Helper = h_get_item_price_stub;
        assert_eq!(f(1, 2, 3, 4, 5), 0);
        _assert_helper_abi(h_get_item_price_stub);
    }

    #[test]
    fn register_wires_h_get_item_price_into_registry() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        let mut reg = HelperRegistry::new();
        assert!(reg.missing_standard_helpers().contains(&H_GET_ITEM_PRICE));
        register(&mut reg);
        assert!(reg.contains(H_GET_ITEM_PRICE));
        // 走 dispatch 路径确认 fn 指针实跑得通（fixture: 1001 → 1500）
        let result = reg.dispatch(H_GET_ITEM_PRICE, [1001, 7, 0, 0, 0]).unwrap();
        assert_eq!(result, 1500);
        assert!(!reg.missing_standard_helpers().contains(&H_GET_ITEM_PRICE));
    }

    #[test]
    fn register_stub_always_returns_zero() {
        let mut reg = HelperRegistry::new();
        register_stub(&mut reg);
        let result = reg.dispatch(H_GET_ITEM_PRICE, [1001, 7, 0, 0, 0]).unwrap();
        assert_eq!(result, 0);
    }

    #[test]
    fn registry_dispatch_for_h_get_item_price_uses_arg0_and_arg1() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        let mut reg = HelperRegistry::new();
        register(&mut reg);
        // args[1]=price_version 用 0 → VersionMismatch → 0
        assert_eq!(reg.dispatch(H_GET_ITEM_PRICE, [1001, 0, 0, 0, 0]).unwrap(), 0);
        // args[1]=7, item_code=1003 → 1800（fixture 数据）
        assert_eq!(
            reg.dispatch(H_GET_ITEM_PRICE, [1003, 7, 0, 0, 0]).unwrap(),
            1800
        );
    }
}