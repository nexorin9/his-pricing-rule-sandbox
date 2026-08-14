//! 医保目录 helper 包装：把 `OP_LOAD_INSURANCE` / `call 2` 调度到
//! `Arc<dyn InsuranceCatalog>`。
//!
//! ## 源产品对照（github_ref/rbpf/src/helpers.rs）
//!
//! 源产品的内置 helper 模板（`bpf_time_getns` 等）是"零参函数 + 全局可读状态"。
//! 本实现保持"`fn(u64,u64,u64,u64,u64) -> u64` 五参一返"的 ABI（见
//! [`crate::helpers::Helper`]），但**通过捕获 `Arc<dyn InsuranceCatalog>` 的方式**
//! 拿到真实的医保目录——这是与源产品最大的形态差异：
//!
//! - 源产品：helper 直接调裸 syscall / 静态变量；
//! - 本实现：helper 调 `Arc<dyn InsuranceCatalog>`（trait + mock + 真实 HTTP 三种实现）。
//!
//! ## 为什么需要 `make_helper` 工厂
//!
//! 由于 helper ABI 是裸 `fn` 指针（`Helper = fn(...)`），无法直接闭包捕获
//! `Arc<dyn InsuranceCatalog>`。本模块提供两种使用方式：
//!
//! 1. **工厂式** [`h_get_insurance_ratio`]：调用方传入 `Arc<dyn InsuranceCatalog>` 与
//!    helper 入参 `args`，函数内部走 `get_ratio` 并把比例（百分比整数）返回到 `u64`。
//!    **这是当前 task 10 的契约形状**——便于测试与单元验证，**不要求 fn 指针语义**。
//!
//! 2. **fn 指针 stub** [`h_get_insurance_ratio_stub`]：返回固定值 0，仅用于解释器内部
//!    测试 / 启动期 sanity check；真实 Arc<dyn> 注入在 task 20 启动器中完成
//!    （配合 [`crate::helpers::registry::HelperRegistry::register_silent`]）。
//!
//! ## 错误处理
//!
//! helper 调度层（registry / interpreter）拿到的是 `u64`，因此本层把 [`AdapterError`]
//! 收口成"返回 0 + 后续审计位"。这是与价表 helper 一致的策略：
//! helper 内部异常**不 panic**、**不**经 [`HelperError`] 抛出（[`HelperError`] 留给
//! 未注册 / 超时这类不可恢复错误），由 task 22 failure policy 决定是否回退。
//!
//! ## ABI 说明
//!
//! helper 入参 `args: [u64; 5]` 的语义（与解释器 `OP_LOAD_INSURANCE` 派发位对齐）：
//!
//! - `args[0]` = item_code（来自 `OP_LOAD_INSURANCE` 的字段加载结果）
//! - `args[1]` = price_version（保留：医保目录未来可能按版本对齐）
//! - `args[2]` = insurance_category（保留：少数目录按患者分类返回不同比例）
//! - `args[3]` = visit_id（保留：审计关联）
//! - `args[4]` = prepayment（保留：当前未用，预留给组合套餐逻辑）

use std::sync::Arc;

use crate::adapters::insurance::{InsuranceCatalog, Percent};
use crate::adapters::AdapterError;
use crate::helpers::Helper;

/// 把 [`crate::adapters::insurance::InsuranceCatalog`] 的比例查询结果折成 `u64`
/// 供 helper 调用方使用。
///
/// **注意**：本函数**不**是 `Helper`（fn 指针）——它接受 `Arc<dyn InsuranceCatalog>`，
/// 由调用方传入（解释器内部不可见状态；测试场景下显式构造）。
///
/// # 返回
///
/// - `Ok(percent_value)`：成功返回 0..=100 的整数。
/// - `Err(AdapterError)`：catalog 抛错（NotFound / InvalidArgument / ...），
///   由调用方决定是否走 task 22 failure policy。
pub fn lookup_insurance_ratio(
    catalog: &dyn InsuranceCatalog,
    args: [u64; 5],
) -> Result<u8, AdapterError> {
    let item_code = args[0];
    let ratio: Percent = catalog.get_ratio(item_code)?;
    Ok(ratio.value())
}

/// helper 入口函数（按 task 10 契约命名）：接受 `Arc<dyn InsuranceCatalog>` 与
/// helper 入参 `args`，按 `args[0] = item_code` 查目录，返回百分比整数（0..=100）。
///
/// **失败语义**：catalog 抛错 → 返回 0（**不 panic**、**不**经 [`HelperError`]），
/// 由 task 22 failure policy 决定是否回退到上一版本规则。
pub fn h_get_insurance_ratio(catalog: &dyn InsuranceCatalog, args: [u64; 5]) -> u64 {
    lookup_insurance_ratio(catalog, args).map(|v| v as u64).unwrap_or(0)
}

/// 把 [`crate::adapters::insurance::InsuranceCatalog`] 的类目查询结果折成字符串
/// 供审计 / 日志展示。**不属于 helper ABI**——仅给 helper 内部组装诊断信息用。
pub fn describe_category(catalog: &dyn InsuranceCatalog, item_code: u64) -> Option<String> {
    catalog
        .get_category(item_code)
        .ok()
        .map(|c| c.to_string())
}

/// helper 工厂：把 `Arc<dyn InsuranceCatalog>` 注入到 helper 闭包，
/// 返回一个**带捕获状态**的"伪 fn 指针"——由于 Rust 不允许 `fn` 指针持有捕获，
/// 这里返回 [`HelperImpl`]，由调用方在 `execute_program` 调用前显式持有。
///
/// **设计取舍**：保留 [`Helper`] 的 `fn` 指针语义（解释器仍消费 `&HashMap<u32, Helper>`），
/// 同时允许"helper 携带业务上下文"。在 task 20 启动器中，业务 helper 会走
/// `thread_local!` / `OnceLock<Arc<dyn ...>>` 把 Arc 注入到 fn 指针内部；
/// 本 task（task 10）只把"工厂式 + 直接调用"路径落地。
#[derive(Clone)]
pub struct HelperImpl {
    catalog: Arc<dyn InsuranceCatalog>,
}

impl HelperImpl {
    pub fn new(catalog: Arc<dyn InsuranceCatalog>) -> Self {
        Self { catalog }
    }

    /// 与 [`Helper`] 同形 ABI：五参一返；返回值为 `u64`（百分比整数）。
    pub fn invoke(&self, args: [u64; 5]) -> u64 {
        // helper 内部异常 → 返回 0；由调用方（task 22 failure policy）按
        // AdapterError 决定是否回退 / 报警。**不 panic**。
        lookup_insurance_ratio(self.catalog.as_ref(), args)
            .map(|v| v as u64)
            .unwrap_or(0)
    }

    /// `Arc<dyn InsuranceCatalog>` 共享访问（用于审计 / 调试）。
    pub fn catalog(&self) -> &Arc<dyn InsuranceCatalog> {
        &self.catalog
    }
}

/// fn 指针 stub：返回固定 0。
///
/// 仅用于解释器内部测试 / 启动期 sanity check；真实 Arc<dyn InsuranceCatalog>
/// 注入在 task 20 启动器中完成。
///
/// 在解释器走 `OP_LOAD_INSURANCE` 时，fn 指针 stub 默认返 0；若调用方希望走真实
/// 医保目录，须改用 [`HelperImpl`]（见 [`crate::helpers::registry`] 的注释）。
pub fn h_get_insurance_ratio_stub(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    0
}

/// fn 指针 helper 入口（task 20 装配形态）：访问全局
/// [`crate::helpers::context::HelperContext`]，读取 `Arc<dyn InsuranceCatalog>`，
/// 按 `args[0]=item_code` 查比例返回（百分比整数 0..=100）。
///
/// **失败语义**：
///
/// - 全局 context 未安装 → 返 0
/// - adapter 抛 [`AdapterError`] → 返 0（**不 panic**）
///
/// 由 task 22 failure policy 决定是否回退到上一版本规则。
///
/// **命名**：本函数取名 `h_get_insurance_ratio_fn`，与同模块工厂式入口
/// `h_get_insurance_ratio(catalog, args)` 区分；后者接收 `&dyn InsuranceCatalog`
/// 入参（**不是** `Helper` fn 指针签名），仅供测试与显式 catalog 注入场景。
pub fn h_get_insurance_ratio_fn(a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    let Some(ctx) = crate::helpers::context::HelperContext::current() else {
        return 0;
    };
    lookup_insurance_ratio(ctx.insurance().as_ref(), [a, _b, _c, _d, _e])
        .map(|v| v as u64)
        .unwrap_or(0)
}

/// 给 [`crate::helpers::registry::HelperRegistry`] 注册 `H_GET_INSURANCE_RATIO`
/// key 时使用的便捷函数：默认注册 [`h_get_insurance_ratio_fn`]（依赖全局
/// [`crate::helpers::context::HelperContext`]）。
pub fn register(reg: &mut crate::helpers::registry::HelperRegistry) {
    use crate::helpers::H_GET_INSURANCE_RATIO;
    reg.register_silent(H_GET_INSURANCE_RATIO, h_get_insurance_ratio_fn);
}

/// 注册 stub 版本（永远返 0）——供测试场景使用。
pub fn register_stub(reg: &mut crate::helpers::registry::HelperRegistry) {
    use crate::helpers::H_GET_INSURANCE_RATIO;
    reg.register_silent(H_GET_INSURANCE_RATIO, h_get_insurance_ratio_stub);
}

/// fn 指针签名约束：本模块提供的 stub 必须能被 cast 为 [`Helper`]。
///
/// 编译期保证 `h_get_insurance_ratio_stub` 的 ABI 形态正确。
#[allow(dead_code)]
fn _assert_helper_abi(h: Helper) {
    let _ = h;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::insurance::{
        CategoryMeta, InsuranceCategory, InsuranceItem, InsuranceSnapshot, MockInsuranceCatalog,
        Percent,
    };
    use crate::helpers::registry::HelperRegistry;

    fn sample_snapshot() -> InsuranceSnapshot {
        InsuranceSnapshot {
            version: "2026-Q3".into(),
            categories: vec![
                CategoryMeta {
                    category_id: 1,
                    name: "甲类".into(),
                    default_ratio: 100,
                    self_pay: false,
                    cap_cents: None,
                },
                CategoryMeta {
                    category_id: 2,
                    name: "乙类".into(),
                    default_ratio: 80,
                    self_pay: false,
                    cap_cents: None,
                },
                CategoryMeta {
                    category_id: 3,
                    name: "自付".into(),
                    default_ratio: 0,
                    self_pay: true,
                    cap_cents: None,
                },
            ],
            items: vec![
                InsuranceItem {
                    item_code: 1001,
                    category_id: 1,
                    ratio: 100,
                    cap_cents: None,
                },
                InsuranceItem {
                    item_code: 1003,
                    category_id: 2,
                    ratio: 80,
                    cap_cents: None,
                },
                InsuranceItem {
                    item_code: 5001,
                    category_id: 3,
                    ratio: 0,
                    cap_cents: None,
                },
            ],
        }
    }

    #[test]
    fn lookup_insurance_ratio_returns_value_for_known_item() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        let v = lookup_insurance_ratio(&cat, [1001, 0, 0, 0, 0]).unwrap();
        assert_eq!(v, 100);
    }

    #[test]
    fn lookup_insurance_ratio_returns_err_for_unknown_item() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        let err = lookup_insurance_ratio(&cat, [9999, 0, 0, 0, 0]).unwrap_err();
        assert!(matches!(err, AdapterError::NotFound { .. }));
    }

    #[test]
    fn h_get_insurance_ratio_uses_arg0_as_item_code() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        // task 10 契约：h_get_insurance_ratio 接受 Arc<dyn InsuranceCatalog>，按 item_code 查比例
        assert_eq!(h_get_insurance_ratio(&cat, [1001, 0, 0, 0, 0]), 100);
        assert_eq!(h_get_insurance_ratio(&cat, [1003, 0, 0, 0, 0]), 80);
        assert_eq!(h_get_insurance_ratio(&cat, [5001, 0, 0, 0, 0]), 0);
    }

    #[test]
    fn h_get_insurance_ratio_returns_zero_on_error() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        // 未知 item_code → AdapterError::NotFound → 函数返回 0（不 panic）
        assert_eq!(h_get_insurance_ratio(&cat, [9999, 0, 0, 0, 0]), 0);
        // item_code=0 → InvalidArgument → 同样返回 0
        assert_eq!(h_get_insurance_ratio(&cat, [0, 0, 0, 0, 0]), 0);
    }

    #[test]
    fn helper_impl_invoke_dispatches_to_catalog() {
        let cat = Arc::new(MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap());
        let helper = HelperImpl::new(cat.clone());
        // 甲类 100%
        assert_eq!(helper.invoke([1001, 0, 0, 0, 0]), 100);
        // 乙类 80%
        assert_eq!(helper.invoke([1003, 0, 0, 0, 0]), 80);
        // 自付 0%
        assert_eq!(helper.invoke([5001, 0, 0, 0, 0]), 0);
    }

    #[test]
    fn helper_impl_returns_zero_on_error_instead_of_panicking() {
        let cat = Arc::new(MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap());
        let helper = HelperImpl::new(cat.clone());
        // 未知 item_code → 返回 0（**不** panic，由 failure policy 决定是否回退）
        assert_eq!(helper.invoke([9999, 0, 0, 0, 0]), 0);
        // item_code=0 → InvalidArgument → 同样返回 0
        assert_eq!(helper.invoke([0, 0, 0, 0, 0]), 0);
    }

    #[test]
    fn helper_impl_arc_can_be_cloned() {
        let cat = Arc::new(MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap());
        let h1 = HelperImpl::new(cat.clone());
        let h2 = h1.clone();
        // 两个 HelperImpl 共享同一份 catalog（Arc 引用计数 +1）；
        // 调用结果一致即可证明 Arc 共享。
        assert_eq!(h1.invoke([1001, 0, 0, 0, 0]), 100);
        assert_eq!(h2.invoke([1001, 0, 0, 0, 0]), 100);
        assert_eq!(h1.invoke([1003, 0, 0, 0, 0]), 80);
        assert_eq!(h2.invoke([1003, 0, 0, 0, 0]), 80);
    }

    #[test]
    fn describe_category_returns_chinese_label() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        assert_eq!(describe_category(&cat, 1001).as_deref(), Some("甲类"));
        assert_eq!(describe_category(&cat, 1003).as_deref(), Some("乙类"));
        assert_eq!(describe_category(&cat, 5001).as_deref(), Some("自付"));
        // 未知 item_code → None（**不**抛错）
        assert!(describe_category(&cat, 9999).is_none());
    }

    #[test]
    fn stub_helper_is_castable_to_helper_fn_pointer() {
        let f: Helper = h_get_insurance_ratio_stub;
        // fn 指针签名约束：可作为 Helper 注册
        assert_eq!(f(1, 2, 3, 4, 5), 0);
        _assert_helper_abi(h_get_insurance_ratio_stub);
    }

    #[test]
    fn percent_via_helper_impl_keeps_self_pay_semantics() {
        let cat = Arc::new(MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap());
        let helper = HelperImpl::new(cat.clone());
        // 拿到自付项的 percent 后再走 Percent 的报销计算
        let v = helper.invoke([5001, 0, 0, 0, 0]);
        // invoke 返回 u64；测试场景下 helper 内部 catalog 返回 ratio ≤ 100，
        // `as u8` 在该范围内安全（生产代码仍走 `get_ratio().value()` 强类型路径）。
        let p = Percent(v as u8);
        // 5001 是自付类目 → ratio=0 → 报销额 0，自付额 = 全额
        assert_eq!(p.reimburse_amount(12345), 0);
        assert_eq!(p.self_pay_amount(12345), 12345);
    }

    #[test]
    fn helper_impl_category_query_via_separate_helper() {
        // helper 仅负责取比例；类目查询走独立 API（不在 5 参 ABI 内）
        let cat = Arc::new(MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap());
        let category = cat.get_category(1003).unwrap();
        assert_eq!(category, InsuranceCategory::B);
    }

    // ================= task 20: fn 指针 helper 通过全局 HelperContext =================

    fn sample_ctx() -> std::sync::Arc<crate::helpers::context::HelperContext> {
        crate::helpers::context::shared_sample_ctx()
    }

    #[test]
    fn fn_ptr_h_get_insurance_ratio_uses_global_context() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        // shared fixture: 1001=甲类 100%, 1003=乙类 80%, 5001=自付 0%
        assert_eq!(h_get_insurance_ratio_fn(1001, 0, 0, 0, 0), 100);
        assert_eq!(h_get_insurance_ratio_fn(1003, 0, 0, 0, 0), 80);
        assert_eq!(h_get_insurance_ratio_fn(5001, 0, 0, 0, 0), 0);
    }

    #[test]
    fn fn_ptr_h_get_insurance_ratio_returns_zero_for_unknown_item() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        assert_eq!(h_get_insurance_ratio_fn(9999, 0, 0, 0, 0), 0);
    }

    #[test]
    fn fn_ptr_register_wires_h_get_insurance_ratio_into_registry() {
        let _guard = crate::helpers::context::lock_for_test();
        let ctx = sample_ctx();
        crate::helpers::context::install_for_test(ctx);
        let mut reg = HelperRegistry::new();
        use crate::helpers::H_GET_INSURANCE_RATIO;
        register(&mut reg);
        assert!(reg.contains(H_GET_INSURANCE_RATIO));
        let result = reg.dispatch(H_GET_INSURANCE_RATIO, [1001, 0, 0, 0, 0]).unwrap();
        assert_eq!(result, 100);
    }

    #[test]
    fn fn_ptr_register_stub_always_zero() {
        let mut reg = HelperRegistry::new();
        use crate::helpers::H_GET_INSURANCE_RATIO;
        register_stub(&mut reg);
        let result = reg.dispatch(H_GET_INSURANCE_RATIO, [1001, 0, 0, 0, 0]).unwrap();
        assert_eq!(result, 0);
    }

    #[test]
    fn fn_ptr_h_get_insurance_ratio_is_castable_to_helper_fn_pointer() {
        let f: Helper = h_get_insurance_ratio_fn;
        // 关键编译期断言 + 运行时不 panic
        let _ = f(1, 2, 3, 4, 5);
        _assert_helper_abi(h_get_insurance_ratio_fn);
    }
}