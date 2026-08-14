//! helper 注册表：字节码 `call <key>` 触发的"业务侧窄接口"。
//!
//! 契约：`fn(u64, u64, u64, u64, u64) -> u64` 五参一返。
//! 注册容器与调度入口见 [`registry`]（task 7），真实业务实现与超时调度在 task 20 落地。
//!
//! ## 子模块
//!
//! - [`registry`]：HelperRegistry 容器，提供 `register` / `lookup` / `dispatch` /
//!   `dispatch_with_timeout` / `as_hashmap` 接口。
//! - [`context`]：全局 [`HelperContext`]，把 `Arc<dyn PriceService>` /
//!   `Arc<dyn InsuranceCatalog>` / `Arc<dyn SettlementService>` / `Arc<TraceBuffer>`
//!   注入到 fn 指针 helper（OnceLock 单例）。
//! - [`pricing`]：价格 helper 包装（task 20），把 `Arc<dyn PriceService>` 接到
//!   `H_GET_ITEM_PRICE` 上，提供 fn 指针 `h_get_item_price` + stub `h_get_item_price_stub`。
//! - [`insurance`]：医保目录 helper 包装（task 10 / 20），把 `Arc<dyn InsuranceCatalog>`
//!   接到 `H_GET_INSURANCE_RATIO` 上。
//! - [`settlement`]：HIS 预交金 helper 包装（task 11 / 20），把 `Arc<dyn SettlementService>`
//!   接到 `H_CALC_PREPAYMENT` 上。
//! - [`audit`]：审计 helper 包装（task 20），把 `Arc<TraceBuffer>` 接到 `H_LOG_AUDIT` 上。

use thiserror::Error;

pub mod audit;
pub mod context;
pub mod insurance;
pub mod pricing;
pub mod registry;
pub mod settlement;

/// helper 函数契约：五参一返。
///
/// 实际业务 helper（H_GET_ITEM_PRICE / H_GET_INSURANCE_RATIO / H_CALC_PREPAYMENT / H_LOG_AUDIT）
/// 的语义映射与参数解释在后续 task 落定。
pub type Helper = fn(u64, u64, u64, u64, u64) -> u64;

// ---- helper 注册 key 常量 ----
//
// 字节码 `call <key>` 与 `OP_LOAD_PRICE` / `OP_LOAD_INSURANCE` 通过这些 key 定位实现。
// 常量定义在契约层（本模块），`helpers::registry` 与业务实现模块直接复用，
// 避免"注册端与调用端各写一份 key"导致错配。

/// 取 HIS 价格（分）。由 `OP_LOAD_PRICE` 隐式触发，也可 `call 1` 显式调用。
pub const H_GET_ITEM_PRICE: u32 = 1;
/// 取医保目录报销比例（百分比）。由 `OP_LOAD_INSURANCE` 隐式触发，也可 `call 2` 显式调用。
pub const H_GET_INSURANCE_RATIO: u32 = 2;
/// 计算预交金（分）。
pub const H_CALC_PREPAYMENT: u32 = 3;
/// 写审计留痕，返回 1 表示已记录。
pub const H_LOG_AUDIT: u32 = 4;

/// helper 调度 / 注册阶段可能抛出的错误。
///
/// **注意**：业务 helper 自身内部错误（如价格不存在）应通过"返回 0 + 额外审计位"
/// 的方式向外报告；helper 调度层面的不可恢复错误（如超时 / 未注册）才走本错误。
#[derive(Debug, Error)]
pub enum HelperError {
    /// helper 未注册。`call <key>` 在 registry 找不到对应实现。
    #[error("helper {key} 未注册")]
    NotRegistered { key: u32 },

    /// helper 执行超过 `HELPER_TIMEOUT_MS`。
    #[error("helper {key} 执行超时（>{timeout_ms}ms）")]
    Timeout { key: u32, timeout_ms: u64 },

    /// helper 执行过程中抛出业务异常（参数非法等）。
    #[error("helper {key} 调用失败：{reason}")]
    Failed { key: u32, reason: String },
}

/// 一次性注册全部四个标准 helper（task 20 装配入口）。
///
/// **前置条件**：调用方应先 [`context::HelperContext::install_global`]；
/// 全局未安装时 helper 返 0，由 caller 决定是否走 failure policy。
///
/// 注册顺序：H_GET_ITEM_PRICE → H_GET_INSURANCE_RATIO → H_CALC_PREPAYMENT →
/// H_LOG_AUDIT；与 [`helpers::registry::STANDARD_HELPER_KEYS`] 完全对齐。
///
/// **使用场景**：`main.rs serve` 子命令启动 axum 之前一次性装配；测试场景可走
/// [`register_default_stubs`] 跳过 context 安装。
///
/// # 示例
///
/// ```ignore
/// use his_pricing_rule_sandbox::helpers::{register_default, registry::HelperRegistry};
///
/// let ctx = Arc::new(HelperContext::new(price, insurance, settlement, audit));
/// ctx.install_global();
/// let mut reg = HelperRegistry::new();
/// register_default(&mut reg);
/// assert!(reg.missing_standard_helpers().is_empty());
/// ```
pub fn register_default(reg: &mut registry::HelperRegistry) {
    pricing::register(reg);
    insurance::register(reg);
    settlement::register(reg);
    audit::register(reg);
}

/// 注册全部 stub 版本（永远返 0 / 1）——供测试 / 启动期 sanity check 使用。
///
/// 不依赖 [`context::HelperContext`]；每个 helper 都是无捕获 stub。
pub fn register_default_stubs(reg: &mut registry::HelperRegistry) {
    pricing::register_stub(reg);
    insurance::register_stub(reg);
    settlement::register_stub(reg);
    audit::register_stub(reg);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_error_display_contains_key() {
        let err = HelperError::NotRegistered { key: 42 };
        let s = format!("{err}");
        assert!(s.contains("42"));
        assert!(s.contains("未注册"));
    }

    #[test]
    fn helper_error_timeout_shape() {
        let err = HelperError::Timeout {
            key: 7,
            timeout_ms: 200,
        };
        let s = format!("{err}");
        assert!(s.contains("200"));
        assert!(s.contains("超时"));
    }

    #[test]
    fn helper_type_is_fn_pointer() {
        // 编译期约束：Helper 等于 5 参 1 返函数指针。
        fn _accept(_h: Helper) {}
        let _f: Helper = |_a, _b, _c, _d, _e| 1u64;
        _accept(_f);
    }

    // ================= task 20: register_default =================

    use crate::helpers::registry::HelperRegistry;

    #[test]
    fn register_default_wires_all_four_standard_helpers() {
        let _guard = crate::helpers::context::lock_for_test();
        let arc_ctx = context::shared_sample_ctx();
        context::install_for_test(arc_ctx);

        let mut reg = HelperRegistry::new();
        register_default(&mut reg);
        assert!(reg.missing_standard_helpers().is_empty());
        assert!(reg.contains(H_GET_ITEM_PRICE));
        assert!(reg.contains(H_GET_INSURANCE_RATIO));
        assert!(reg.contains(H_CALC_PREPAYMENT));
        assert!(reg.contains(H_LOG_AUDIT));
    }

    #[test]
    fn register_default_stubs_wires_all_four_stubs() {
        let mut reg = HelperRegistry::new();
        register_default_stubs(&mut reg);
        assert!(reg.missing_standard_helpers().is_empty());
        // stub 全部返回 0 或 1（audit stub 返 1）；通过 dispatch 验证
        assert_eq!(
            reg.dispatch(H_GET_ITEM_PRICE, [1001, 7, 0, 0, 0]).unwrap(),
            0
        );
        assert_eq!(
            reg.dispatch(H_GET_INSURANCE_RATIO, [1001, 0, 0, 0, 0])
                .unwrap(),
            0
        );
        assert_eq!(
            reg.dispatch(H_CALC_PREPAYMENT, [70001, 0, 0, 0, 0])
                .unwrap(),
            0
        );
        assert_eq!(
            reg.dispatch(H_LOG_AUDIT, [1, 0, 0, 0, 0]).unwrap(),
            1
        );
    }
}
