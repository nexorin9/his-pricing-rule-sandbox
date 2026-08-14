//! 三种业务数据形态：`RuleForCharge` / `RuleForSettle` / `RuleForAudit`。
//!
//! ## 与源产品（rbpf）的桥接
//!
//! 改自 `github_ref/rbpf/src/lib.rs` 的四种 VM 形态（`EbpfVmMbuff` /
//! `EbpfVmFixedMbuff` / `EbpfVmRaw` / `EbpfVmNoData`），把"宿主数据是否提供
//! mbuff / mem / 全无"维度平移为"HIS 业务场景"维度：
//!
//! | 源产品 (rbpf)              | 本实现 (HIS 价表沙箱) | 业务含义                          |
//! |----------------------------|-----------------------|-----------------------------------|
//! | `EbpfVmMbuff`              | [`RuleForCharge`]     | 单笔收费：就诊 / 项目 / 价表 / 医保 / 预交金 |
//! | `EbpfVmFixedMbuff`         | （并入 [`RuleForSettle`]） | 日结：批 ID + 多项目集合      |
//! | `EbpfVmRaw`                | [`RuleForSettle`]     | 日结：批 ID + 多项目集合          |
//! | `EbpfVmNoData`             | [`RuleForAudit`]      | 审计：仅 [`H_LOG_AUDIT`] 可见     |
//!
//! 源产品"宿主数据是否提供"的差异，在源里是裸内存布局（`mem` / `mbuff` 切片）；
//! 在本产品里是**业务数据形态**（单笔 / 批 / 审计）。同一份字节码无法在四类 VM 上
//! 跑通，但本实现通过 [`RuleContextView`] trait 抹平这一差异——沙箱入口接受
//! `&dyn RuleContextView`，具体业务上下文由调用方注入。
//!
//! ## 闭维度落地
//!
//! 解释器运行期对 helper key 的可见性由上下文决定（[`RuleContextView::allowed_helper_keys`]）：
//! - `RuleForCharge` / `RuleForSettle` 可见全部 4 个标准 helper；
//! - `RuleForAudit` **仅** [`H_LOG_AUDIT`] 可见，调用其他 helper 立即拒收。
//!
//! 该约束由解释器 `OP_CALL` 调度点运行时校验（verifier 阶段不感知具体上下文）。

use serde::{Deserialize, Serialize};

use crate::context::RuleContext;
use crate::helpers::H_LOG_AUDIT;
use crate::ids::Version;

/// 上下文类型标签（用于审计包 / 路由 / 限流）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContextKind {
    /// 单笔收费场景（与原 [`RuleContext`] 字段完全对齐）。
    Charge,
    /// 日结批处理场景。
    Settle,
    /// 审计场景（仅 [`H_LOG_AUDIT`] 可见）。
    Audit,
}

impl ContextKind {
    /// 上下文类型的稳定字符串（用于审计包 JSON）。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Charge => "charge",
            Self::Settle => "settle",
            Self::Audit => "audit",
        }
    }
}

/// 沙箱上下文的统一访问接口。
///
/// 解释器 `load_field` / `call_helper` 都走本 trait，不直接耦合具体业务结构。
///
/// ## 字段 ID 协议
///
/// 与 [`RuleContext::field_by_id`] 兼容：1..=5 在所有实现上都指向同一组语义
/// （visit_id / item_code / price_version / insurance_category / prepayment）。
///
/// 上下文专属扩展字段（仅在该实现下可见）：
/// - 11 = `settle_batch_id`（仅 [`RuleForSettle`]）
/// - 12 = `item_codes.len()`（仅 [`RuleForSettle`]）
/// - 13 = `audit_marker`（仅 [`RuleForAudit`]）
///
/// 不在当前实现下暴露的字段读取会返回 [`None`]，解释器按"未知字段"硬错误
/// [`crate::engine::interpreter::InterpreterError::UnknownField`] 拒收。
pub trait RuleContextView {
    /// 上下文类型标签。
    fn kind(&self) -> ContextKind;
    /// 按字段 ID 读值；不在此上下文下暴露的字段返回 [`None`]。
    fn field_by_id(&self, field_id: u32) -> Option<u64>;
    /// 当前上下文允许调用的 helper key 集合（升序）。
    ///
    /// **约定**：
    /// - 返回 `vec![]`（空）= 开放：所有已注册 helper key 都允许调用（仅走 registry 检查）。
    /// - 返回非空 = 受限：仅列表内的 key 允许调用；其他 key 立即拒收 [`crate::engine::interpreter::InterpreterError::HelperNotAllowed`].
    ///
    /// 只有 [`RuleForAudit`] 返回受限集合；`RuleContext` / `RuleForCharge` / `RuleForSettle`
    /// 均返回空（即开放）——业务侧注册什么 helper key 沙箱就允许调什么。
    fn allowed_helper_keys(&self) -> Vec<u32>;
    /// helper 是否被当前上下文允许。
    fn allows_helper(&self, key: u32) -> bool {
        let list = self.allowed_helper_keys();
        list.is_empty() || list.contains(&key)
    }
    /// helper 调用入参 ABI 第 2..=5 位：`(price_version, insurance_category, visit_id, prepayment)`。
    ///
    /// 对 [`RuleContext`] / [`RuleForCharge`] 走字段 3/4/1/5；
    /// 对 [`RuleForSettle`] 用 `settle_batch_id` 充当 visit_id 槽；
    /// 对 [`RuleForAudit`] 全部返 0（审计上下文不调需这些字段的 helper）。
    fn helper_abi(&self) -> (u64, u64, u64, u64) {
        let visit_id = match self.kind() {
            ContextKind::Settle => self.field_by_id(11).unwrap_or(0),
            _ => self.field_by_id(1).unwrap_or(0),
        };
        (
            self.field_by_id(3).unwrap_or(0),  // price_version
            self.field_by_id(4).unwrap_or(0),  // insurance_category
            visit_id,
            self.field_by_id(5).unwrap_or(0),  // prepayment
        )
    }
}

// ============================================================================
// RuleForCharge · 单笔收费场景
// ============================================================================

/// 单笔收费场景：含完整业务字段。
///
/// 与 [`RuleContext`] 字段一一对应；从 [`RuleForCharge`] 可 `From` 转入
/// [`RuleContext`]（向后兼容 `execute_program` 签名）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleForCharge {
    /// 就诊 ID。
    pub visit_id: u64,
    /// 收费项目编码。
    pub item_code: u64,
    /// 价表版本号。
    pub price_version: u32,
    /// 医保目录类目编码。
    pub insurance_category: u32,
    /// 预交金余额（分）。
    pub prepayment: i64,
    /// 当前执行的规则版本。
    pub rule_version: Version,
}

impl RuleForCharge {
    pub fn new(
        visit_id: u64,
        item_code: u64,
        price_version: u32,
        insurance_category: u32,
        prepayment: i64,
        rule_version: Version,
    ) -> Self {
        Self {
            visit_id,
            item_code,
            price_version,
            insurance_category,
            prepayment,
            rule_version,
        }
    }

    pub fn field_by_id(&self, field_id: u32) -> Option<u64> {
        match field_id {
            1 => Some(self.visit_id),
            2 => Some(self.item_code),
            3 => Some(self.price_version as u64),
            4 => Some(self.insurance_category as u64),
            5 => Some(self.prepayment.max(0) as u64),
            _ => None,
        }
    }
}

impl RuleContextView for RuleForCharge {
    fn kind(&self) -> ContextKind {
        ContextKind::Charge
    }
    fn field_by_id(&self, field_id: u32) -> Option<u64> {
        Self::field_by_id(self, field_id)
    }
    fn allowed_helper_keys(&self) -> Vec<u32> {
        // 收费场景：开放（任何已注册 helper key 均可调）
        vec![]
    }
}

impl From<RuleForCharge> for RuleContext {
    fn from(c: RuleForCharge) -> Self {
        RuleContext::new(
            c.visit_id,
            c.item_code,
            c.price_version,
            c.insurance_category,
            c.prepayment,
            c.rule_version,
        )
    }
}

// ============================================================================
// RuleForSettle · 日结批处理场景
// ============================================================================

/// 日结批处理场景：批 ID + 多项目集合。
///
/// 解释器逐条处理 `item_codes`，每条产生独立的 `amount_cents` 建议值。
/// 批处理由 [`RuleForSettle::apply_to_all`] 驱动：调用方对每条 item_code
/// 执行一次沙箱，收集 `(item_code, amount_cents)` 列表。
///
/// 字段 ID 扩展（与 [`RuleContext`] 1..=5 不冲突）：
/// - 11 = `settle_batch_id`
/// - 12 = `item_codes.len()`
/// - 3 = `price_version`
/// - 4 = `insurance_category`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleForSettle {
    /// 日结批 ID。
    pub settle_batch_id: u64,
    /// 批内项目编码集合。
    pub item_codes: Vec<u64>,
    /// 价表版本号。
    pub price_version: u32,
    /// 医保目录类目编码。
    pub insurance_category: u32,
    /// 当前执行的规则版本。
    pub rule_version: Version,
}

impl RuleForSettle {
    pub fn new(
        settle_batch_id: u64,
        item_codes: Vec<u64>,
        price_version: u32,
        insurance_category: u32,
        rule_version: Version,
    ) -> Self {
        Self {
            settle_batch_id,
            item_codes,
            price_version,
            insurance_category,
            rule_version,
        }
    }

    /// 当前正在处理的 item（按索引），越界返 [`None`]。
    pub fn current_item(&self, idx: usize) -> Option<u64> {
        self.item_codes.get(idx).copied()
    }

    /// 批内项目总数。
    pub fn item_count(&self) -> usize {
        self.item_codes.len()
    }

    pub fn field_by_id(&self, field_id: u32) -> Option<u64> {
        match field_id {
            11 => Some(self.settle_batch_id),
            12 => Some(self.item_codes.len() as u64),
            3 => Some(self.price_version as u64),
            4 => Some(self.insurance_category as u64),
            _ => None,
        }
    }

    /// 批处理入口：返回每条 item 的建议值。
    ///
    /// 沙箱只产出建议值；HIS 主流程负责采纳并写入日结账页。
    /// `rule_per_item` 由调用方注入单条规则的沙箱执行结果（如 `execute_for_view`）。
    pub fn apply_to_all<F>(&self, mut rule_per_item: F) -> Vec<(u64, u64)>
    where
        F: FnMut(u64) -> u64,
    {
        self.item_codes
            .iter()
            .map(|&code| (code, rule_per_item(code)))
            .collect()
    }
}

impl RuleContextView for RuleForSettle {
    fn kind(&self) -> ContextKind {
        ContextKind::Settle
    }
    fn field_by_id(&self, field_id: u32) -> Option<u64> {
        Self::field_by_id(self, field_id)
    }
    fn allowed_helper_keys(&self) -> Vec<u32> {
        // 日结场景：开放（任何已注册 helper key 均可调）
        vec![]
    }
}

impl From<RuleForSettle> for RuleContext {
    fn from(s: RuleForSettle) -> Self {
        // 批处理压成单条：用首条 item_code 作为 RuleContext.item_code
        RuleContext::new(
            s.settle_batch_id,
            s.item_codes.first().copied().unwrap_or(0),
            s.price_version,
            s.insurance_category,
            0,
            s.rule_version,
        )
    }
}

// ============================================================================
// RuleForAudit · 审计场景
// ============================================================================

/// 审计场景：仅 [`H_LOG_AUDIT`] 可见。
///
/// 解释器在 Audit 上下文中调用任何非审计 helper 都会拒收（运行期硬错误）。
/// 字段 ID 扩展：13 = `audit_marker`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleForAudit {
    /// 当前执行的规则版本。
    pub rule_version: Version,
    /// 审计标记（任意业务侧写入的 u64 标识，用于审计包去重）。
    pub audit_marker: u64,
}

impl RuleForAudit {
    pub fn new(rule_version: Version, audit_marker: u64) -> Self {
        Self {
            rule_version,
            audit_marker,
        }
    }

    pub fn field_by_id(&self, field_id: u32) -> Option<u64> {
        match field_id {
            13 => Some(self.audit_marker),
            _ => None,
        }
    }
}

impl RuleContextView for RuleForAudit {
    fn kind(&self) -> ContextKind {
        ContextKind::Audit
    }
    fn field_by_id(&self, field_id: u32) -> Option<u64> {
        Self::field_by_id(self, field_id)
    }
    fn allowed_helper_keys(&self) -> Vec<u32> {
        // 审计场景：**仅** H_LOG_AUDIT 可见
        vec![H_LOG_AUDIT]
    }
}

impl From<RuleForAudit> for RuleContext {
    fn from(a: RuleForAudit) -> Self {
        // Audit 上下文无可读业务字段；压成 RuleContext 时 audit_marker 当作 item_code 占位
        RuleContext::new(0, a.audit_marker, 0, 0, 0, a.rule_version)
    }
}

// ============================================================================
// RuleContext 也实现 RuleContextView（向后兼容 execute_program 签名）
// ============================================================================

impl RuleContextView for RuleContext {
    fn kind(&self) -> ContextKind {
        ContextKind::Charge
    }
    fn field_by_id(&self, field_id: u32) -> Option<u64> {
        RuleContext::field_by_id(self, field_id)
    }
    fn allowed_helper_keys(&self) -> Vec<u32> {
        // 向后兼容的 RuleContext：开放
        vec![]
    }
}

// ============================================================================
// 单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{H_CALC_PREPAYMENT, H_GET_INSURANCE_RATIO, H_GET_ITEM_PRICE};

    // ---------- 上下文切换不丢字段 ----------

    /// Charge / Settle / Audit 各自 `kind()` 标签稳定。
    #[test]
    fn context_kinds_are_distinct_and_stable() {
        let charge = RuleForCharge::new(0xABCD, 0x1001, 7, 2, 50_000, Version::INITIAL);
        let settle = RuleForSettle::new(0xBEEF, vec![0x1001, 0x1002], 7, 2, Version::INITIAL);
        let audit = RuleForAudit::new(Version::INITIAL, 0xCAFE);

        assert_eq!(charge.kind(), ContextKind::Charge);
        assert_eq!(settle.kind(), ContextKind::Settle);
        assert_eq!(audit.kind(), ContextKind::Audit);
        assert_eq!(charge.kind().as_str(), "charge");
        assert_eq!(settle.kind().as_str(), "settle");
        assert_eq!(audit.kind().as_str(), "audit");
    }

    /// 三种上下文在各自字段上可读，且切换不丢语义。
    #[test]
    fn field_access_does_not_drop_fields_across_contexts() {
        let charge = RuleForCharge::new(0xABCD, 0x1001, 7, 2, 50_000, Version::INITIAL);
        // Charge 读 1..=5 都应命中
        assert_eq!(charge.field_by_id(1), Some(0xABCD));
        assert_eq!(charge.field_by_id(2), Some(0x1001));
        assert_eq!(charge.field_by_id(3), Some(7));
        assert_eq!(charge.field_by_id(4), Some(2));
        assert_eq!(charge.field_by_id(5), Some(50_000));
        // 切换到 Settle 上下文：1/2/5 不可见，扩展字段 11/12 可见
        let settle = RuleForSettle::new(0xBEEF, vec![0x1001, 0x1002, 0x1003], 7, 2, Version::INITIAL);
        assert_eq!(settle.field_by_id(1), None);
        assert_eq!(settle.field_by_id(2), None);
        assert_eq!(settle.field_by_id(5), None);
        assert_eq!(settle.field_by_id(11), Some(0xBEEF));
        assert_eq!(settle.field_by_id(12), Some(3));
        // 切换到 Audit 上下文：1..=5 不可见，仅 13 可见
        let audit = RuleForAudit::new(Version::INITIAL, 0xCAFE);
        assert_eq!(audit.field_by_id(1), None);
        assert_eq!(audit.field_by_id(13), Some(0xCAFE));
    }

    /// RuleContext 仍可作 Charge 视图使用（向后兼容）。
    #[test]
    fn rule_context_impls_view_backward_compat() {
        let rc = RuleContext::new(0xABCD, 0x1001, 7, 2, 50_000, Version::INITIAL);
        assert_eq!(rc.kind(), ContextKind::Charge);
        assert_eq!(rc.field_by_id(1), Some(0xABCD));
        assert_eq!(rc.field_by_id(2), Some(0x1001));
        // 未知字段仍然 None
        assert_eq!(rc.field_by_id(99), None);
    }

    // ---------- Audit 上下文只允许 h_log_audit ----------

    /// Audit 上下文 allowed_helper_keys 严格只含 H_LOG_AUDIT。
    #[test]
    fn audit_context_only_allows_log_audit_helper() {
        let audit = RuleForAudit::new(Version::INITIAL, 0xCAFE);
        let allowed = audit.allowed_helper_keys();
        assert_eq!(allowed, vec![H_LOG_AUDIT]);
        assert!(audit.allows_helper(H_LOG_AUDIT));
        assert!(!audit.allows_helper(H_GET_ITEM_PRICE));
        assert!(!audit.allows_helper(H_GET_INSURANCE_RATIO));
        assert!(!audit.allows_helper(H_CALC_PREPAYMENT));
    }

    /// Charge / Settle 上下文为「开放」：返回空集合，任意 key 都被允许（仅受 registry 约束）。
    #[test]
    fn charge_and_settle_are_open_allows_any_key() {
        let charge = RuleForCharge::new(0xABCD, 0x1001, 7, 2, 50_000, Version::INITIAL);
        let settle = RuleForSettle::new(0xBEEF, vec![0x1001], 7, 2, Version::INITIAL);
        // 开放上下文：allowed_helper_keys 必须为空
        assert!(charge.allowed_helper_keys().is_empty());
        assert!(settle.allowed_helper_keys().is_empty());
        // 任意 key（含自定义 9/77/999）都被允许
        for k in [1u32, 2, 3, 4, 9, 77, 999, u32::MAX] {
            assert!(charge.allows_helper(k), "charge 应当允许 helper {k}");
            assert!(settle.allows_helper(k), "settle 应当允许 helper {k}");
        }
    }

    // ---------- Settle 上下文批处理路径 ----------

    /// Settle 批处理入口：每条 item 各自得到建议值。
    #[test]
    fn settle_apply_to_all_emits_one_decision_per_item() {
        let settle = RuleForSettle::new(
            0xBEEF,
            vec![0x1001, 0x1002, 0x1003],
            7,
            2,
            Version::INITIAL,
        );
        // 测试用规则：把 item_code * 10 作为建议值
        let decisions = settle.apply_to_all(|code| code * 10);
        assert_eq!(decisions.len(), 3);
        assert_eq!(decisions[0], (0x1001, 0x1001 * 10));
        assert_eq!(decisions[1], (0x1002, 0x1002 * 10));
        assert_eq!(decisions[2], (0x1003, 0x1003 * 10));
    }

    /// Settle 批处理空集合：返回空 Vec（不 panic）。
    #[test]
    fn settle_apply_to_all_empty_returns_empty() {
        let settle = RuleForSettle::new(0xBEEF, vec![], 7, 2, Version::INITIAL);
        let decisions = settle.apply_to_all(|code| code);
        assert!(decisions.is_empty());
        assert_eq!(settle.item_count(), 0);
        assert_eq!(settle.current_item(0), None);
    }

    /// Settle helper_abi：price_version/insurance_category 从上下文取，
    /// visit_id 槽回退到 settle_batch_id（字段 11），prepayment 槽回退 0。
    #[test]
    fn settle_helper_abi_maps_batch_id_to_visit_id_slot() {
        let settle = RuleForSettle::new(0xBEEF, vec![0x1001], 7, 2, Version::INITIAL);
        let (pv, ic, vid, prep) = settle.helper_abi();
        assert_eq!(pv, 7);
        assert_eq!(ic, 2);
        assert_eq!(vid, 0xBEEF); // batch_id 充当 visit_id 槽
        assert_eq!(prep, 0);
    }

    /// Charge helper_abi：四个槽位都从字段 3/4/1/5 取。
    #[test]
    fn charge_helper_abi_uses_field_3_4_1_5() {
        let charge = RuleForCharge::new(0xABCD, 0x1001, 7, 2, 50_000, Version::INITIAL);
        let (pv, ic, vid, prep) = charge.helper_abi();
        assert_eq!(pv, 7);
        assert_eq!(ic, 2);
        assert_eq!(vid, 0xABCD);
        assert_eq!(prep, 50_000);
    }

    /// Audit helper_abi：全部槽位返 0。
    #[test]
    fn audit_helper_abi_returns_zeros() {
        let audit = RuleForAudit::new(Version::INITIAL, 0xCAFE);
        let (pv, ic, vid, prep) = audit.helper_abi();
        assert_eq!((pv, ic, vid, prep), (0, 0, 0, 0));
    }

    // ---------- From 实现 ----------

    /// Charge → RuleContext：所有字段一一对应。
    #[test]
    fn from_rule_for_charge_to_rule_context() {
        let charge = RuleForCharge::new(0xABCD, 0x1001, 7, 2, 50_000, Version::INITIAL);
        let rc: RuleContext = charge.clone().into();
        assert_eq!(rc.visit_id, 0xABCD);
        assert_eq!(rc.item_code, 0x1001);
        assert_eq!(rc.price_version, 7);
        assert_eq!(rc.insurance_category, 2);
        assert_eq!(rc.prepayment, 50_000);
        assert_eq!(rc.rule_version, Version::INITIAL);
    }

    /// Settle → RuleContext：首条 item_code 作为 item_code，prepayment 归 0。
    #[test]
    fn from_rule_for_settle_to_rule_context_uses_first_item() {
        let settle = RuleForSettle::new(0xBEEF, vec![0x1001, 0x1002], 7, 2, Version::INITIAL);
        let rc: RuleContext = settle.into();
        assert_eq!(rc.visit_id, 0xBEEF);
        assert_eq!(rc.item_code, 0x1001); // 首条
        assert_eq!(rc.price_version, 7);
        assert_eq!(rc.insurance_category, 2);
        assert_eq!(rc.prepayment, 0);
    }

    /// Settle 空集合 → RuleContext：item_code 归 0。
    #[test]
    fn from_rule_for_settle_empty_to_rule_context_uses_zero() {
        let settle = RuleForSettle::new(0xBEEF, vec![], 7, 2, Version::INITIAL);
        let rc: RuleContext = settle.into();
        assert_eq!(rc.item_code, 0);
    }

    /// Audit → RuleContext：audit_marker 当作 item_code 占位。
    #[test]
    fn from_rule_for_audit_to_rule_context_uses_marker() {
        let audit = RuleForAudit::new(Version::INITIAL, 0xCAFE);
        let rc: RuleContext = audit.into();
        assert_eq!(rc.visit_id, 0);
        assert_eq!(rc.item_code, 0xCAFE);
        assert_eq!(rc.price_version, 0);
        assert_eq!(rc.prepayment, 0);
    }

    // ---------- JSON 序列化 round-trip ----------

    /// 三种上下文都能 JSON 往返（用于审计包导出）。
    #[test]
    fn all_three_contexts_serde_roundtrip() {
        let charge = RuleForCharge::new(0xABCD, 0x1001, 7, 2, 50_000, Version::INITIAL);
        let settle = RuleForSettle::new(0xBEEF, vec![0x1001, 0x1002], 7, 2, Version::INITIAL);
        let audit = RuleForAudit::new(Version::INITIAL, 0xCAFE);

        let charge_json = serde_json::to_string(&charge).unwrap();
        let charge_back: RuleForCharge = serde_json::from_str(&charge_json).unwrap();
        assert_eq!(charge, charge_back);

        let settle_json = serde_json::to_string(&settle).unwrap();
        let settle_back: RuleForSettle = serde_json::from_str(&settle_json).unwrap();
        assert_eq!(settle, settle_back);

        let audit_json = serde_json::to_string(&audit).unwrap();
        let audit_back: RuleForAudit = serde_json::from_str(&audit_json).unwrap();
        assert_eq!(audit, audit_back);
    }

    /// ContextKind 序列化稳定为小写字符串。
    #[test]
    fn context_kind_serializes_as_lowercase_string() {
        let charge = RuleForCharge::new(0xABCD, 0x1001, 7, 2, 50_000, Version::INITIAL);
        let settle = RuleForSettle::new(0xBEEF, vec![0x1001], 7, 2, Version::INITIAL);
        let audit = RuleForAudit::new(Version::INITIAL, 0xCAFE);
        // 在 view 上用 kind() 拿 ContextKind 然后序列化
        assert_eq!(
            serde_json::to_string(&charge.kind()).unwrap(),
            "\"charge\""
        );
        assert_eq!(
            serde_json::to_string(&settle.kind()).unwrap(),
            "\"settle\""
        );
        assert_eq!(
            serde_json::to_string(&audit.kind()).unwrap(),
            "\"audit\""
        );
    }
}
