//! 规则执行上下文快照。
//!
//! 每次执行沙箱都传入一份 `RuleContext`；helper 仅读快照，禁止越界。
//! 字段含义：
//! - `visit_id`：本次就诊 ID（u64 内部表示；外部由调用方负责绑定就诊级主键）
//! - `item_code`：收费项目编码
//! - `price_version`：价表版本号
//! - `insurance_category`：医保目录类目（甲类 / 乙类 / 自付 / 限价）
//! - `prepayment`：预交金余额（分）
//! - `rule_version`：当前执行的规则版本

use serde::{Deserialize, Serialize};

use crate::ids::Version;

/// 规则执行上下文快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleContext {
    /// 就诊 ID。
    pub visit_id: u64,
    /// 收费项目编码（物价编码或医保编码，由调用方约定）。
    pub item_code: u64,
    /// 价表版本号。
    pub price_version: u32,
    /// 医保目录类目编码（与 `tests/fixtures/sample_insurance.json` 中 `category_id` 对齐）。
    pub insurance_category: u32,
    /// 预交金余额（单位：分）。
    pub prepayment: i64,
    /// 当前执行的规则版本（沙箱执行时由规则版本元数据填入）。
    pub rule_version: Version,
}

impl RuleContext {
    /// 构造一个空上下文，便于单元测试构造基础数据。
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

    /// 按字段 ID（`interpreter.rs` 约定的协议）读取一份字段值。
    ///
    /// 字段 ID 映射：
    /// - 1 = visit_id
    /// - 2 = item_code
    /// - 3 = price_version
    /// - 4 = insurance_category
    /// - 5 = prepayment（负数被裁剪为 0，避免越界）
    ///
    /// 不在该映射内的字段读取应交给 `FieldAllowlist.check_field_access` 决定。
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> RuleContext {
        RuleContext::new(0xABCD, 0x1001, 7, 2, 50_000, Version::INITIAL)
    }

    #[test]
    fn context_serializes_roundtrip() {
        let ctx = sample();
        let json = serde_json::to_string(&ctx).unwrap();
        let back: RuleContext = serde_json::from_str(&json).unwrap();
        assert_eq!(ctx, back);
    }

    #[test]
    fn field_by_id_known_fields() {
        let ctx = sample();
        assert_eq!(ctx.field_by_id(1), Some(0xABCD));
        assert_eq!(ctx.field_by_id(2), Some(0x1001));
        assert_eq!(ctx.field_by_id(3), Some(7));
        assert_eq!(ctx.field_by_id(4), Some(2));
        assert_eq!(ctx.field_by_id(5), Some(50_000));
    }

    #[test]
    fn field_by_id_clamps_negative_prepayment_to_zero() {
        let mut ctx = sample();
        ctx.prepayment = -100;
        assert_eq!(ctx.field_by_id(5), Some(0));
    }

    #[test]
    fn field_by_id_unknown_returns_none() {
        let ctx = sample();
        assert_eq!(ctx.field_by_id(99), None);
    }
}
