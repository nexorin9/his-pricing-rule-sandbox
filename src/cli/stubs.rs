//! CLI 子命令用的 helper stub。
//!
//! 与 `bin/smoke_server.rs` 中的 stub 同形态：H_GET_ITEM_PRICE 返回字段值 × 10（分），
//! 其余返回 0 或固定值。task 20 落地后由 main.rs 的 `serve` 子命令装配真实业务实现；
//! CLI 的 `dryrun` 在此之前用 stub 跑通验证。
//!
//! ## ABI 说明
//!
//! 与 `api::load` 测试侧 stub 完全同形：五参一返 `fn(u64, u64, u64, u64, u64) -> u64`，
//! 与 `helpers::Helper` 类型别名匹配。

/// 取价 stub：返回字段值 × 10（分）。例如字段值=4097 → 40970 分。
pub fn stub_price(a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    a.saturating_mul(10)
}

/// 查医保比例 stub：固定返 100（即 100%，与甲类对齐）。
pub fn stub_insurance_ratio(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    100
}

/// 预交金 stub：固定返 0。
pub fn stub_prepayment(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    0
}

/// 审计 stub：固定返 1（写入 audit trace 后返 1 表示成功）。
pub fn stub_log_audit(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    1
}