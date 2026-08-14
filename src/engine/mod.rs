//! HIS 价表规则沙箱执行引擎。
//!
//! 模块组成：
//! - [`verifier`]：字节码装载前校验（EXIT 收尾 / 长度对齐 / 字段白名单 / 立即数合法性）
//! - [`stack`]：栈深度校验与指令计数（防慢循环 / 栈爆炸）
//! - [`interpreter`]：解释器主循环 + 字段访问校验（每次字段读取都过白名单）
//! - [`context`]：三种业务数据形态（`RuleForCharge` / `RuleForSettle` / `RuleForAudit`），
//!   统一通过 [`context::RuleContextView`] trait 暴露字段
//!
//! 入口语义（task 4 装载前 + task 5 控制流 + task 6 执行）：
//! ```ignore
//! use his_pricing_rule_sandbox::engine::verifier::{verify_with_allowlist, FieldAllowlist};
//! use his_pricing_rule_sandbox::engine::stack::{stack_validate, StackVerifier};
//! use his_pricing_rule_sandbox::engine::interpreter::execute_program;
//! use his_pricing_rule_sandbox::engine::context::RuleForCharge;
//!
//! let allowlist = FieldAllowlist::new().allow(2).allow(3).allow(4);
//!
//! // 1. 装载前硬性校验
//! verify_with_allowlist(&program_bytes, &allowlist)?;
//!
//! // 2. 控制流校验（递归深度 + 死循环 + 指令数上限）
//! let usage = stack_validate(&program_bytes)?;
//! assert!(usage.max_call_depth <= StackVerifier::new().max_call_depth());
//!
//! // 3a. Charge 场景：单笔收费
//! let charge = RuleForCharge::new(visit_id, item_code, price_version, insurance_category, prepayment, rule_version);
//! let amount_cents = execute_program(&program_bytes, &charge, &helpers, &allowlist)?;
//!
//! // 3b. 任意视图：execute_for_view(prog, &dyn RuleContextView, ...)
//! //     Audit 上下文只允许 H_LOG_AUDIT，调用其他 helper 会立即拒收
//! ```

pub mod context;
pub mod field_allowlist;
pub mod interpreter;
pub mod stack;
pub mod verifier;

pub use context::{
    ContextKind, RuleContextView, RuleForAudit, RuleForCharge, RuleForSettle,
};
pub use field_allowlist::{FieldAllowlist, FieldAllowlistError};
pub use interpreter::{
    execute_for_view, execute_for_view_traced, execute_program, execute_program_traced,
    ExecOutcome, InterpreterError, DEFAULT_MAX_STEPS,
};
pub use stack::{StackError, StackFrame, StackUsage, StackVerifier, MAX_CALL_DEPTH, stack_validate};
pub use verifier::{verify_with_allowlist, VerifierError};
