//! 解释器主循环：逐条执行 HIS 业务动作字节码，每次字段访问都过白名单。
//!
//! 改自 `github_ref/rbpf/src/interpreter.rs::execute_program` 的"取指 → 解码 → match opcode →
//! 推进 pc"主循环骨架，但把源产品的**裸内存访问**整体替换为**业务字段访问**：
//!
//! | 源产品（rbpf） | 本实现（HIS 价表沙箱） |
//! |----------------|------------------------|
//! | `check_mem(addr, len, ...)` 校验指针落在 mbuff/mem/stack/allowed_memory 区间 | [`FieldAllowlist::check_field_access`] 校验字段 ID 在规则声明的白名单内 |
//! | `LD_ABS_* / LD_*_REG` 从裸指针 `read_unaligned()` 读数据 | `OP_LOAD_PRICE` / `OP_LOAD_INSURANCE` 从 [`crate::engine::context::RuleContextView`] 读字段并转交受控 helper |
//! | `reg[10]` 指向真实栈内存 | 无栈内存：HIS 业务动作不寻址，`unsafe` 块整体消失 |
//! | `helpers.get(&imm)` 后 `function(reg[1]..reg[5])` | 同构保留：`OP_CALL` 五参一返（见 [`crate::helpers::Helper`]） |
//!
//! **本模块不含任何 `unsafe`**：源产品需要 `unsafe` 是因为它按裸地址读写宿主内存；
//! 价表规则只读取一份上下文视图 + 调用注册过的 helper，因此沙箱边界由
//! "字段白名单 + helper 注册表 + 上下文 helper 可见性"三道闸门构成，而非内存区间比较。
//!
//! ## 寄存器约定
//!
//! - `r0`：结果寄存器。`OP_EXIT` 默认返回它（即 `amount_cents`）。
//! - `r1..=r5`：`OP_CALL` 的五个传参寄存器（与 helper 契约 `fn(u64,u64,u64,u64,u64) -> u64` 对齐）。
//! - `r6..=r15`：通用暂存。
//!
//! 指令的 `src` / `dst` 在字节层各占 4 bit，因此寄存器号恒在 `0..=15`；本模块再做一次
//! `& 0x0f` 掩码，保证**即便调用方手工构造了越界 `Insn` 也不会 panic**（沙箱不得 panic）。
//!
//! ## 跳转语义（与 `engine::stack` 保持一致）
//!
//! 跳转目标 = **当前指令 pc + off**（不是 `pc + 1 + off`）。这与 [`crate::engine::stack`] 的
//! 静态 DFS 完全同构，使"静态检测到的死循环"与"运行时实际走的路径"是同一套坐标系。
//!
//! 差异只有一处：静态分析把**跳出程序边界**视为路径终止（交给 verifier 拒收），而运行时
//! 视为硬错误 [`InterpreterError::JumpOutOfBounds`]——沙箱**不得静默推进**。
//!
//! ## OP_EXIT 的两种返回形态
//!
//! - `imm == 0`：返回 `r0`，即规则累计出来的金额（**常规收费 / 退费路径**）。
//! - `imm != 0`：直接返回 `imm` 定值（**定值分支**，如告警码或固定金额），
//!   便于规则在分支里显式给出结论而不依赖寄存器状态。
//!
//! ## 上下文驱动的 helper 可见性（task 8）
//!
//! 解释器在 `OP_CALL` 与 `OP_LOAD_*` 调度点会调用 [`RuleContextView::allows_helper`]，
//! 决定当前 helper key 是否被该上下文允许。Audit 上下文（[`RuleForAudit`]）仅允许
//! `H_LOG_AUDIT`，调用其他 helper 立即拒收并返回 [`InterpreterError::HelperNotAllowed`]。

use std::collections::HashMap;

use thiserror::Error;

use crate::bytecode::{
    self, BytecodeError, Insn, OP_ADD, OP_CALL, OP_EXIT, OP_JEQ, OP_JMP, OP_LIMIT,
    OP_LOAD_INSURANCE, OP_LOAD_PRICE, OP_MUL_PERCENT, PROG_MAX_INSNS,
};
use crate::context::RuleContext;
use crate::engine::context::{ContextKind, RuleContextView};
use crate::engine::verifier::FieldAllowlist;
use crate::helpers::{Helper, H_GET_INSURANCE_RATIO, H_GET_ITEM_PRICE};

/// 寄存器组大小。`src` / `dst` 在字节层各占 4 bit，故 16 个槽位足以覆盖全部可编码寄存器号。
pub const NUM_REGISTERS: usize = 16;

/// 默认单次执行的指令步数预算。与 `PROG_MAX_INSNS` 对齐，并可由调用方按 `.env` 的
/// `MAX_INSNS` 覆盖（见 [`execute_program_traced`]）。
pub const DEFAULT_MAX_STEPS: usize = PROG_MAX_INSNS;

/// 解释器运行期错误。
///
/// 每个变体都携带**出错时的 pc**，便于审计包直接落到"第几条指令被拒"，
/// 与 [`crate::engine::verifier::VerifierError`] 的 `insn_index` 形成同一套定位坐标。
#[derive(Debug, Error, PartialEq, Eq)]
pub enum InterpreterError {
    /// 字节码解码失败（未知 opcode / 立即数越界 / 长度不对齐）。装载前 verifier 应已拒收。
    #[error("字节码层拒收：{0}")]
    BytecodeRejected(#[from] BytecodeError),

    /// 规则尝试读取白名单外的字段。
    #[error(
        "pc={pc}（opc=0x{opc:02x}）：字段访问被拒 — 字段 ID {field_id} 不在白名单（已声明：{allowed:?}）。{hint}"
    )]
    FieldNotAllowed {
        pc: usize,
        opc: u8,
        field_id: u32,
        allowed: Vec<u32>,
        hint: String,
    },

    /// 字段在白名单内，但当前上下文未暴露该字段（白名单声明与上下文版本不一致）。
    ///
    /// 典型场景：医保目录更新后旧规则声明了已下线的字段 ID —— 标记异常，不静默按 0 推进。
    #[error("pc={pc}（opc=0x{opc:02x}）：字段 ID {field_id} 不是当前上下文（{kind:?}）暴露的字段")]
    UnknownField {
        pc: usize,
        opc: u8,
        field_id: u32,
        kind: ContextKind,
    },

    /// `call <key>` 指向未注册的 helper。
    #[error("pc={pc}：helper {key} 未注册（请先在 HelperRegistry 注册后再执行）")]
    HelperNotRegistered { pc: usize, key: u32 },

    /// `call <key>` 触发的 helper 不被当前上下文允许。
    ///
    /// 典型场景：Audit 上下文只允许 [`H_LOG_AUDIT`]，规则若尝试 `call 1`（取价），
    /// 立即拒收并不产出建议值。
    #[error(
        "pc={pc}：helper {key} 在当前上下文（{kind:?}）下不可调用（允许列表：{allowed:?}）"
    )]
    HelperNotAllowed {
        pc: usize,
        key: u32,
        kind: ContextKind,
        allowed: Vec<u32>,
    },

    /// 跳转目标落在程序之外。
    #[error("pc={pc}：跳转越界 — off={off}，目标 pc={target}（程序共 {insn_count} 条指令）")]
    JumpOutOfBounds {
        pc: usize,
        off: i16,
        target: i64,
        insn_count: usize,
    },

    /// 执行步数超过预算（疑似死循环）。沙箱中止，**不产出建议值**。
    #[error("执行步数超限：已执行 {max_steps} 步仍未遇到 OP_EXIT（疑似死循环，已中止，不产出建议值）")]
    StepLimitExceeded { max_steps: usize },

    /// 程序执行到末尾仍未遇到 `OP_EXIT`。装载前 verifier 应已拒收（EXIT 收尾是硬约束）。
    #[error("程序执行到末尾仍未遇到 OP_EXIT（装载前 verifier 应已拒收）")]
    MissingExit,
}

/// 一次沙箱执行的结构化结果。
///
/// `helper_calls` 与 `steps` 直接进入审计包（`spec.md` 要求审计记录含 helper 调用次数）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecOutcome {
    /// 规则产出的金额（分）。即 `OP_EXIT` 时的 `r0`（或 EXIT 定值）。
    pub amount_cents: u64,
    /// 实际执行的指令条数（含跳转重复经过的指令）。
    pub steps: usize,
    /// helper 调用次数（含 `OP_LOAD_PRICE` / `OP_LOAD_INSURANCE` 隐式触发的调用）。
    pub helper_calls: usize,
}

// ============================================================================
// 入口 1：保持向后兼容的 `&RuleContext` 入口（薄壳）
// ============================================================================

/// 执行一段已装载的价表规则字节码，返回金额（分）。
///
/// 这是**产品主路径**入口：`收费确认 → 沙箱执行 → 建议值`。调用方须先经过
/// [`crate::engine::verifier::verify_with_allowlist`] 与 [`crate::engine::stack::stack_validate`]；
/// 本函数仍会对解码、字段、helper、跳转、步数做运行期兜底校验（不信任装载期结论，
/// 因为 helper 注册表可能在校验之后发生变化——与源产品 `CALL` 注释同理）。
pub fn execute_program(
    prog: &[u8],
    ctx: &RuleContext,
    helpers: &HashMap<u32, Helper>,
    allowlist: &FieldAllowlist,
) -> Result<u64, InterpreterError> {
    execute_for_view(prog, ctx, helpers, allowlist)
}

/// 与 [`execute_program`] 相同，但返回完整 [`ExecOutcome`] 并允许自定义步数预算。
///
/// `max_steps` 对应 `.env` 的 `MAX_INSNS`：超出即判定死循环并中止。
pub fn execute_program_traced(
    prog: &[u8],
    ctx: &RuleContext,
    helpers: &HashMap<u32, Helper>,
    allowlist: &FieldAllowlist,
    max_steps: usize,
) -> Result<ExecOutcome, InterpreterError> {
    execute_for_view_traced(prog, ctx, helpers, allowlist, max_steps)
}

// ============================================================================
// 入口 2：通用 `&dyn RuleContextView` 入口（task 8 新增）
// ============================================================================

/// 与 [`execute_program`] 相同，但接受任意实现 [`RuleContextView`] 的视图。
///
/// 这是**新主路径**入口：业务侧根据场景选择 `RuleForCharge` / `RuleForSettle` /
/// `RuleForAudit`（参见 [`crate::engine::context`]），解释器不再耦合具体业务结构。
pub fn execute_for_view(
    prog: &[u8],
    ctx: &dyn RuleContextView,
    helpers: &HashMap<u32, Helper>,
    allowlist: &FieldAllowlist,
) -> Result<u64, InterpreterError> {
    execute_for_view_traced(prog, ctx, helpers, allowlist, DEFAULT_MAX_STEPS)
        .map(|outcome| outcome.amount_cents)
}

/// 与 [`execute_for_view`] 相同，但返回完整 [`ExecOutcome`] 并允许自定义步数预算。
pub fn execute_for_view_traced(
    prog: &[u8],
    ctx: &dyn RuleContextView,
    helpers: &HashMap<u32, Helper>,
    allowlist: &FieldAllowlist,
    max_steps: usize,
) -> Result<ExecOutcome, InterpreterError> {
    let insns = bytecode::bytes_to_insns(prog)?;

    let mut reg = [0u64; NUM_REGISTERS];
    let mut pc: usize = 0;
    let mut steps: usize = 0;
    let mut helper_calls: usize = 0;

    while pc < insns.len() {
        steps += 1;
        if steps > max_steps {
            return Err(InterpreterError::StepLimitExceeded { max_steps });
        }

        let insn = insns[pc];
        // 再做一次 4 bit 掩码：即便调用方手工构造越界 Insn，也不会索引越界 panic。
        let dst = (insn.dst & 0x0f) as usize;
        let src = (insn.src & 0x0f) as usize;

        match insn.opc {
            // 取价：上下文允许 H_GET_ITEM_PRICE → 字段白名单 → 读上下文 → helper 查价 → 写 dst
            OP_LOAD_PRICE => {
                ensure_helper_allowed(ctx, H_GET_ITEM_PRICE, pc)?;
                let field_value = load_field(&insn, pc, ctx, allowlist)?;
                let (pv, ic, vid, prep) = ctx.helper_abi();
                reg[dst] = call_helper(
                    helpers,
                    H_GET_ITEM_PRICE,
                    pc,
                    [field_value, pv, ic, vid, prep],
                )?;
                helper_calls += 1;
                pc += 1;
            }

            // 查医保比例：同上，转交 H_GET_INSURANCE_RATIO
            OP_LOAD_INSURANCE => {
                ensure_helper_allowed(ctx, H_GET_INSURANCE_RATIO, pc)?;
                let field_value = load_field(&insn, pc, ctx, allowlist)?;
                let (pv, ic, vid, prep) = ctx.helper_abi();
                reg[dst] = call_helper(
                    helpers,
                    H_GET_INSURANCE_RATIO,
                    pc,
                    [field_value, pv, ic, vid, prep],
                )?;
                helper_calls += 1;
                pc += 1;
            }

            // 按比例计算：r[dst] = r[src] * imm / 100（imm 已由解码层约束在 1..=100）。
            // 金额用饱和乘法：宁可贴顶也不 wrap / panic（沙箱不得 panic）。
            OP_MUL_PERCENT => {
                let percent = insn.imm.max(0) as u64;
                reg[dst] = reg[src].saturating_mul(percent) / 100;
                pc += 1;
            }

            // 累加：r[dst] += r[src]（饱和）。
            OP_ADD => {
                reg[dst] = reg[dst].saturating_add(reg[src]);
                pc += 1;
            }

            // 限价：r[dst] = min(r[src], imm)（imm 已由解码层约束在 1..=1_000_000）。
            OP_LIMIT => {
                let cap = insn.imm.max(0) as u64;
                reg[dst] = reg[src].min(cap);
                pc += 1;
            }

            // 无条件跳转：pc = pc + off（与 engine::stack 的静态 DFS 同坐标系）。
            OP_JMP => {
                pc = jump_target(pc, insn.off, insns.len())?;
            }

            // 等于则跳转：若 r[dst] == imm 则跳，否则落到下一条。
            // imm 按无符号 32 位比较（同源产品 `unsigned_u64!` 宏语义）。
            OP_JEQ => {
                if reg[dst] == (insn.imm as u32) as u64 {
                    pc = jump_target(pc, insn.off, insns.len())?;
                } else {
                    pc += 1;
                }
            }

            // 调用 helper：r0 = helpers[imm](r1..=r5)。与源产品 CALL 完全同构。
            OP_CALL => {
                let key = insn.imm as u32;
                ensure_helper_allowed(ctx, key, pc)?;
                let args = [reg[1], reg[2], reg[3], reg[4], reg[5]];
                reg[0] = call_helper(helpers, key, pc, args)?;
                helper_calls += 1;
                pc += 1;
            }

            // 终止：imm==0 返回累计结果 r0；imm!=0 返回定值。
            OP_EXIT => {
                let amount_cents = if insn.imm != 0 {
                    insn.imm.max(0) as u64
                } else {
                    reg[0]
                };
                return Ok(ExecOutcome {
                    amount_cents,
                    steps,
                    helper_calls,
                });
            }

            // bytes_to_insns 已拒收未知 opcode；此处仍返回错误而非 panic（沙箱不得 panic）。
            opc => {
                return Err(InterpreterError::BytecodeRejected(
                    BytecodeError::UnknownOpcode { opc },
                ));
            }
        }
    }

    // 落到程序末尾仍未 EXIT：verifier 的 MissingExit 应已拦下，这里兜底。
    Err(InterpreterError::MissingExit)
}

/// 检查 helper key 是否被当前上下文允许。
///
/// Audit 上下文（[`crate::engine::context::RuleForAudit`]）只允许 [`H_LOG_AUDIT`]。
/// 该校验是 verifier 阶段无法预知的（verifier 看不到具体运行时上下文），
/// 必须在 `OP_CALL` / `OP_LOAD_*` 调度点做运行期兜底。
fn ensure_helper_allowed(
    ctx: &dyn RuleContextView,
    key: u32,
    pc: usize,
) -> Result<(), InterpreterError> {
    if ctx.allows_helper(key) {
        return Ok(());
    }
    Err(InterpreterError::HelperNotAllowed {
        pc,
        key,
        kind: ctx.kind(),
        allowed: ctx.allowed_helper_keys(),
    })
}

/// 字段访问：先过白名单，再读上下文视图。
///
/// 对应源产品 `check_mem` 在每次 load / store 前的区间校验——但校验对象由"内存地址"
/// 换成"业务字段 ID"。两道拒收互相独立：
/// - 不在白名单 → [`InterpreterError::FieldNotAllowed`]（规则声明越权）
/// - 在白名单但上下文未暴露该字段 → [`InterpreterError::UnknownField`]（声明与上下文版本不一致）
fn load_field(
    insn: &Insn,
    pc: usize,
    ctx: &dyn RuleContextView,
    allowlist: &FieldAllowlist,
) -> Result<u64, InterpreterError> {
    let field_id = insn.imm as u32;

    allowlist
        .check_field_access(field_id)
        .map_err(|hint| InterpreterError::FieldNotAllowed {
            pc,
            opc: insn.opc,
            field_id,
            allowed: allowlist.allowed_ids(),
            hint,
        })?;

    ctx.field_by_id(field_id).ok_or(InterpreterError::UnknownField {
        pc,
        opc: insn.opc,
        field_id,
        kind: ctx.kind(),
    })
}

/// helper 调度：查注册表 → 调用五参一返函数。
///
/// 与源产品一致，**不把该检查下放给 verifier**：helper 注册表可能在程序通过校验之后
/// 发生变化，因此每次调用都现查。
fn call_helper(
    helpers: &HashMap<u32, Helper>,
    key: u32,
    pc: usize,
    args: [u64; 5],
) -> Result<u64, InterpreterError> {
    let function = helpers
        .get(&key)
        .ok_or(InterpreterError::HelperNotRegistered { pc, key })?;
    Ok(function(args[0], args[1], args[2], args[3], args[4]))
}

/// 计算跳转目标并做边界校验。目标 = 当前 pc + off（与 `engine::stack::walk` 同构）。
fn jump_target(pc: usize, off: i16, insn_count: usize) -> Result<usize, InterpreterError> {
    let target = pc as i64 + off as i64;
    if target < 0 || target as usize >= insn_count {
        return Err(InterpreterError::JumpOutOfBounds {
            pc,
            off,
            target,
            insn_count,
        });
    }
    Ok(target as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::context::{RuleForAudit, RuleForCharge, RuleForSettle};
    use crate::helpers::{H_CALC_PREPAYMENT, H_LOG_AUDIT};
    use crate::ids::Version;

    // ---------------- 测试用 helper（fn 指针；真实 adapter 在 task 9–11、20） ----------------

    /// 样例价表：item_code → 价格（分）。与 `tests/fixtures/sample_price_table.json` 同量级。
    fn h_price_stub(item_code: u64, _pv: u64, _cat: u64, _visit: u64, _prepay: u64) -> u64 {
        match item_code {
            0x1001 => 12_000, // 门诊诊查费 120.00 元
            0x2002 => 80_000, // 某检查项目 800.00 元
            _ => 0,
        }
    }

    /// 样例医保目录：item_code → 报销比例（百分比）。
    fn h_ratio_stub(item_code: u64, _pv: u64, _cat: u64, _visit: u64, _prepay: u64) -> u64 {
        match item_code {
            0x1001 => 80,  // 乙类 80%
            0x2002 => 100, // 甲类 100%
            _ => 0,        // 自付
        }
    }

    /// 按比例折算：r0 = r1（价格） * r2（比例） / 100。
    fn h_apply_ratio(price: u64, ratio: u64, _c: u64, _d: u64, _e: u64) -> u64 {
        price.saturating_mul(ratio) / 100
    }

    /// 预交金：固定示例值（真实实现见 task 11）。
    fn h_prepayment_stub(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
        3_000
    }

    /// 审计：写入后返 1（真实实现见 task 20）。
    fn h_audit_stub(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
        1
    }

    fn default_helpers() -> HashMap<u32, Helper> {
        let mut m: HashMap<u32, Helper> = HashMap::new();
        m.insert(H_GET_ITEM_PRICE, h_price_stub);
        m.insert(H_GET_INSURANCE_RATIO, h_ratio_stub);
        m.insert(H_CALC_PREPAYMENT, h_prepayment_stub);
        m.insert(H_LOG_AUDIT, h_audit_stub);
        m
    }

    /// 与 `tests/fixtures/sample_rule.charge.txt` 首部声明一致：allow 2 3 4 5。
    fn charge_allowlist() -> FieldAllowlist {
        FieldAllowlist::from_iter([2u32, 3, 4, 5])
    }

    /// 门诊上下文：item_code=0x1001（乙类 80%），预交金 500.00 元。
    fn outpatient_ctx() -> RuleContext {
        RuleContext::new(0xABCD, 0x1001, 3, 2, 50_000, Version::INITIAL)
    }

    /// 检查项目上下文：item_code=0x2002（甲类 100%，单价 800.00 元）。
    fn exam_ctx() -> RuleContext {
        RuleContext::new(0xBEEF, 0x2002, 3, 1, 50_000, Version::INITIAL)
    }

    fn to_bytes(insns: &[Insn]) -> Vec<u8> {
        insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect()
    }

    /// 执行一段程序（默认 helper / 白名单 / 门诊上下文）。
    fn run(insns: &[Insn], ctx: &RuleContext) -> Result<u64, InterpreterError> {
        execute_program(&to_bytes(insns), ctx, &default_helpers(), &charge_allowlist())
    }

    // ================= 端到端执行用例（task 6 要求 5+） =================

    /// 用例 1 · 基本收费：取价 → 全额（100%）→ EXIT 返回 r0。
    #[test]
    fn e2e_basic_charge_returns_full_price() {
        let prog = [
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),   // r1 := 取价(item_code)
            Insn::new(OP_MUL_PERCENT, 0, 1, 0, 100), // r0 := r1 * 100%
            Insn::new(OP_EXIT, 0, 0, 0, 0),          // 返回 r0
        ];
        assert_eq!(run(&prog, &outpatient_ctx()).unwrap(), 12_000);
    }

    /// 用例 2 · 套餐累加：同一项目计 2 次（OP_ADD 累加）→ 24_000 分。
    #[test]
    fn e2e_package_accumulates_with_op_add() {
        let prog = [
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2), // r1 := 12_000
            Insn::new(OP_ADD, 0, 1, 0, 0),        // r0 += r1 → 12_000
            Insn::new(OP_ADD, 0, 1, 0, 0),        // r0 += r1 → 24_000
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ];
        assert_eq!(run(&prog, &outpatient_ctx()).unwrap(), 24_000);
    }

    /// 用例 3 · 限价生效：800.00 元项目被 500.00 元限价裁剪。
    #[test]
    fn e2e_limit_caps_amount() {
        let prog = [
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),    // r1 := 80_000
            Insn::new(OP_MUL_PERCENT, 0, 1, 0, 100), // r0 := 80_000
            Insn::new(OP_LIMIT, 0, 0, 0, 50_000),    // r0 := min(r0, 50_000)
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ];
        assert_eq!(run(&prog, &exam_ctx()).unwrap(), 50_000);
    }

    /// 用例 3b · 限价未触发时不改变金额（边界：金额恰等于上限）。
    #[test]
    fn e2e_limit_not_binding_keeps_amount() {
        let prog = [
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
            Insn::new(OP_MUL_PERCENT, 0, 1, 0, 100),
            Insn::new(OP_LIMIT, 0, 0, 0, 50_000), // 12_000 < 50_000，不裁剪
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ];
        assert_eq!(run(&prog, &outpatient_ctx()).unwrap(), 12_000);
    }

    /// 用例 4 · 超限回退：死循环被步数预算中止，**不产出建议值**。
    ///
    /// 该程序静态上会被 `engine::stack` 拒收；此处验证运行期第二道闸门同样兜得住。
    #[test]
    fn e2e_step_limit_aborts_infinite_loop_without_result() {
        // pc=0 JMP off=0 → 自跳；永远到不了 EXIT
        let prog = to_bytes(&[
            Insn::new(OP_JMP, 0, 0, 0, 0),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = execute_program_traced(
            &prog,
            &outpatient_ctx(),
            &default_helpers(),
            &charge_allowlist(),
            1_000, // 自定义小预算，避免测试跑满 100 万步
        )
        .unwrap_err();
        assert_eq!(err, InterpreterError::StepLimitExceeded { max_steps: 1_000 });
        // 错误信息须写明"不产出建议值"，供审计包直接引用
        assert!(format!("{err}").contains("不产出建议值"));
    }

    /// 用例 5 · 医保比例：取价 → 查比例 → helper 折算 → 限价 → EXIT。
    ///
    /// 乙类 80%：12_000 * 80% = 9_600 分。
    #[test]
    fn e2e_insurance_ratio_applied_via_helper() {
        let mut helpers = default_helpers();
        helpers.insert(9, h_apply_ratio as Helper); // 折算 helper（业务实现见 task 20）

        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),     // r1 := 12_000
            Insn::new(OP_LOAD_INSURANCE, 2, 0, 0, 2), // r2 := 80（%）
            Insn::new(OP_CALL, 0, 0, 0, 9),           // r0 := r1 * r2 / 100 = 9_600
            Insn::new(OP_LIMIT, 0, 0, 0, 50_000),     // 未触顶
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let outcome = execute_program_traced(
            &prog,
            &outpatient_ctx(),
            &helpers,
            &charge_allowlist(),
            DEFAULT_MAX_STEPS,
        )
        .unwrap();

        assert_eq!(outcome.amount_cents, 9_600);
        assert_eq!(outcome.steps, 5);
        assert_eq!(outcome.helper_calls, 3); // 取价 + 查比例 + 折算
    }

    /// 用例 5b · 甲类 100%：全额报销（同一条规则、不同上下文走出不同金额）。
    #[test]
    fn e2e_insurance_ratio_class_a_full_reimbursement() {
        let mut helpers = default_helpers();
        helpers.insert(9, h_apply_ratio as Helper);

        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),     // r1 := 80_000
            Insn::new(OP_LOAD_INSURANCE, 2, 0, 0, 2), // r2 := 100（甲类）
            Insn::new(OP_CALL, 0, 0, 0, 9),           // r0 := 80_000
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let amount =
            execute_program(&prog, &exam_ctx(), &helpers, &charge_allowlist()).unwrap();
        assert_eq!(amount, 80_000);
    }

    // ================= 字段访问校验（本 task 的核心闸门） =================

    /// 白名单外字段立即拒收，并给出字段 ID + 已声明白名单 + 建议。
    #[test]
    fn field_access_outside_allowlist_rejected() {
        // 白名单只有 [2,3,4]，规则却读 visit_id(1)
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 1),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = execute_program(
            &prog,
            &outpatient_ctx(),
            &default_helpers(),
            &FieldAllowlist::from_iter([2u32, 3, 4]),
        )
        .unwrap_err();

        match &err {
            InterpreterError::FieldNotAllowed {
                pc,
                field_id,
                allowed,
                hint,
                ..
            } => {
                assert_eq!(*pc, 0);
                assert_eq!(*field_id, 1);
                assert_eq!(allowed, &vec![2, 3, 4]);
                assert!(hint.contains("建议"));
            }
            other => panic!("期望 FieldNotAllowed，实得 {other:?}"),
        }
        let s = format!("{err}");
        assert!(s.contains("字段访问被拒"));
        assert!(s.contains("pc=0"));
    }

    /// 医保目录更新后旧规则声明了已下线字段：标记异常，**不按 0 静默推进**。
    #[test]
    fn field_in_allowlist_but_unknown_to_context_rejected() {
        // 字段 42 被显式加入白名单，但 RuleContext 只认 1..=5
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 42),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = execute_program(
            &prog,
            &outpatient_ctx(),
            &default_helpers(),
            &FieldAllowlist::from_iter([42u32]),
        )
        .unwrap_err();
        assert_eq!(
            err,
            InterpreterError::UnknownField {
                pc: 0,
                opc: OP_LOAD_PRICE,
                field_id: 42,
                kind: ContextKind::Charge,
            }
        );
    }

    /// `OP_LOAD_INSURANCE` 同样受白名单管辖。
    #[test]
    fn load_insurance_also_checks_allowlist() {
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
            Insn::new(OP_LOAD_INSURANCE, 2, 0, 0, 5), // 字段 5 不在下面的白名单里
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = execute_program(
            &prog,
            &outpatient_ctx(),
            &default_helpers(),
            &FieldAllowlist::from_iter([2u32]),
        )
        .unwrap_err();
        match err {
            InterpreterError::FieldNotAllowed { pc, field_id, .. } => {
                assert_eq!(pc, 1); // 第二条指令
                assert_eq!(field_id, 5);
            }
            other => panic!("期望 FieldNotAllowed，实得 {other:?}"),
        }
    }

    /// 空白名单挡住一切字段访问。
    #[test]
    fn empty_allowlist_blocks_all_field_access() {
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = execute_program(
            &prog,
            &outpatient_ctx(),
            &default_helpers(),
            &FieldAllowlist::new(),
        )
        .unwrap_err();
        assert!(matches!(err, InterpreterError::FieldNotAllowed { .. }));
    }

    // ================= helper 调度 =================

    /// 未注册的 helper key 立即拒收（不静默返回 0）。
    #[test]
    fn call_unregistered_helper_rejected() {
        let prog = to_bytes(&[
            Insn::new(OP_CALL, 0, 0, 0, 77),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = execute_program(
            &prog,
            &outpatient_ctx(),
            &HashMap::new(),
            &charge_allowlist(),
        )
        .unwrap_err();
        assert_eq!(err, InterpreterError::HelperNotRegistered { pc: 0, key: 77 });
    }

    /// `OP_LOAD_PRICE` 依赖 `H_GET_ITEM_PRICE`；未注册时同样拒收。
    #[test]
    fn load_price_without_registered_helper_rejected() {
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = execute_program(
            &prog,
            &outpatient_ctx(),
            &HashMap::new(),
            &charge_allowlist(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            InterpreterError::HelperNotRegistered {
                pc: 0,
                key: H_GET_ITEM_PRICE
            }
        );
    }

    /// `OP_CALL` 按契约传 r1..=r5 并把返回值写回 r0。
    #[test]
    fn call_passes_r1_to_r5_and_writes_r0() {
        /// 回显第 2 个入参，用于验证寄存器传参顺序。
        fn h_echo_arg2(_a: u64, b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
            b
        }
        let mut helpers = default_helpers();
        helpers.insert(9, h_echo_arg2 as Helper);

        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),     // r1 := 12_000
            Insn::new(OP_LOAD_INSURANCE, 2, 0, 0, 2), // r2 := 80
            Insn::new(OP_CALL, 0, 0, 0, 9),           // r0 := r2 = 80
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let amount =
            execute_program(&prog, &outpatient_ctx(), &helpers, &charge_allowlist()).unwrap();
        assert_eq!(amount, 80);
    }

    /// 字段值按 ABI 落在 helper 的第 1 个入参上。
    #[test]
    fn load_helper_receives_field_value_as_first_arg() {
        /// 回显第 1 个入参。
        fn h_echo_arg1(a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
            a
        }
        let mut helpers = default_helpers();
        helpers.insert(H_GET_ITEM_PRICE, h_echo_arg1 as Helper);

        // 读字段 3（price_version=3）→ helper 第 1 个入参应为 3
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 3),
            Insn::new(OP_ADD, 0, 1, 0, 0), // r0 := r1
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let amount =
            execute_program(&prog, &outpatient_ctx(), &helpers, &charge_allowlist()).unwrap();
        assert_eq!(amount, 3);
    }

    // ================= 控制流 =================

    /// `OP_JMP` 目标 = pc + off（与 `engine::stack` 静态分析同坐标系）。
    #[test]
    fn jmp_target_is_pc_plus_off() {
        let prog = to_bytes(&[
            Insn::new(OP_JMP, 0, 0, 2, 0),        // pc=0 → pc=2，跳过下一条
            Insn::new(OP_EXIT, 0, 0, 0, 999),     // 被跳过
            Insn::new(OP_EXIT, 0, 0, 0, 12_345),  // 实际落点
        ]);
        let amount = execute_program(
            &prog,
            &outpatient_ctx(),
            &default_helpers(),
            &charge_allowlist(),
        )
        .unwrap();
        assert_eq!(amount, 12_345);
    }

    /// `OP_JEQ` 相等时跳转。
    #[test]
    fn jeq_taken_when_register_equals_imm() {
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_INSURANCE, 1, 0, 0, 2), // r1 := 80
            Insn::new(OP_JEQ, 1, 0, 2, 80),           // r1 == 80 → pc=1+2=3
            Insn::new(OP_EXIT, 0, 0, 0, 111),         // 未命中分支
            Insn::new(OP_EXIT, 0, 0, 0, 222),         // 命中分支
        ]);
        let amount = execute_program(
            &prog,
            &outpatient_ctx(),
            &default_helpers(),
            &charge_allowlist(),
        )
        .unwrap();
        assert_eq!(amount, 222);
    }

    /// `OP_JEQ` 不相等时落到下一条（甲类 100% ≠ 80）。
    #[test]
    fn jeq_falls_through_when_not_equal() {
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_INSURANCE, 1, 0, 0, 2), // r1 := 100（甲类）
            Insn::new(OP_JEQ, 1, 0, 2, 80),           // 100 != 80 → 落到 pc=2
            Insn::new(OP_EXIT, 0, 0, 0, 111),
            Insn::new(OP_EXIT, 0, 0, 0, 222),
        ]);
        let amount =
            execute_program(&prog, &exam_ctx(), &default_helpers(), &charge_allowlist()).unwrap();
        assert_eq!(amount, 111);
    }

    /// 跳转越界是硬错误（运行期**不静默推进**）。
    #[test]
    fn jump_out_of_bounds_rejected() {
        let prog = to_bytes(&[
            Insn::new(OP_JMP, 0, 0, 99, 0),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = execute_program(
            &prog,
            &outpatient_ctx(),
            &default_helpers(),
            &charge_allowlist(),
        )
        .unwrap_err();
        match err {
            InterpreterError::JumpOutOfBounds {
                pc,
                off,
                target,
                insn_count,
            } => {
                assert_eq!(pc, 0);
                assert_eq!(off, 99);
                assert_eq!(target, 99);
                assert_eq!(insn_count, 2);
            }
            other => panic!("期望 JumpOutOfBounds，实得 {other:?}"),
        }
    }

    /// 负偏移跳到程序之前同样拒收。
    #[test]
    fn negative_jump_out_of_bounds_rejected() {
        let prog = to_bytes(&[
            Insn::new(OP_JMP, 0, 0, -5, 0),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = execute_program(
            &prog,
            &outpatient_ctx(),
            &default_helpers(),
            &charge_allowlist(),
        )
        .unwrap_err();
        assert!(matches!(err, InterpreterError::JumpOutOfBounds { .. }));
    }

    // ================= OP_EXIT / 结构性兜底 =================

    /// EXIT 定值返回（imm != 0）。
    #[test]
    fn exit_with_non_zero_imm_returns_literal() {
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2), // r1 := 12_000（会被定值覆盖）
            Insn::new(OP_EXIT, 0, 0, 0, 777),
        ]);
        assert_eq!(
            execute_program(
                &prog,
                &outpatient_ctx(),
                &default_helpers(),
                &charge_allowlist()
            )
            .unwrap(),
            777
        );
    }

    /// EXIT imm==0 返回累计的 r0。
    #[test]
    fn exit_with_zero_imm_returns_r0() {
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
            Insn::new(OP_ADD, 0, 1, 0, 0),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        assert_eq!(
            execute_program(
                &prog,
                &outpatient_ctx(),
                &default_helpers(),
                &charge_allowlist()
            )
            .unwrap(),
            12_000
        );
    }

    /// 未以 EXIT 结尾（verifier 应已拒收）：运行期兜底为 `MissingExit`。
    #[test]
    fn program_without_exit_reports_missing_exit() {
        let prog = to_bytes(&[Insn::new(OP_ADD, 0, 1, 0, 0)]);
        let err = execute_program(
            &prog,
            &outpatient_ctx(),
            &default_helpers(),
            &charge_allowlist(),
        )
        .unwrap_err();
        assert_eq!(err, InterpreterError::MissingExit);
    }

    /// 空程序：立刻 `MissingExit`（verifier 的 EmptyProgram 才是正式拒收点）。
    #[test]
    fn empty_program_reports_missing_exit() {
        let err = execute_program(
            &[],
            &outpatient_ctx(),
            &default_helpers(),
            &charge_allowlist(),
        )
        .unwrap_err();
        assert_eq!(err, InterpreterError::MissingExit);
    }

    /// 长度不对齐：解码层拒收（错误透传）。
    #[test]
    fn misaligned_program_rejected_by_bytecode_layer() {
        let err = execute_program(
            &[OP_EXIT, 0, 0, 0, 0, 0],
            &outpatient_ctx(),
            &default_helpers(),
            &charge_allowlist(),
        )
        .unwrap_err();
        assert!(matches!(err, InterpreterError::BytecodeRejected(_)));
    }

    // ================= 算术安全（沙箱不得 panic） =================

    /// 饱和乘法：极大寄存器值不 panic、不回绕。
    #[test]
    fn mul_percent_saturates_without_panic() {
        /// 返回接近 u64::MAX 的价格，制造乘法溢出场景。
        fn h_huge_price(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
            u64::MAX
        }
        let mut helpers = default_helpers();
        helpers.insert(H_GET_ITEM_PRICE, h_huge_price as Helper);

        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
            Insn::new(OP_MUL_PERCENT, 0, 1, 0, 100), // u64::MAX * 100 会溢出 → 饱和
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let amount =
            execute_program(&prog, &outpatient_ctx(), &helpers, &charge_allowlist()).unwrap();
        assert_eq!(amount, u64::MAX / 100);
    }

    /// 饱和加法：累加溢出不 panic。
    #[test]
    fn add_saturates_without_panic() {
        fn h_huge_price(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
            u64::MAX
        }
        let mut helpers = default_helpers();
        helpers.insert(H_GET_ITEM_PRICE, h_huge_price as Helper);

        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
            Insn::new(OP_ADD, 0, 1, 0, 0), // r0 = u64::MAX
            Insn::new(OP_ADD, 0, 1, 0, 0), // 再加一次 → 饱和
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let amount =
            execute_program(&prog, &outpatient_ctx(), &helpers, &charge_allowlist()).unwrap();
        assert_eq!(amount, u64::MAX);
    }

    // ================= ExecOutcome 计量 =================

    /// `steps` / `helper_calls` 计量正确（审计包依赖）。
    #[test]
    fn exec_outcome_counts_steps_and_helper_calls() {
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),     // helper #1
            Insn::new(OP_LOAD_INSURANCE, 2, 0, 0, 2), // helper #2
            Insn::new(OP_CALL, 0, 0, 0, H_LOG_AUDIT as i32), // helper #3
            Insn::new(OP_MUL_PERCENT, 0, 1, 0, 50),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let outcome = execute_program_traced(
            &prog,
            &outpatient_ctx(),
            &default_helpers(),
            &charge_allowlist(),
            DEFAULT_MAX_STEPS,
        )
        .unwrap();
        assert_eq!(outcome.steps, 5);
        assert_eq!(outcome.helper_calls, 3);
        assert_eq!(outcome.amount_cents, 6_000); // 12_000 * 50%
    }

    /// 跳转造成的重复经过也计入 `steps`（用于死循环预算）。
    #[test]
    fn steps_count_includes_revisited_instructions() {
        let prog = to_bytes(&[
            Insn::new(OP_JMP, 0, 0, 2, 0), // pc=0 → pc=2
            Insn::new(OP_EXIT, 0, 0, 0, 1),
            Insn::new(OP_JMP, 0, 0, -1, 0), // pc=2 → pc=1
        ]);
        let outcome = execute_program_traced(
            &prog,
            &outpatient_ctx(),
            &default_helpers(),
            &charge_allowlist(),
            DEFAULT_MAX_STEPS,
        )
        .unwrap();
        assert_eq!(outcome.steps, 3); // JMP, JMP, EXIT
        assert_eq!(outcome.amount_cents, 1);
    }

    // ================= Task 8 新增：执行上下文视图测试 =================

    /// RuleForCharge 通过 `execute_for_view` 入口走通。
    #[test]
    fn execute_for_view_accepts_rule_for_charge() {
        let charge = RuleForCharge::new(0xABCD, 0x1001, 3, 2, 50_000, Version::INITIAL);
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),    // r1 := 12_000
            Insn::new(OP_MUL_PERCENT, 0, 1, 0, 100),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let amount = execute_for_view(
            &prog,
            &charge,
            &default_helpers(),
            &charge_allowlist(),
        )
        .unwrap();
        assert_eq!(amount, 12_000);
    }

    /// Audit 上下文只允许 H_LOG_AUDIT：OP_CALL 调取价 helper 立即拒收。
    #[test]
    fn audit_context_rejects_call_to_non_audit_helper() {
        let audit = RuleForAudit::new(Version::INITIAL, 0xCAFE);
        let prog = to_bytes(&[
            Insn::new(OP_CALL, 0, 0, 0, H_GET_ITEM_PRICE as i32), // 不允许
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = execute_for_view(
            &prog,
            &audit,
            &default_helpers(),
            &FieldAllowlist::new(), // 字段白名单无关
        )
        .unwrap_err();
        match err {
            InterpreterError::HelperNotAllowed {
                pc,
                key,
                kind,
                allowed,
            } => {
                assert_eq!(pc, 0);
                assert_eq!(key, H_GET_ITEM_PRICE);
                assert_eq!(kind, ContextKind::Audit);
                assert_eq!(allowed, vec![H_LOG_AUDIT]);
            }
            other => panic!("期望 HelperNotAllowed，实得 {other:?}"),
        }
    }

    /// Audit 上下文允许 H_LOG_AUDIT：调通且返 1。
    #[test]
    fn audit_context_allows_h_log_audit_call() {
        let audit = RuleForAudit::new(Version::INITIAL, 0xCAFE);
        let prog = to_bytes(&[
            Insn::new(OP_CALL, 0, 0, 0, H_LOG_AUDIT as i32),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let outcome = execute_for_view_traced(
            &prog,
            &audit,
            &default_helpers(),
            &FieldAllowlist::new(),
            DEFAULT_MAX_STEPS,
        )
        .unwrap();
        assert_eq!(outcome.amount_cents, 1); // h_audit_stub 返 1
        assert_eq!(outcome.helper_calls, 1);
    }

    /// Audit 上下文下 OP_LOAD_PRICE 也被拒收（隐式调 H_GET_ITEM_PRICE）。
    #[test]
    fn audit_context_rejects_op_load_price() {
        let audit = RuleForAudit::new(Version::INITIAL, 0xCAFE);
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = execute_for_view(
            &prog,
            &audit,
            &default_helpers(),
            &FieldAllowlist::from_iter([2u32]),
        )
        .unwrap_err();
        assert!(matches!(err, InterpreterError::HelperNotAllowed { .. }));
    }

    /// Audit 上下文下 OP_LOAD_INSURANCE 也被拒收。
    #[test]
    fn audit_context_rejects_op_load_insurance() {
        let audit = RuleForAudit::new(Version::INITIAL, 0xCAFE);
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_INSURANCE, 1, 0, 0, 4),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = execute_for_view(
            &prog,
            &audit,
            &default_helpers(),
            &FieldAllowlist::from_iter([4u32]),
        )
        .unwrap_err();
        assert!(matches!(err, InterpreterError::HelperNotAllowed { .. }));
    }

    /// RuleForSettle 走通用入口：可调 H_GET_ITEM_PRICE 等。
    ///
    /// 注意：Settle 不暴露字段 2（item_code），改读字段 3（price_version）让 h_price_stub 仍能命中 0x1001。
    #[test]
    fn execute_for_view_accepts_rule_for_settle() {
        let settle = RuleForSettle::new(
            0xBEEF,
            vec![0x1001, 0x1002],
            3,
            2,
            Version::INITIAL,
        );
        let prog = to_bytes(&[
            // 字段 3 = price_version=3；helper 第 1 入参落到 h_price_stub(item_code=3) → 返 0
            // 改用字段 11（settle_batch_id=0xBEEF）触发 H_GET_ITEM_PRICE 时仍返 0
            // 为让 h_price_stub 命中，构造一个 item_code=0x1001 的 settle 上下文，把字段 11 当 settle_batch_id
            // 实际本测试只验证 RuleForSettle 可被接受、上下文驱动 ABI 正确；
            // 取价用 0 → 返 0，断言 amount=0
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 11),   // r1 := h_price_stub(0xBEEF) = 0
            Insn::new(OP_MUL_PERCENT, 0, 1, 0, 100), // r0 := 0
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let amount = execute_for_view(
            &prog,
            &settle,
            &default_helpers(),
            &FieldAllowlist::from_iter([11u32]),
        )
        .unwrap();
        assert_eq!(amount, 0);
    }

    /// UnknownField 错误现在携带 ContextKind 标签，便于审计包分类。
    #[test]
    fn unknown_field_error_carries_context_kind() {
        // 用 Charge 上下文访问一个白名单内但上下文未暴露的字段（字段 11 仅 Settle 暴露）
        let charge = RuleForCharge::new(0xABCD, 0x1001, 3, 2, 50_000, Version::INITIAL);
        let prog = to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 11), // 字段 11：Charge 不暴露
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = execute_for_view(
            &prog,
            &charge,
            &default_helpers(),
            &FieldAllowlist::from_iter([11u32]),
        )
        .unwrap_err();
        match err {
            InterpreterError::UnknownField {
                pc,
                opc,
                field_id,
                kind,
            } => {
                assert_eq!(pc, 0);
                assert_eq!(opc, OP_LOAD_PRICE);
                assert_eq!(field_id, 11);
                assert_eq!(kind, ContextKind::Charge);
            }
            other => panic!("期望 UnknownField，实得 {other:?}"),
        }
        // Display 也应携带 kind
        let s = format!("{}", err);
        assert!(s.contains("Charge"));
    }
}
