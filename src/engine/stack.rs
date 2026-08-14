//! 栈深度校验器：递归 CALL 深度 + 指令计数 + 死循环检测。
//!
//! 改自 `github_ref/rbpf/src/stack.rs::StackVerifier::stack_validate` 的总体思路，但做了
//! 面向 HIS 业务动作的简化与扩展：
//!
//! - **简化**：HIS 业务动作无 multi-local-function 概念，去掉 `StackUsageCalculator` 回调；
//!   `StackUsage` 简化为 `{ insn_count, max_call_depth }` 两字段。
//! - **扩展**：源产品只"计算栈使用量"，本实现还做 (**a**) `MAX_CALL_DEPTH=8` 递归深度拒收、
//!   (**b**) 跳转指令（OP_JMP / OP_JEQ）形成的死循环检测。
//! - **保留**：栈帧 `StackFrame { return_address, stack_usage, saved_registers }` 字段语义
//!   接近源产品；保留 `StackVerifier::new` 入口形态。
//!
//! ## 与 `engine::verifier` 的分工
//!
//! - `verifier` 负责"装载前"硬性校验（长度对齐 / EXIT 收尾 / 字段白名单 / 立即数语义）；
//! - `stack` 负责"控制流"校验（递归调用深度 / 死循环 / 指令数上限冗余双检）。
//!
//! 两者独立可调用，融合时由 `verify_with_allowlist` 与 `stack_validate` 串联执行。

use std::collections::HashSet;

use thiserror::Error;

use crate::bytecode::{self, BytecodeError, Insn, INSN_SIZE, OP_CALL, OP_EXIT, OP_JEQ, OP_JMP, PROG_MAX_INSNS};

/// 递归调用栈深度上限（防链式 / 递归调用过深）。
///
/// 改自源产品：`github_ref/rbpf/src/ebpf.rs` 未硬编码调用深度上限，本实现显式声明 8 帧上限，
/// 与 `.env.example` 的 `MAX_CALL_DEPTH=8` 对齐。物价员 / 财务上传的价表规则调用链超过
/// 8 层即视为异常，防止恶意 / 低效字节码堆栈爆炸。
pub const MAX_CALL_DEPTH: usize = 8;

/// 栈深校验错误。所有变体都携带**具体拒收位置**（程序级或指令 pc），便于审计包按指令位置定位。
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StackError {
    /// 字节码层（解码阶段）拒绝：未知 opcode / 立即数越界 / 长度不对齐。
    #[error("字节码层拒收：{0}")]
    BytecodeRejected(#[from] BytecodeError),

    /// 指令条数超过 `PROG_MAX_INSNS` 上限（冗余双检；verifier.rs::check_prog_len 已检）。
    #[error("指令条数超限：{actual} 条（上限 {max} 条 = {max_bytes} 字节）")]
    TooManyInstructions {
        actual: usize,
        max: usize,
        max_bytes: usize,
    },

    /// 递归调用栈深度超限。
    #[error("递归调用栈深度超限：pc={at_pc} 处当前深度={actual}（上限 {MAX_CALL_DEPTH} 帧）")]
    CallDepthExceeded { actual: usize, at_pc: usize },

    /// 检测到死循环：OP_JMP / OP_JEQ 跳到先前已访问位置（同一 pc + 同一 depth）。
    #[error("检测到死循环：pc={from_pc} 跳到 pc={to_pc}（之前已访问）")]
    InfiniteLoop { from_pc: usize, to_pc: usize },
}

/// 栈帧（简化版 HIS 业务动作栈）。
///
/// 源产品 `StackFrame { return_address / saved_registers / stack_usage }` 字段语义沿用；
/// HIS 业务动作寄存器集合为 r0..=r5 + r10 帧指针，saved_registers 保留 4 槽位足矣
/// （用于 helper return 时恢复 r1..=r4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackFrame {
    /// 返回地址（OP_CALL 后的下一条指令位置）。
    pub return_address: usize,
    /// 已保存的寄存器快照（helper return 时恢复）。
    pub saved_registers: [u64; 4],
    /// 当前栈帧占用深度（用于 StackUsage 计量）。
    pub stack_usage: usize,
}

impl StackFrame {
    /// 构造一个空栈帧（return_address=0，stack_usage=0）。
    pub const fn new() -> Self {
        Self {
            return_address: 0,
            saved_registers: [0; 4],
            stack_usage: 0,
        }
    }

    /// 构造一个带返回地址的栈帧（stack_usage=1）。
    pub const fn with_return_address(return_address: usize) -> Self {
        Self {
            return_address,
            saved_registers: [0; 4],
            stack_usage: 1,
        }
    }

    /// 保存待恢复的寄存器（截断到 4 槽位，超出部分忽略）。
    pub fn save_registers(&mut self, regs: &[u64]) {
        let len = regs.len().min(self.saved_registers.len());
        self.saved_registers[..len].copy_from_slice(&regs[..len]);
    }

    /// 取出已保存的寄存器。
    pub fn get_registers(&self) -> [u64; 4] {
        self.saved_registers
    }
}

impl Default for StackFrame {
    fn default() -> Self {
        Self::new()
    }
}

/// 栈使用情况（统计结果）。
///
/// 源产品 `StackUsage(HashMap<usize, StackUsageType>)` 用于多 local function 场景；
/// 本实现简化：`max_call_depth` 记录沿任何路径走到的最大调用深度（用于审计包导出）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StackUsage {
    /// 程序总指令条数（与 `bytes_to_insns` 结果一致）。
    pub insn_count: usize,
    /// 沿任何路径走到的最大调用深度（含 OP_CALL 自身）。
    pub max_call_depth: usize,
}

impl StackUsage {
    /// 程序为空（0 条指令）。
    pub fn is_empty(&self) -> bool {
        self.insn_count == 0
    }
}

/// 栈深 + 循环检测校验器。
///
/// 源产品 `StackVerifier { calculator, data }` 接受 `StackUsageCalculator` 回调；
/// 本实现去除该回调，校验规则内置在 `stack_validate` 内（MAX_CALL_DEPTH 与循环检测）。
#[derive(Debug, Clone, Copy)]
pub struct StackVerifier {
    max_call_depth: usize,
    max_insns: usize,
}

impl StackVerifier {
    /// 构造一个默认校验器（`MAX_CALL_DEPTH` 8 帧、`PROG_MAX_INSNS` 1_000_000 条）。
    pub fn new() -> Self {
        Self {
            max_call_depth: MAX_CALL_DEPTH,
            max_insns: PROG_MAX_INSNS,
        }
    }

    /// 自定义最大调用深度（用于测试 / 高级配置）。
    pub fn with_max_call_depth(mut self, depth: usize) -> Self {
        self.max_call_depth = depth;
        self
    }

    /// 自定义最大指令数（用于测试 / 高级配置）。
    pub fn with_max_insns(mut self, n: usize) -> Self {
        self.max_insns = n;
        self
    }

    /// 当前最大调用深度上限。
    pub fn max_call_depth(&self) -> usize {
        self.max_call_depth
    }

    /// 当前最大指令数上限。
    pub fn max_insns(&self) -> usize {
        self.max_insns
    }

    /// 校验程序的栈深与循环。
    ///
    /// 流水线：
    /// 1. **字节长度预检**：避免解码 8MB 巨程序后再判超限。
    /// 2. **解码**：调 [`bytecode::bytes_to_insns`]，捕获未知 opcode / 立即数越界 / 长度不对齐。
    /// 3. **指令计数**：冗余双检（`verifier.rs::check_prog_len` 已检）。
    /// 4. **DFS 路径遍历**：模拟 OP_JMP / OP_JEQ / OP_CALL 控制流，途中：
    ///    - 同一 `(pc, depth)` 重复访问 → `InfiniteLoop`
    ///    - 任意路径上 `depth > max_call_depth` → `CallDepthExceeded`
    ///    - 越界 pc 视为终止（应由 verifier 拒收，这里不重复报警）
    pub fn stack_validate(&self, prog: &[u8]) -> Result<StackUsage, StackError> {
        // 步骤 1：字节长度预检（避免解码 8MB 巨程序）
        let max_bytes = self.max_insns * INSN_SIZE;
        if prog.len() > max_bytes {
            return Err(StackError::TooManyInstructions {
                actual: prog.len() / INSN_SIZE,
                max: self.max_insns,
                max_bytes,
            });
        }

        // 步骤 2：解码全部指令
        let insns = bytecode::bytes_to_insns(prog)?;

        // 步骤 3：指令计数（冗余双检）
        let insn_count = insns.len();
        if insn_count > self.max_insns {
            return Err(StackError::TooManyInstructions {
                actual: insn_count,
                max: self.max_insns,
                max_bytes,
            });
        }

        // 步骤 4：DFS 路径遍历（栈深 + 循环）
        let mut visited: HashSet<(usize, usize)> = HashSet::new();
        let mut max_depth_seen: usize = 0;
        walk(
            0,
            0,
            &insns,
            self.max_call_depth,
            &mut visited,
            &mut max_depth_seen,
        )?;

        Ok(StackUsage {
            insn_count,
            max_call_depth: max_depth_seen,
        })
    }
}

impl Default for StackVerifier {
    fn default() -> Self {
        Self::new()
    }
}

/// 栈深 + 循环检测（按默认 `StackVerifier` 配置）。
///
/// 简洁封装：新代码路径可直接 `stack_validate(prog)`；需要自定义上限时使用 `StackVerifier`。
pub fn stack_validate(prog: &[u8]) -> Result<StackUsage, StackError> {
    StackVerifier::new().stack_validate(prog)
}

/// 在程序 pc 处沿所有可能路径 DFS（深度优先遍历）。
///
/// 改自源 `StackVerifier::stack_validate` 的"逐 local function 计算"的思路，平移为
/// "从 pc=0 出发对完整程序做带深度计数的 DFS"。
///
/// ## 算法要点
///
/// - 同一 `(pc, depth)` 重复访问 → `InfiniteLoop`（覆盖 JA +0 自跳、JEQ 条件跳自身）。
/// - `OP_CALL` 深度 +1；调完 helper 后回到 pc+1（depth 设为新深度，使后续 CALL 继续累加）。
/// - `OP_JMP` 无条件跳到 `pc + off`（off 为 i16 偏移；0/负值/超大值都可能形成死循环）。
/// - `OP_JEQ` 条件跳转：两个分支（taken / fall-through）都要走。
/// - `OP_EXIT` 终止当前路径。
/// - 越界 pc 视为终止（应由 verifier 拒收，这里不重复报警）。
fn walk(
    pc: usize,
    current_depth: usize,
    insns: &[Insn],
    max_call_depth: usize,
    visited: &mut HashSet<(usize, usize)>,
    max_depth_seen: &mut usize,
) -> Result<(), StackError> {
    if pc >= insns.len() {
        return Ok(()); // 越界视为终止（应由 verifier 拒收）
    }

    // 记录当前深度（在插入 visited 之前，确保 depth 0 也被记录）
    if current_depth > *max_depth_seen {
        *max_depth_seen = current_depth;
    }

    // 循环检测：同一 (pc, depth) 已被访问
    if !visited.insert((pc, current_depth)) {
        return Err(StackError::InfiniteLoop {
            from_pc: pc,
            to_pc: pc,
        });
    }

    let insn = &insns[pc];
    match insn.opc {
        OP_EXIT => Ok(()),
        OP_JMP => {
            // 无条件跳到 pc + off（off 为 i16 偏移）
            let next_pc_signed = pc as isize + insn.off as isize;
            if next_pc_signed < 0 || next_pc_signed as usize >= insns.len() {
                return Ok(()); // 跳到程序外（verifier 拒收范围内）
            }
            walk(
                next_pc_signed as usize,
                current_depth,
                insns,
                max_call_depth,
                visited,
                max_depth_seen,
            )
        }
        OP_JEQ => {
            // 条件跳：taken 与 fall-through 两个分支都要走
            let next_pc_signed = pc as isize + insn.off as isize;
            if next_pc_signed >= 0 && (next_pc_signed as usize) < insns.len() {
                walk(
                    next_pc_signed as usize,
                    current_depth,
                    insns,
                    max_call_depth,
                    visited,
                    max_depth_seen,
                )?;
            }
            if pc + 1 < insns.len() {
                walk(
                    pc + 1,
                    current_depth,
                    insns,
                    max_call_depth,
                    visited,
                    max_depth_seen,
                )?;
            }
            Ok(())
        }
        OP_CALL => {
            // 递归：深度 +1
            let new_depth = current_depth + 1;
            if new_depth > max_call_depth {
                return Err(StackError::CallDepthExceeded {
                    actual: new_depth,
                    at_pc: pc,
                });
            }
            if pc + 1 < insns.len() {
                walk(
                    pc + 1,
                    new_depth,
                    insns,
                    max_call_depth,
                    visited,
                    max_depth_seen,
                )
            } else {
                Ok(())
            }
        }
        _ => {
            // 其他指令（OP_LOAD_PRICE / OP_LOAD_INSURANCE / OP_MUL_PERCENT / OP_ADD / OP_LIMIT）：下条
            if pc + 1 < insns.len() {
                walk(
                    pc + 1,
                    current_depth,
                    insns,
                    max_call_depth,
                    visited,
                    max_depth_seen,
                )
            } else {
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytecode::{Insn, OP_ADD, OP_CALL, OP_EXIT, OP_JMP, OP_LOAD_INSURANCE, OP_LOAD_PRICE, OP_MUL_PERCENT};

    /// 构造一个合法收费程序（5 条指令 + EXIT）。
    fn charge_program_bytes() -> Vec<u8> {
        let insns = [
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
            Insn::new(OP_MUL_PERCENT, 0, 1, 0, 80),
            Insn::new(OP_ADD, 0, 1, 0, 0),
            Insn::new(crate::bytecode::OP_LIMIT, 0, 0, 0, 50_000),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ];
        insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect()
    }

    /// 把一组 `Insn` 序列化为字节码。
    fn insns_to_bytes(insns: &[Insn]) -> Vec<u8> {
        insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect()
    }

    // ---------------- 默认配置 / 构造 ----------------

    #[test]
    fn stack_verifier_default_matches_new() {
        let v = StackVerifier::default();
        assert_eq!(v.max_call_depth(), MAX_CALL_DEPTH);
        assert_eq!(v.max_insns(), PROG_MAX_INSNS);
    }

    #[test]
    fn stack_verifier_with_builder_overrides() {
        let v = StackVerifier::new()
            .with_max_call_depth(3)
            .with_max_insns(100);
        assert_eq!(v.max_call_depth(), 3);
        assert_eq!(v.max_insns(), 100);
    }

    // ---------------- happy path ----------------

    #[test]
    fn stack_validate_empty_program_ok() {
        let result = StackVerifier::new().stack_validate(&[]).unwrap();
        assert_eq!(result.insn_count, 0);
        assert_eq!(result.max_call_depth, 0);
        assert!(result.is_empty());
    }

    #[test]
    fn stack_validate_single_exit_ok() {
        let prog = insns_to_bytes(&[Insn::new(OP_EXIT, 0, 0, 0, 0)]);
        let result = StackVerifier::new().stack_validate(&prog).unwrap();
        assert_eq!(result.insn_count, 1);
        assert_eq!(result.max_call_depth, 0);
    }

    #[test]
    fn stack_validate_simple_charge_program_ok() {
        let prog = charge_program_bytes();
        let result = StackVerifier::new().stack_validate(&prog).unwrap();
        assert_eq!(result.insn_count, 5);
        assert_eq!(result.max_call_depth, 0);
    }

    #[test]
    fn stack_validate_jmp_forward_does_not_loop() {
        // pc=0 OP_JMP(off=2) → pc=2；pc=1 跳过；pc=2 EXIT
        let prog = insns_to_bytes(&[
            Insn::new(OP_JMP, 0, 0, 2, 0),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let result = StackVerifier::new().stack_validate(&prog).unwrap();
        assert_eq!(result.insn_count, 3);
        assert_eq!(result.max_call_depth, 0);
    }

    #[test]
    fn stack_validate_jeq_both_branches_explored() {
        // pc=0 OP_JEQ(off=2) → jump to pc=2; fall-through to pc=1 — both EXIT
        let prog = insns_to_bytes(&[
            Insn::new(OP_JEQ, 0, 0, 2, 0),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let result = StackVerifier::new().stack_validate(&prog).unwrap();
        assert_eq!(result.insn_count, 3);
        assert_eq!(result.max_call_depth, 0);
    }

    #[test]
    fn stack_validate_accepts_8_call_depth_boundary() {
        // 8 sequential CALL + EXIT (depth 8 = MAX_CALL_DEPTH boundary)
        let mut insns: Vec<Insn> = (0..8).map(|_| Insn::new(OP_CALL, 0, 0, 0, 4)).collect();
        insns.push(Insn::new(OP_EXIT, 0, 0, 0, 0));
        let prog = insns_to_bytes(&insns);
        let result = StackVerifier::new().stack_validate(&prog).unwrap();
        assert_eq!(result.insn_count, 9);
        assert_eq!(result.max_call_depth, 8);
    }

    #[test]
    fn stack_validate_one_call_depth_ok() {
        // 1 CALL + EXIT → max_depth=1
        let prog = insns_to_bytes(&[
            Insn::new(OP_CALL, 0, 0, 0, 1),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let result = StackVerifier::new().stack_validate(&prog).unwrap();
        assert_eq!(result.insn_count, 2);
        assert_eq!(result.max_call_depth, 1);
    }

    // ---------------- 拒收用例（task 5 要求 3+） ----------------

    #[test]
    fn stack_validate_rejects_9_call_depth_overflow() {
        // 9 sequential CALL + EXIT (depth 9 > MAX_CALL_DEPTH=8)
        let mut insns: Vec<Insn> = (0..9).map(|_| Insn::new(OP_CALL, 0, 0, 0, 4)).collect();
        insns.push(Insn::new(OP_EXIT, 0, 0, 0, 0));
        let prog = insns_to_bytes(&insns);
        let err = StackVerifier::new().stack_validate(&prog).unwrap_err();
        match err {
            StackError::CallDepthExceeded { actual, at_pc } => {
                assert_eq!(actual, 9);
                assert_eq!(at_pc, 8);
            }
            other => panic!("期望 CallDepthExceeded，实得 {other:?}"),
        }
    }

    #[test]
    fn stack_validate_rejects_self_loop_ja_plus_0() {
        // 单条 OP_JMP(off=0) at pc=0 → pc=0（自跳）
        let prog = insns_to_bytes(&[Insn::new(OP_JMP, 0, 0, 0, 0)]);
        let err = StackVerifier::new().stack_validate(&prog).unwrap_err();
        match err {
            StackError::InfiniteLoop { from_pc, to_pc } => {
                assert_eq!(from_pc, 0);
                assert_eq!(to_pc, 0);
            }
            other => panic!("期望 InfiniteLoop，实得 {other:?}"),
        }
    }

    #[test]
    fn stack_validate_rejects_jeq_self_loop() {
        // pc=0 OP_JEQ(off=0) → pc=0（条件跳自身）
        let prog = insns_to_bytes(&[
            Insn::new(OP_JEQ, 0, 0, 0, 0),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let err = StackVerifier::new().stack_validate(&prog).unwrap_err();
        match err {
            StackError::InfiniteLoop { from_pc, to_pc } => {
                assert_eq!(from_pc, 0);
                assert_eq!(to_pc, 0);
            }
            other => panic!("期望 InfiniteLoop，实得 {other:?}"),
        }
    }

    #[test]
    fn stack_validate_rejects_too_many_instructions_via_max_insns() {
        // 4 insns + EXIT，超过 max_insns=3 限制（边界 + 1）
        let prog = insns_to_bytes(&[
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
            Insn::new(OP_ADD, 0, 1, 0, 0),
            Insn::new(OP_ADD, 0, 1, 0, 0),
            Insn::new(OP_LOAD_INSURANCE, 2, 0, 0, 2),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let v = StackVerifier::new().with_max_insns(3);
        let err = v.stack_validate(&prog).unwrap_err();
        match err {
            StackError::TooManyInstructions {
                actual,
                max,
                max_bytes,
            } => {
                assert_eq!(actual, 5);
                assert_eq!(max, 3);
                assert_eq!(max_bytes, 3 * INSN_SIZE);
            }
            other => panic!("期望 TooManyInstructions，实得 {other:?}"),
        }
    }

    #[test]
    fn stack_validate_rejects_oversized_bytes_without_decoding() {
        // 字节长度 > max_bytes 直接拒收（避免解码 8MB 巨程序）
        let huge = vec![0u8; 8_000_008]; // 1_000_001 insns + 8 字节
        let err = StackVerifier::new().stack_validate(&huge).unwrap_err();
        match err {
            StackError::TooManyInstructions {
                actual,
                max,
                max_bytes,
            } => {
                assert_eq!(actual, 1_000_001);
                assert_eq!(max, PROG_MAX_INSNS);
                assert_eq!(max_bytes, 8_000_000);
            }
            other => panic!("期望 TooManyInstructions，实得 {other:?}"),
        }
    }

    #[test]
    fn stack_validate_bytecode_layer_error_propagates() {
        // 长度不对齐 → 字节码层拒收（包装在 BytecodeRejected）
        let bad = [OP_EXIT, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8];
        let err = StackVerifier::new().stack_validate(&bad).unwrap_err();
        match err {
            StackError::BytecodeRejected(_) => {}
            other => panic!("期望 BytecodeRejected，实得 {other:?}"),
        }
    }

    #[test]
    fn stack_validate_rejects_jmp_out_of_program_bounds_silently_returns_ok() {
        // pc=0 OP_JMP(off=99) → pc=99（超出程序边界）
        // 越界视为终止（不报错；应由 verifier 拒收，这里不重复报警）。
        let prog = insns_to_bytes(&[
            Insn::new(OP_JMP, 0, 0, 99, 0),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]);
        let result = StackVerifier::new().stack_validate(&prog).unwrap();
        assert_eq!(result.insn_count, 2);
        assert_eq!(result.max_call_depth, 0);
    }

    #[test]
    fn stack_validate_rejects_negative_jmp_silently_returns_ok() {
        // pc=1 OP_JMP(off=-100) → pc=-99（负值越界）
        let prog = insns_to_bytes(&[
            Insn::new(OP_EXIT, 0, 0, 0, 0),
            Insn::new(OP_JMP, 0, 0, -100, 0),
        ]);
        let result = StackVerifier::new().stack_validate(&prog).unwrap();
        assert_eq!(result.insn_count, 2);
        assert_eq!(result.max_call_depth, 0);
    }

    // ---------------- 错误信息中文可读 ----------------

    #[test]
    fn stack_error_display_contains_chinese() {
        let err = StackError::CallDepthExceeded {
            actual: 9,
            at_pc: 8,
        };
        let s = format!("{err}");
        assert!(s.contains("深度"));
        assert!(s.contains("9"));
        assert!(s.contains("8"));

        let err = StackError::InfiniteLoop {
            from_pc: 0,
            to_pc: 0,
        };
        let s = format!("{err}");
        assert!(s.contains("死循环"));
        assert!(s.contains("0"));

        let err = StackError::TooManyInstructions {
            actual: 1_000_001,
            max: PROG_MAX_INSNS,
            max_bytes: 8_000_000,
        };
        let s = format!("{err}");
        assert!(s.contains("超限"));
        assert!(s.contains("1000001"));
        assert!(s.contains("8000000"));
    }

    // ---------------- StackFrame 单元测试 ----------------

    #[test]
    fn stack_frame_new_is_zeroed() {
        let f = StackFrame::new();
        assert_eq!(f.return_address, 0);
        assert_eq!(f.stack_usage, 0);
        assert_eq!(f.get_registers(), [0, 0, 0, 0]);
    }

    #[test]
    fn stack_frame_with_return_address() {
        let f = StackFrame::with_return_address(42);
        assert_eq!(f.return_address, 42);
        assert_eq!(f.stack_usage, 1);
    }

    #[test]
    fn stack_frame_save_and_get_registers() {
        let mut frame = StackFrame::with_return_address(7);
        frame.save_registers(&[10, 20, 30, 40]);
        let got = frame.get_registers();
        assert_eq!(got, [10, 20, 30, 40]);
        assert_eq!(frame.return_address, 7);
        assert_eq!(frame.stack_usage, 1);
    }

    #[test]
    fn stack_frame_save_registers_truncates_overflow() {
        let mut frame = StackFrame::new();
        frame.save_registers(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let got = frame.get_registers();
        assert_eq!(got, [1, 2, 3, 4]);
    }

    #[test]
    fn stack_frame_default_matches_new() {
        let a = StackFrame::default();
        let b = StackFrame::new();
        assert_eq!(a, b);
    }

    // ---------------- StackUsage 单元测试 ----------------

    #[test]
    fn stack_usage_is_empty_for_zero_program() {
        let u = StackUsage::default();
        assert!(u.is_empty());
        assert_eq!(u.insn_count, 0);
        assert_eq!(u.max_call_depth, 0);
    }

    #[test]
    fn stack_usage_is_not_empty_for_non_zero_program() {
        let u = StackUsage {
            insn_count: 5,
            max_call_depth: 0,
        };
        assert!(!u.is_empty());
    }
}
