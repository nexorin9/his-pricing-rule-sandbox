//! 字节码装载前校验器（verifier）。
//!
//! 改自 `github_ref/rbpf/src/verifier.rs::check` 的安全校验思路，但只保留 HIS 业务动作
//! 子集（不沿用 eBPF 7 类位布局），同时把"内存访问合法性"改写为"字段白名单访问合法性"。
//!
//! ## 校验流水线（`verify_with_allowlist`）
//!
//! 1. **结构性校验** [`check_prog_len`]：长度对齐 / 长度非空 / 长度不超 `PROG_MAX_INSNS` /
//!    最后一条指令 opc 为 `OP_EXIT`。
//! 2. **字节码层校验**：调 [`bytecode::bytes_to_insns`] 解码全部指令；解码层捕获
//!    未知 opcode 与 `OP_MUL_PERCENT` / `OP_LIMIT` 的立即数越界。
//! 3. **verifier 层立即数校验** [`check_imm_endian`]：与解码层冗余双检，立即返回带 insn_index 的
//!    `ImmOutOfRange` 错误，便于审计包按指令位置定位。
//! 4. **字段白名单校验**：对 `OP_LOAD_PRICE` / `OP_LOAD_INSURANCE` 的 imm（字段 ID）调
//!    [`FieldAllowlist::check_field_access`]；白名单外立即拒收并返回字段 ID + 已声明白名单 +
//!    可读建议。
//!
//! ## 与源仓库的差异
//!
//! - **不**做寄存器类型推断 / DAG 校验（参考 `src/lib.rs::register_allowed_memory` 的
//!   "allowed memory 区域"思路平移为 "字段白名单"）。
//! - **不**做跳转目标详细校验（参考 `src/verifier.rs::check_jmp_offset` 的逻辑留给后续 task 5
//!   的 `StackVerifier`，避免本 task 与 task 5 重叠）。
//! - **不**做寄存器读写冲突校验（HIS 业务动作寄存器集为 r0..=r5 / r10 帧指针保留）。
//! - **不**复制源产品 GPL 协议；本实现为独立产物，参照机制而非代码。

use thiserror::Error;

use crate::bytecode::{
    self, BytecodeError, Insn, INSN_SIZE, OP_EXIT, OP_LIMIT, OP_LOAD_INSURANCE, OP_LOAD_PRICE,
    OP_MUL_PERCENT, PROG_MAX_INSNS,
};
pub use crate::engine::field_allowlist::{FieldAllowlist, FieldAllowlistError};

/// verifier 错误。所有变体都携带**具体拒收位置**（程序级错误携带字段；指令级错误携带
/// `insn_index`），便于审计包直接落到字节码具体哪一条。
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerifierError {
    /// 字节码长度为 0（无程序）。
    #[error("字节码长度为 0（无程序），请先装载规则再校验")]
    EmptyProgram,

    /// 字节码长度不是 `INSN_SIZE` 的整数倍。
    #[error("字节码长度未对齐：{actual} 字节（期望 {INSN_SIZE} 倍数）")]
    LengthNotAligned { actual: usize },

    /// 指令条数超过 `PROG_MAX_INSNS` 上限（防止恶意 / 低效字节码耗尽内存）。
    #[error("指令条数超限：{actual} 条（上限 {PROG_MAX_INSNS} 条 = {max_bytes} 字节）")]
    TooManyInstructions { actual: usize, max_bytes: usize },

    /// 最后一条指令 opc 不是 `OP_EXIT`。程序未以 EXIT 结尾视为非法。
    #[error("程序未以 OP_EXIT 结尾：最后一条指令 opc=0x{last_opc:02x}")]
    MissingExit { last_opc: u8 },

    /// 字节码层（解码阶段）拒绝：未知 opcode / 立即数越界 / 长度不对齐。
    #[error("insn #{insn_index}（opc=0x{opc:02x}）：字节码层拒收 — {reason}")]
    BytecodeRejected {
        insn_index: usize,
        opc: u8,
        reason: String,
    },

    /// verifier 层立即数校验（与解码层冗余双检，便于定位 insn_index）。
    #[error("insn #{insn_index}（{opc_name}）：imm={actual} 越界（期望 {expected}）")]
    ImmOutOfRange {
        insn_index: usize,
        opc_name: &'static str,
        actual: i32,
        expected: &'static str,
    },

    /// 字段白名单拒绝：规则尝试访问白名单外的字段 ID。
    #[error(
        "insn #{insn_index}（opc=0x{opc:02x}）：字段访问被拒 — 字段 ID {field_id} 不在白名单（已声明：{allowed:?}）。{hint}"
    )]
    FieldNotAllowed {
        insn_index: usize,
        opc: u8,
        field_id: u32,
        allowed: Vec<u32>,
        hint: String,
    },
}

impl VerifierError {
    /// 把字节码层错误归一化为 verifier 错误。未知 opcode 携带真实 opc；其他错误用 0 占位。
    fn from_bytecode(err: BytecodeError) -> Self {
        let (opc, reason) = match &err {
            BytecodeError::UnknownOpcode { opc } => (*opc, format!("未知 opcode 0x{opc:02x}")),
            BytecodeError::MulPercentOutOfRange { actual } => (
                OP_MUL_PERCENT,
                format!("OP_MUL_PERCENT imm={actual} 越界（期望 1..=100）"),
            ),
            BytecodeError::LimitOutOfRange { actual } => (
                OP_LIMIT,
                format!("OP_LIMIT imm={actual} 越界（期望 1..=1_000_000）"),
            ),
        };
        Self::BytecodeRejected {
            insn_index: 0,
            opc,
            reason,
        }
    }
}

/// 字段白名单：声明本规则允许访问的 `RuleContext` 字段 ID 集合。
///
/// 类型与方法的权威定义见 [`crate::engine::field_allowlist`]；本模块通过 `pub use`
/// 重新导出，保持既有引用路径向后兼容。
///
/// 字段 ID 映射见 `crate::context::RuleContext::field_by_id`：
///
/// | field_id | 含义                |
/// |----------|---------------------|
/// | 1        | visit_id            |
/// | 2        | item_code           |
/// | 3        | price_version       |
/// | 4        | insurance_category  |
/// | 5        | prepayment          |

/// 结构性校验：长度对齐 / 非空 / 不超限 / 末尾 OP_EXIT。
///
/// 改自 `github_ref/rbpf/src/verifier.rs::check_prog_len`：去掉了"LD_DW 后跟 0 占位"等
/// eBPF 专属语义，只保留"HIS 业务动作程序必须以 EXIT 结尾、长度对齐、不超限"三条硬约束。
pub fn check_prog_len(prog: &[u8]) -> Result<(), VerifierError> {
    if prog.is_empty() {
        return Err(VerifierError::EmptyProgram);
    }
    if !prog.len().is_multiple_of(INSN_SIZE) {
        return Err(VerifierError::LengthNotAligned {
            actual: prog.len(),
        });
    }
    let insn_count = prog.len() / INSN_SIZE;
    if insn_count > PROG_MAX_INSNS {
        let max_bytes = PROG_MAX_INSNS * INSN_SIZE;
        return Err(VerifierError::TooManyInstructions {
            actual: insn_count,
            max_bytes,
        });
    }
    // 最后一条指令 opc 必须为 OP_EXIT；这里只看字节，不解码（避免解码层错误把 EXIT 拒掉）。
    let last_opc = prog[prog.len() - INSN_SIZE];
    if last_opc != OP_EXIT {
        return Err(VerifierError::MissingExit { last_opc });
    }
    Ok(())
}

/// 立即数语义范围校验（verifier 层冗余双检）。
///
/// 改自 `github_ref/rbpf/src/verifier.rs::check_imm_endian`：原实现只校验 LE/BE 立即数
/// ∈ {16, 32, 64}，本实现覆盖 HIS 业务动作的语义边界：
/// - `OP_MUL_PERCENT`：`imm ∈ [1, 100]`（百分比 0 或 >100 无意义）
/// - `OP_LIMIT`：`imm ∈ [1, 1_000_000]`（限价 0 / 负数 / 超 100 万分无意义）
///
/// 与 `bytecode::Insn::from_bytes` 的立即数校验等价但带 `insn_index`，便于审计包按指令位置定位。
pub fn check_imm_endian(insn: &Insn, insn_index: usize) -> Result<(), VerifierError> {
    match insn.opc {
        OP_MUL_PERCENT if !(1..=100).contains(&insn.imm) => Err(VerifierError::ImmOutOfRange {
            insn_index,
            opc_name: "OP_MUL_PERCENT",
            actual: insn.imm,
            expected: "1..=100",
        }),
        OP_LIMIT if !(1..=1_000_000).contains(&insn.imm) => Err(VerifierError::ImmOutOfRange {
            insn_index,
            opc_name: "OP_LIMIT",
            actual: insn.imm,
            expected: "1..=1_000_000",
        }),
        _ => Ok(()),
    }
}

/// 全量校验：结构性 + 解码层 + 立即数 + 字段白名单。
///
/// 调用顺序：
/// 1. [`check_prog_len`] — 程序级错误（最先捕获，让调用方尽早拿到结构性问题）
/// 2. [`bytecode::bytes_to_insns`] — 解码全部指令；解码层捕获未知 opcode / OP_MUL_PERCENT / OP_LIMIT 越界
/// 3. 逐条 [`check_imm_endian`] — verifier 层冗余立即数校验（带 insn_index）
/// 4. 对 `OP_LOAD_PRICE` / `OP_LOAD_INSURANCE` 调 [`FieldAllowlist::check_field_access`]
///
/// 任一步失败立即返回；后续步骤不会执行（不静默推进）。
pub fn verify_with_allowlist(prog: &[u8], allowlist: &FieldAllowlist) -> Result<(), VerifierError> {
    // 步骤 1：结构性校验
    check_prog_len(prog)?;

    // 步骤 2：解码全部指令；解码层捕获未知 opcode / OP_MUL_PERCENT / OP_LIMIT 越界
    let insns = bytecode::bytes_to_insns(prog).map_err(VerifierError::from_bytecode)?;

    // 步骤 3 + 4：立即数 + 字段白名单
    for (idx, insn) in insns.iter().enumerate() {
        check_imm_endian(insn, idx)?;

        // OP_LOAD_PRICE / OP_LOAD_INSURANCE 的 imm 解释为字段 ID；必须经过白名单
        if matches!(insn.opc, OP_LOAD_PRICE | OP_LOAD_INSURANCE) {
            let field_id = insn.imm as u32;
            allowlist.check_field_access(field_id).map_err(|hint| {
                VerifierError::FieldNotAllowed {
                    insn_index: idx,
                    opc: insn.opc,
                    field_id,
                    allowed: allowlist.allowed_ids(),
                    hint,
                }
            })?;
        }
        // OP_CALL 的 imm 解释为 helper key（不在字段白名单管辖范围；helper 自身处理字段访问）
        // OP_JMP / OP_JEQ / OP_ADD / OP_EXIT 不触发字段访问
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytecode::{OP_ADD, OP_CALL};

    /// 构造一个允许 item_code(2) / price_version(3) / insurance_category(4) 三个字段的白名单。
    fn whitelist_for_charge() -> FieldAllowlist {
        FieldAllowlist::from_iter([2u32, 3, 4])
    }

    /// 构造一条合法程序（取价 → 查医保 → 按比例 → 限价 → EXIT）。
    fn valid_charge_program() -> Vec<u8> {
        let insns = [
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),       // r1 := 取价（按 RuleContext.item_code）
            Insn::new(OP_LOAD_INSURANCE, 2, 0, 0, 2),   // r2 := 查医保（按 RuleContext.item_code）
            Insn::new(OP_MUL_PERCENT, 0, 1, 0, 80),     // r0 := r1 * 80 / 100（imm=80 在 1..=100）
            Insn::new(OP_LIMIT, 0, 0, 0, 50_000),       // r0 := min(r0, 50_000)
            Insn::new(OP_EXIT, 0, 0, 0, 0),             // r0 返回
        ];
        insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect()
    }

    // ---------------- FieldAllowlist 单元测试 ----------------

    #[test]
    fn allowlist_basic_contains_and_ids() {
        let al = FieldAllowlist::new().allow(2).allow(4);
        assert!(al.contains(2));
        assert!(al.contains(4));
        assert!(!al.contains(3));
        assert_eq!(al.len(), 2);
        assert_eq!(al.allowed_ids(), vec![2, 4]);
    }

    #[test]
    fn allowlist_check_field_access_ok_and_reject() {
        let al = whitelist_for_charge();
        assert!(al.check_field_access(2).is_ok());
        assert!(al.check_field_access(3).is_ok());
        assert!(al.check_field_access(4).is_ok());

        let err = al.check_field_access(99).unwrap_err();
        assert!(err.contains("99"));
        assert!(err.contains("不在白名单"));
        assert!(err.contains("建议"));
        // 已声明列表应包含在错误信息里
        assert!(err.contains("[2, 3, 4]"));
    }

    #[test]
    fn allowlist_empty_blocks_all_field_access() {
        let al = FieldAllowlist::new();
        assert!(al.is_empty());
        assert!(al.check_field_access(2).is_err());
    }

    #[test]
    fn allowlist_from_iter_dedup() {
        let al = FieldAllowlist::from_iter([2u32, 2, 3, 3, 3]);
        assert_eq!(al.len(), 2);
        assert_eq!(al.allowed_ids(), vec![2, 3]);
    }

    // ---------------- check_prog_len 拒收用例 ----------------

    #[test]
    fn check_prog_len_empty_rejected() {
        let err = check_prog_len(&[]).unwrap_err();
        assert_eq!(err, VerifierError::EmptyProgram);
    }

    #[test]
    fn check_prog_len_six_bytes_rejected_not_aligned() {
        // 6 字节：不是 8 的倍数
        let bad = [OP_EXIT, 0x00, 0x00, 0x00, 0x00, 0x00];
        let err = check_prog_len(&bad).unwrap_err();
        assert_eq!(err, VerifierError::LengthNotAligned { actual: 6 });
    }

    #[test]
    fn check_prog_len_nine_bytes_rejected_not_aligned() {
        // 9 字节：不是 8 的倍数
        let bad = [OP_EXIT, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let err = check_prog_len(&bad).unwrap_err();
        assert_eq!(err, VerifierError::LengthNotAligned { actual: 9 });
    }

    #[test]
    fn check_prog_len_too_many_instructions_rejected() {
        // 1_000_001 条指令 = 8_000_008 字节；超过 PROG_MAX_INSNS=1_000_000
        let mut prog = vec![0u8; 8_000_008];
        // 末尾 8 字节的第一字节设为 OP_EXIT，让"未 EXIT 结尾"先不触发
        prog[8_000_007] = OP_EXIT;
        let err = check_prog_len(&prog).unwrap_err();
        match err {
            VerifierError::TooManyInstructions { actual, max_bytes } => {
                assert_eq!(actual, 1_000_001);
                assert_eq!(max_bytes, 8_000_000);
            }
            other => panic!("期望 TooManyInstructions，实得 {other:?}"),
        }
    }

    #[test]
    fn check_prog_len_missing_exit_rejected() {
        // 8 字节合法长度，但最后一条指令 opc != OP_EXIT
        let bad = [
            OP_LOAD_PRICE, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let err = check_prog_len(&bad).unwrap_err();
        assert_eq!(
            err,
            VerifierError::MissingExit {
                last_opc: OP_LOAD_PRICE
            }
        );
    }

    // ---------------- check_imm_endian 拒收用例 ----------------

    #[test]
    fn check_imm_endian_mul_percent_200_rejected() {
        let insn = Insn::new(OP_MUL_PERCENT, 0, 1, 0, 200);
        let err = check_imm_endian(&insn, 3).unwrap_err();
        assert_eq!(
            err,
            VerifierError::ImmOutOfRange {
                insn_index: 3,
                opc_name: "OP_MUL_PERCENT",
                actual: 200,
                expected: "1..=100",
            }
        );
    }

    #[test]
    fn check_imm_endian_limit_zero_rejected() {
        let insn = Insn::new(OP_LIMIT, 0, 0, 0, 0);
        let err = check_imm_endian(&insn, 4).unwrap_err();
        assert_eq!(
            err,
            VerifierError::ImmOutOfRange {
                insn_index: 4,
                opc_name: "OP_LIMIT",
                actual: 0,
                expected: "1..=1_000_000",
            }
        );
    }

    #[test]
    fn check_imm_endian_limit_over_max_rejected() {
        let insn = Insn::new(OP_LIMIT, 0, 0, 0, 1_000_001);
        let err = check_imm_endian(&insn, 7).unwrap_err();
        assert_eq!(
            err,
            VerifierError::ImmOutOfRange {
                insn_index: 7,
                opc_name: "OP_LIMIT",
                actual: 1_000_001,
                expected: "1..=1_000_000",
            }
        );
    }

    #[test]
    fn check_imm_endian_op_add_unconstrained_passes() {
        // OP_ADD 不约束 imm 范围
        let insn = Insn::new(OP_ADD, 0, 1, 0, i32::MAX);
        assert!(check_imm_endian(&insn, 0).is_ok());
    }

    // ---------------- verify_with_allowlist 拒收用例（5+） ----------------

    #[test]
    fn verify_rejects_field_id_not_in_whitelist() {
        // 字段 ID=99（不在 [2,3,4] 白名单中）
        let insns = [
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 99),       // 字段 99 不在白名单
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ];
        let prog: Vec<u8> = insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect();
        let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
        match err {
            VerifierError::FieldNotAllowed {
                insn_index,
                field_id,
                ..
            } => {
                assert_eq!(insn_index, 0);
                assert_eq!(field_id, 99);
            }
            other => panic!("期望 FieldNotAllowed，实得 {other:?}"),
        }
    }

    #[test]
    fn verify_rejects_visit_id_field_access() {
        // 试图访问 visit_id(1)：本任务测试假设白名单只有 [2,3,4]
        let insns = [
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 1),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ];
        let prog: Vec<u8> = insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect();
        let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
        match err {
            VerifierError::FieldNotAllowed {
                field_id, hint, ..
            } => {
                assert_eq!(field_id, 1);
                assert!(hint.contains("建议"));
                assert!(hint.contains("[2, 3, 4]"));
            }
            other => panic!("期望 FieldNotAllowed，实得 {other:?}"),
        }
    }

    #[test]
    fn verify_rejects_mul_percent_over_100() {
        let insns = [
            Insn::new(OP_MUL_PERCENT, 0, 1, 0, 200), // 200% 越界
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ];
        let prog: Vec<u8> = insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect();
        let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
        // 解码层 + verifier 层都会拒收；优先返回 BytecodeRejected（解码层先触发）
        match err {
            VerifierError::BytecodeRejected {
                insn_index, opc, ..
            } => {
                assert_eq!(insn_index, 0);
                assert_eq!(opc, OP_MUL_PERCENT);
            }
            VerifierError::ImmOutOfRange {
                insn_index,
                opc_name,
                ..
            } => {
                assert_eq!(insn_index, 0);
                assert_eq!(opc_name, "OP_MUL_PERCENT");
            }
            other => panic!("期望 BytecodeRejected 或 ImmOutOfRange，实得 {other:?}"),
        }
    }

    #[test]
    fn verify_rejects_limit_zero() {
        let insns = [
            Insn::new(OP_LIMIT, 0, 0, 0, 0), // 限价 0 无意义
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ];
        let prog: Vec<u8> = insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect();
        let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
        match err {
            VerifierError::BytecodeRejected {
                opc,
                reason,
                ..
            } => {
                assert_eq!(opc, OP_LIMIT);
                assert!(reason.contains("OP_LIMIT"));
            }
            VerifierError::ImmOutOfRange { opc_name, .. } => {
                assert_eq!(opc_name, "OP_LIMIT");
            }
            other => panic!("期望 BytecodeRejected 或 ImmOutOfRange，实得 {other:?}"),
        }
    }

    #[test]
    fn verify_rejects_unknown_opcode() {
        // 0x7F 不在 HIS 业务动作集中
        let insns = [
            Insn::new(0x7F, 0, 0, 0, 0),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ];
        let prog: Vec<u8> = insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect();
        let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
        match err {
            VerifierError::BytecodeRejected { opc, reason, .. } => {
                assert_eq!(opc, 0x7F);
                assert!(reason.contains("未知 opcode"));
                assert!(reason.contains("0x7f"));
            }
            other => panic!("期望 BytecodeRejected，实得 {other:?}"),
        }
    }

    #[test]
    fn verify_rejects_empty_program_via_structural_check() {
        let err = verify_with_allowlist(&[], &whitelist_for_charge()).unwrap_err();
        assert_eq!(err, VerifierError::EmptyProgram);
    }

    #[test]
    fn verify_rejects_length_not_aligned_via_structural_check() {
        // 7 字节：不是 8 倍数
        let bad = [OP_EXIT, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let err = verify_with_allowlist(&bad, &whitelist_for_charge()).unwrap_err();
        assert_eq!(err, VerifierError::LengthNotAligned { actual: 7 });
    }

    #[test]
    fn verify_rejects_missing_exit() {
        // 长度对齐、字段允许，但最后一条不是 EXIT
        let insns = [
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
            Insn::new(OP_LOAD_INSURANCE, 2, 0, 0, 2), // 不是 EXIT
        ];
        let prog: Vec<u8> = insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect();
        let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
        assert_eq!(
            err,
            VerifierError::MissingExit {
                last_opc: OP_LOAD_INSURANCE
            }
        );
    }

    // ---------------- verify_with_allowlist 通过用例 ----------------

    #[test]
    fn verify_accepts_valid_charge_program() {
        let prog = valid_charge_program();
        assert!(verify_with_allowlist(&prog, &whitelist_for_charge()).is_ok());
    }

    #[test]
    fn verify_accepts_program_with_call_helper() {
        // OP_CALL 的 imm 是 helper key，不走字段白名单；通过
        let insns = [
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
            Insn::new(OP_CALL, 0, 0, 0, 3), // helper key=3 (H_CALC_PREPAYMENT)
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ];
        let prog: Vec<u8> = insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect();
        assert!(verify_with_allowlist(&prog, &whitelist_for_charge()).is_ok());
    }

    #[test]
    fn verify_accepts_single_exit_program() {
        // 单条 EXIT 也是合法程序（极小情形）
        let insns = [Insn::new(OP_EXIT, 0, 0, 0, 0)];
        let prog: Vec<u8> = insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect();
        assert!(verify_with_allowlist(&prog, &whitelist_for_charge()).is_ok());
    }

    #[test]
    fn verify_accepts_arithmetic_only_program_no_field_access() {
        // "无字段访问"程序：纯 LIMIT + EXIT（imm 在合法范围）
        let insns = [
            Insn::new(OP_LIMIT, 0, 0, 0, 5_000), // r0 := 5_000
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ];
        let prog: Vec<u8> = insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect();
        assert!(verify_with_allowlist(&prog, &whitelist_for_charge()).is_ok());
    }

    // ---------------- 错误信息中文可读 ----------------

    #[test]
    fn verifier_error_display_contains_insn_index_and_chinese() {
        let err = VerifierError::FieldNotAllowed {
            insn_index: 5,
            opc: OP_LOAD_PRICE,
            field_id: 99,
            allowed: vec![2, 3, 4],
            hint: "字段 99 不在白名单".to_string(),
        };
        let s = format!("{err}");
        assert!(s.contains("#5"));
        assert!(s.contains("字段访问被拒"));
        assert!(s.contains("99"));
        assert!(s.contains("[2, 3, 4]"));
        assert!(s.contains("不在白名单"));
    }

    #[test]
    fn verifier_error_too_many_instructions_display_has_chinese() {
        let err = VerifierError::TooManyInstructions {
            actual: 1_000_001,
            max_bytes: 8_000_000,
        };
        let s = format!("{err}");
        assert!(s.contains("超限"));
        assert!(s.contains("1000001"));
        assert!(s.contains("8000000"));
    }

    /// 占位 opcode 暂未使用；保留以备后续 task（如 task 18 汇编器）扩展。
    #[allow(dead_code)]
    const OP_MOV_IMM_PLACEHOLDER: u8 = 0x25;
}