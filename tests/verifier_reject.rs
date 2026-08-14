//! Verifier 拒收用例端到端测试。
//!
//! 与 `src/engine/verifier.rs` 内嵌的 8 个 `verify_*` 单测不同，本文件是
//! **集成层**测试：走 `verify_with_allowlist` 全量流水线（结构 + 解码 + 立即数 +
//! 字段白名单），逐条命中至少 5+ 拒收场景，并把每条拒收的具体字段（insn_index /
//! field_id / reason）落 snapshot，便于审计包追溯「拒收了哪一条」。
//!
//! 覆盖场景：
//!   1. 空程序（EmptyProgram）
//!   2. 长度不对齐（LengthNotAligned：6 / 7 / 9 字节）
//!   3. 长度超限（TooManyInstructions：> PROG_MAX_INSNS）
//!   4. 未 EXIT 结尾（MissingExit）
//!   5. 未知 opcode（BytecodeRejected）
//!   6. 字段越界（FieldNotAllowed：field_id 不在白名单）
//!   7. imm 越界（BytecodeRejected / ImmOutOfRange）
//!   8. 同时多问题：先捕获最严重的（"先出错先返"）

use his_pricing_rule_sandbox::bytecode::{
    Insn, OP_ADD, OP_CALL, OP_EXIT, OP_JMP, OP_LIMIT, OP_LOAD_INSURANCE, OP_LOAD_PRICE,
    OP_MUL_PERCENT,
};
use his_pricing_rule_sandbox::engine::verifier::{verify_with_allowlist, FieldAllowlist, VerifierError};

/// 构造一个允许 item_code(2) / price_version(3) / insurance_category(4) 的白名单。
fn whitelist_for_charge() -> FieldAllowlist {
    FieldAllowlist::from_iter([2u32, 3, 4])
}

/// 把若干 `Insn` 序列化为字节。
fn bytes_of(insns: &[Insn]) -> Vec<u8> {
    insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect()
}

// ============================ 拒收用例 1：空程序 ============================

#[test]
fn reject_empty_program() {
    let err = verify_with_allowlist(&[], &whitelist_for_charge()).unwrap_err();
    insta::assert_debug_snapshot!("reject_empty_program", &err);
    assert_eq!(
        err,
        VerifierError::EmptyProgram,
        "空程序应当被拒收为 EmptyProgram"
    );
}

// ============================ 拒收用例 2：长度不对齐 ============================

#[test]
fn reject_length_not_aligned_6_bytes() {
    let bad = vec![OP_EXIT, 0, 0, 0, 0, 0];
    let err = verify_with_allowlist(&bad, &whitelist_for_charge()).unwrap_err();
    insta::assert_debug_snapshot!("reject_length_not_aligned_6", &err);
    match &err {
        VerifierError::LengthNotAligned { actual } => assert_eq!(*actual, 6),
        other => panic!("期望 LengthNotAligned，实得 {other:?}"),
    }
}

#[test]
fn reject_length_not_aligned_9_bytes() {
    let bad = vec![OP_EXIT, 0, 0, 0, 0, 0, 0, 0, 0];
    let err = verify_with_allowlist(&bad, &whitelist_for_charge()).unwrap_err();
    insta::assert_debug_snapshot!("reject_length_not_aligned_9", &err);
    match &err {
        VerifierError::LengthNotAligned { actual } => assert_eq!(*actual, 9),
        other => panic!("期望 LengthNotAligned，实得 {other:?}"),
    }
}

// ============================ 拒收用例 3：长度超限 ============================

#[test]
fn reject_too_many_instructions() {
    // PROG_MAX_INSNS = 1_000_000；构造 1_000_001 条指令 = 8_000_008 字节
    // 末尾第一条设为 OP_EXIT 以让"未 EXIT 结尾"先不触发
    let mut prog = vec![0u8; 8_000_008];
    prog[8_000_007] = OP_EXIT;
    let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
    insta::assert_debug_snapshot!("reject_too_many_instructions", &err);
    match &err {
        VerifierError::TooManyInstructions { actual, max_bytes } => {
            assert_eq!(*actual, 1_000_001);
            assert_eq!(*max_bytes, 8_000_000);
        }
        other => panic!("期望 TooManyInstructions，实得 {other:?}"),
    }
}

// ============================ 拒收用例 4：未 EXIT 结尾 ============================

#[test]
fn reject_missing_exit_at_end() {
    // 8 字节，合法长度，但最后一条 opc = OP_LOAD_PRICE（≠ OP_EXIT）
    let prog = bytes_of(&[Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2)]);
    let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
    insta::assert_debug_snapshot!("reject_missing_exit_at_end", &err);
    assert_eq!(err, VerifierError::MissingExit { last_opc: OP_LOAD_PRICE });
}

#[test]
fn reject_missing_exit_in_middle() {
    // 16 字节 2 条指令：前一条合法，后一条不是 EXIT
    let prog = bytes_of(&[
        Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),
        Insn::new(OP_LOAD_INSURANCE, 2, 0, 0, 2),
    ]);
    let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
    insta::assert_debug_snapshot!("reject_missing_exit_in_middle", &err);
    assert_eq!(err, VerifierError::MissingExit { last_opc: OP_LOAD_INSURANCE });
}

// ============================ 拒收用例 5：未知 opcode ============================

#[test]
fn reject_unknown_opcode() {
    // 0x7F 不在 HIS 业务动作集内
    let prog = bytes_of(&[Insn::new(0x7F, 0, 0, 0, 0), Insn::new(OP_EXIT, 0, 0, 0, 0)]);
    let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
    insta::assert_debug_snapshot!("reject_unknown_opcode", &err);
    match &err {
        VerifierError::BytecodeRejected { opc, reason, .. } => {
            assert_eq!(*opc, 0x7F);
            assert!(reason.contains("未知"));
        }
        other => panic!("期望 BytecodeRejected，实得 {other:?}"),
    }
}

// ============================ 拒收用例 6：字段越界 ============================

#[test]
fn reject_field_outside_whitelist() {
    // field_id=99（不在 [2, 3, 4] 白名单中）
    let prog = bytes_of(&[
        Insn::new(OP_LOAD_PRICE, 1, 0, 0, 99),
        Insn::new(OP_EXIT, 0, 0, 0, 0),
    ]);
    let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
    insta::assert_debug_snapshot!("reject_field_outside_whitelist", &err);
    match &err {
        VerifierError::FieldNotAllowed {
            insn_index,
            field_id,
            allowed,
            ..
        } => {
            assert_eq!(*insn_index, 0, "第 0 条指令触发白名单拒收");
            assert_eq!(*field_id, 99);
            assert_eq!(allowed, &vec![2u32, 3, 4]);
        }
        other => panic!("期望 FieldNotAllowed，实得 {other:?}"),
    }
}

#[test]
fn reject_field_visit_id_not_in_charge_whitelist() {
    // OP_LOAD_PRICE 试图访问 visit_id(1)：本任务假设白名单只有 [2, 3, 4]
    let prog = bytes_of(&[
        Insn::new(OP_LOAD_PRICE, 1, 0, 0, 1),
        Insn::new(OP_EXIT, 0, 0, 0, 0),
    ]);
    let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
    insta::assert_debug_snapshot!("reject_field_visit_id", &err);
    match &err {
        VerifierError::FieldNotAllowed { field_id, hint, .. } => {
            assert_eq!(*field_id, 1);
            assert!(hint.contains("建议"));
            assert!(hint.contains("[2, 3, 4]"));
        }
        other => panic!("期望 FieldNotAllowed，实得 {other:?}"),
    }
}

// ============================ 拒收用例 7：imm 越界 ============================

#[test]
fn reject_mul_percent_imm_over_100() {
    // OP_MUL_PERCENT imm=200 → 越界
    let prog = bytes_of(&[
        Insn::new(OP_MUL_PERCENT, 0, 1, 0, 200),
        Insn::new(OP_EXIT, 0, 0, 0, 0),
    ]);
    let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
    // 解码层 + verifier 层都会拒收；优先返回 BytecodeRejected
    match &err {
        VerifierError::BytecodeRejected { insn_index, opc, reason } => {
            assert_eq!(*insn_index, 0);
            assert_eq!(*opc, OP_MUL_PERCENT);
            assert!(reason.contains("OP_MUL_PERCENT"));
            assert!(reason.contains("200"));
        }
        VerifierError::ImmOutOfRange { insn_index, opc_name, actual, .. } => {
            assert_eq!(*insn_index, 0);
            assert_eq!(*opc_name, "OP_MUL_PERCENT");
            assert_eq!(*actual, 200);
        }
        other => panic!("期望 BytecodeRejected 或 ImmOutOfRange，实得 {other:?}"),
    }
    insta::assert_debug_snapshot!("reject_mul_percent_over_100", &err);
}

#[test]
fn reject_limit_imm_zero() {
    // OP_LIMIT imm=0 → 越界
    let prog = bytes_of(&[
        Insn::new(OP_LIMIT, 0, 0, 0, 0),
        Insn::new(OP_EXIT, 0, 0, 0, 0),
    ]);
    let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
    match &err {
        VerifierError::BytecodeRejected { opc, .. } => {
            assert_eq!(*opc, OP_LIMIT);
        }
        VerifierError::ImmOutOfRange { opc_name, .. } => {
            assert_eq!(*opc_name, "OP_LIMIT");
        }
        other => panic!("期望 BytecodeRejected 或 ImmOutOfRange，实得 {other:?}"),
    }
    insta::assert_debug_snapshot!("reject_limit_imm_zero", &err);
}

#[test]
fn reject_limit_imm_over_max() {
    // OP_LIMIT imm=1_000_001 → 越界
    let prog = bytes_of(&[
        Insn::new(OP_LIMIT, 0, 0, 0, 1_000_001),
        Insn::new(OP_EXIT, 0, 0, 0, 0),
    ]);
    let err = verify_with_allowlist(&prog, &whitelist_for_charge()).unwrap_err();
    match &err {
        VerifierError::ImmOutOfRange { actual, .. } => {
            assert_eq!(*actual, 1_000_001);
        }
        VerifierError::BytecodeRejected { reason, .. } => {
            assert!(reason.contains("OP_LIMIT"));
            assert!(reason.contains("1000001"));
        }
        other => panic!("期望 BytecodeRejected 或 ImmOutOfRange，实得 {other:?}"),
    }
    insta::assert_debug_snapshot!("reject_limit_imm_over_max", &err);
}

// ============================ 拒收用例 8：多问题先捕获结构性 ============================

#[test]
fn reject_priority_structural_first() {
    // 同时有「长度不对齐 + 未知 opcode + 字段越界」三个问题
    // 期望返回 LengthNotAligned（第一步结构性校验最先捕获）
    let bad = vec![0x7F, 0, 0, 0, 0, 0]; // 6 字节
    let err = verify_with_allowlist(&bad, &whitelist_for_charge()).unwrap_err();
    assert!(
        matches!(err, VerifierError::LengthNotAligned { actual: 6 }),
        "结构性错误优先于语义错误；实得 {err:?}"
    );
    insta::assert_debug_snapshot!("reject_priority_structural", &err);
}

// ============================ 通过用例：合法 charge 程序 ============================

#[test]
fn accept_valid_charge_program() {
    // 5 条指令合法程序（取价 → 查医保 → 按比例 → 限价 → EXIT）
    let prog = bytes_of(&[
        Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2),       // r1 := 取价（按 item_code 字段）
        Insn::new(OP_LOAD_INSURANCE, 2, 0, 0, 2),   // r2 := 查医保比例（按 item_code 字段）
        Insn::new(OP_MUL_PERCENT, 0, 1, 0, 80),     // r0 := r1 * 80 / 100
        Insn::new(OP_LIMIT, 0, 0, 0, 50_000),       // r0 := min(r0, 50_000)
        Insn::new(OP_EXIT, 0, 0, 0, 0),             // 返回 r0
    ]);
    assert!(verify_with_allowlist(&prog, &whitelist_for_charge()).is_ok());
}

#[test]
fn accept_program_with_call_helper() {
    // OP_CALL 不走字段白名单；helper key 不在 verifier 管辖范围
    let prog = bytes_of(&[
        Insn::new(OP_CALL, 0, 0, 0, 3),   // call H_CALC_PREPAYMENT
        Insn::new(OP_ADD, 0, 1, 0, 0),    // r0 += r1（imm 不约束）
        Insn::new(OP_JMP, 0, 0, 1, 0),    // 跳过 1 条（off=1）
        Insn::new(OP_EXIT, 0, 0, 0, 0),
    ]);
    assert!(verify_with_allowlist(&prog, &whitelist_for_charge()).is_ok());
}

#[test]
fn accept_arithmetic_only_program_no_field_access() {
    // 不触发 OP_LOAD_* 的程序完全不需要字段白名单
    let prog = bytes_of(&[
        Insn::new(OP_ADD, 0, 1, 0, 0),
        Insn::new(OP_LIMIT, 0, 0, 0, 50_000),
        Insn::new(OP_EXIT, 0, 0, 0, 0),
    ]);
    assert!(verify_with_allowlist(&prog, &whitelist_for_charge()).is_ok());
}