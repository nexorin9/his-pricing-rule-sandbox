//! HIS 价表规则字节码汇编器。
//!
//! 把 [`crate::bytecode::asm_parser::ParsedInstruction`] 序列编译为 8 字节定长指令序列，
//! 供 [`crate::engine::verifier::verify_with_allowlist`] 进一步校验。
//!
//! 改自 `github_ref/rbpf/src/assembler.rs::assemble` + `make_instruction_map`：
//! - 源产品用 `HashMap<String, (InstructionType, u8)>` 做"字符串助记符 → (类型, opcode)"
//!   映射，再走 `encode` 函数递归构造 `Insn`；本模块直接用 `match` 分发到 9 个变体，
//!   无运行时查表开销。
//! - 源产品的 `encode` 函数通过 `operands_tuple` 把 `Vec<Operand>` 拆成三元组，
//!   每个 `InstructionType` 都走一遍模式匹配；本模块的 `ParsedInstruction` 已经是
//!   强类型枚举，每个变体直接映射 5 个字段到 `Insn`，**不会出现"3 个操作数错配"** 这类
//!   边界情况。
//!
//! ## 与 `disassembler` 的可逆契约
//!
//! 入口 [`bytes_to_parsed`] 把 `Vec<u8>` 反向解析为 `Vec<ParsedInstruction>`，
//! 与 `assemble(parsed)` 构成 **结构等价** round-trip：
//! `bytes_to_parsed(assemble(p)) == p`（按 `PartialEq`）。

use thiserror::Error;

use crate::bytecode::asm_parser::{ParsedInstruction, ParsedProgram};
use crate::bytecode::{
    bytes_to_insns, Insn, OP_ADD, OP_CALL, OP_EXIT, OP_JEQ, OP_JMP, OP_LIMIT,
    OP_LOAD_INSURANCE, OP_LOAD_PRICE, OP_MUL_PERCENT,
};

/// 汇编错误。`insn_index` 指向 `ParsedInstruction` 序列中的具体下标，便于审计包按位置定位。
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AssembleError {
    /// `ParsedInstruction` 字段（如寄存器号 / imm / off / cap）越界，无法编码。
    #[error("insn #{insn_index}：字段编码失败 — {message}")]
    EncodeFailed { insn_index: usize, message: String },

    /// `bytes_to_parsed` 接收的字节序列无效（长度不对齐 / 未知 opcode / imm 越界）。
    #[error("字节序列反向解析失败：{message}")]
    BytesRejected { message: String },
}

// ======================== 公共入口 ========================

/// 把 [`ParsedInstruction`] 序列编码为 8 字节定长字节序列。
///
/// 任一条 [`ParsedInstruction`] 字段越界（如 dst > 15 / off > i16::MAX）立即返回错误，
/// 不静默推进。
pub fn assemble(parsed: &[ParsedInstruction]) -> Result<Vec<u8>, AssembleError> {
    let mut out = Vec::with_capacity(parsed.len() * crate::bytecode::INSN_SIZE);
    for (idx, insn) in parsed.iter().enumerate() {
        let bytes: [u8; crate::bytecode::INSN_SIZE] = insn
            .to_bytes()
            .map_err(|message| AssembleError::EncodeFailed {
                insn_index: idx,
                message,
            })?;
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}

/// 把 [`ParsedProgram`] 整体编码（含 `allowlist` 也一并通过返回携带，便于上层做完整校验）。
///
/// `allowlist` 字段不被编码进字节码（verifier 在调用方独立传入）；此处只编码指令序列。
pub fn assemble_program(program: &ParsedProgram) -> Result<Vec<u8>, AssembleError> {
    assemble(&program.instructions)
}

/// `parse(src)` + `assemble(...)` 一次性入口，便于 `cli::load_rule` 等上层一次性走完流水线。
///
/// 返回 `(ParsedProgram, Vec<u8>)`：保留 `ParsedProgram` 是为了让上层复用其 `allowlist`
/// 字段，不必再二次解析。
pub fn assemble_source(src: &str) -> Result<(ParsedProgram, Vec<u8>), String> {
    let program = crate::bytecode::asm_parser::parse(src).map_err(|e| e.to_string())?;
    let bytes = assemble_program(&program).map_err(|e| e.to_string())?;
    Ok((program, bytes))
}

/// 反向入口：把字节序列解析为 [`ParsedInstruction`] 序列。
///
/// 复用 [`crate::bytecode::bytes_to_insns`] 的解码 + 字段映射，与 [`assemble`] 构成
/// 结构等价 round-trip：`bytes_to_parsed(assemble(p)) == p`。
pub fn bytes_to_parsed(prog: &[u8]) -> Result<Vec<ParsedInstruction>, AssembleError> {
    let insns = bytes_to_insns(prog).map_err(|e| AssembleError::BytesRejected {
        message: e.to_string(),
    })?;
    Ok(insns.iter().map(insn_to_parsed).collect())
}

// ======================== ParsedInstruction ↔ Insn ========================

impl ParsedInstruction {
    /// 编码为单条 [`Insn`]。失败场景：字段超出 [`Insn`] 字段类型（dst > 15 / off 越界）。
    pub fn to_insn(&self) -> Result<Insn, String> {
        match *self {
            ParsedInstruction::LoadPrice { dst, field_id } => Ok(Insn::new(
                OP_LOAD_PRICE,
                validate_reg(dst)?,
                0,
                0,
                field_id,
            )),
            ParsedInstruction::LoadInsurance { dst, item } => Ok(Insn::new(
                OP_LOAD_INSURANCE,
                validate_reg(dst)?,
                0,
                0,
                item,
            )),
            ParsedInstruction::MulPercent {
                dst,
                src,
                percent,
            } => Ok(Insn::new(
                OP_MUL_PERCENT,
                validate_reg(dst)?,
                validate_reg(src)?,
                0,
                percent,
            )),
            ParsedInstruction::Add { dst, src } => Ok(Insn::new(
                OP_ADD,
                validate_reg(dst)?,
                validate_reg(src)?,
                0,
                0,
            )),
            ParsedInstruction::Limit { dst, src, cap } => Ok(Insn::new(
                OP_LIMIT,
                validate_reg(dst)?,
                validate_reg(src)?,
                0,
                cap,
            )),
            ParsedInstruction::Jmp { off } => Ok(Insn::new(OP_JMP, 0, 0, off, 0)),
            ParsedInstruction::Jeq { dst, imm, off } => Ok(Insn::new(
                OP_JEQ,
                validate_reg(dst)?,
                0,
                off,
                imm,
            )),
            ParsedInstruction::Call { key } => Ok(Insn::new(OP_CALL, 0, 0, 0, key)),
            ParsedInstruction::Exit { value } => Ok(Insn::new(OP_EXIT, 0, 0, 0, value)),
        }
    }

    /// 编码为 8 字节定长字节序列。失败原因与 [`to_insn`] 相同。
    pub fn to_bytes(&self) -> Result<[u8; crate::bytecode::INSN_SIZE], String> {
        Ok(self.to_insn()?.to_bytes())
    }
}

/// 反向映射：把 [`Insn`] 转换为 [`ParsedInstruction`]。
///
/// 反向路径**不**做字段越界校验（解码层 [`crate::bytecode::Insn::from_bytes`] 已保证
/// `dst` / `src` ∈ 0..=15、`off` ∈ i16、`imm` ∈ i32）。
fn insn_to_parsed(insn: &Insn) -> ParsedInstruction {
    match insn.opc {
        OP_LOAD_PRICE => ParsedInstruction::LoadPrice {
            dst: insn.dst,
            field_id: insn.imm,
        },
        OP_LOAD_INSURANCE => ParsedInstruction::LoadInsurance {
            dst: insn.dst,
            item: insn.imm,
        },
        OP_MUL_PERCENT => ParsedInstruction::MulPercent {
            dst: insn.dst,
            src: insn.src,
            percent: insn.imm,
        },
        OP_ADD => ParsedInstruction::Add {
            dst: insn.dst,
            src: insn.src,
        },
        OP_LIMIT => ParsedInstruction::Limit {
            dst: insn.dst,
            src: insn.src,
            cap: insn.imm,
        },
        OP_JMP => ParsedInstruction::Jmp { off: insn.off },
        OP_JEQ => ParsedInstruction::Jeq {
            dst: insn.dst,
            imm: insn.imm,
            off: insn.off,
        },
        OP_CALL => ParsedInstruction::Call { key: insn.imm },
        OP_EXIT => ParsedInstruction::Exit { value: insn.imm },
        // 反向路径不该走到这里（bytes_to_insns 已对未知 opcode 拒收）
        other => unreachable!("bytes_to_insns 已校验 opcode={}", other),
    }
}

fn validate_reg(r: u8) -> Result<u8, String> {
    if r > 15 {
        Err(format!("寄存器号 {r} 越界（期望 0..=15）"))
    } else {
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytecode::asm_parser::parse;

    // ---------------- 单条 ParsedInstruction → Insn ----------------

    #[test]
    fn load_price_encodes_dst_and_field_id() {
        let insn = ParsedInstruction::LoadPrice {
            dst: 1,
            field_id: 2,
        }
        .to_insn()
        .unwrap();
        assert_eq!(insn.opc, OP_LOAD_PRICE);
        assert_eq!(insn.dst, 1);
        assert_eq!(insn.imm, 2);
    }

    #[test]
    fn load_insurance_encodes_dst_and_item() {
        let insn = ParsedInstruction::LoadInsurance { dst: 2, item: 4 }
            .to_insn()
            .unwrap();
        assert_eq!(insn.opc, OP_LOAD_INSURANCE);
        assert_eq!(insn.dst, 2);
        assert_eq!(insn.imm, 4);
    }

    #[test]
    fn mul_percent_encodes_dst_src_percent() {
        let insn = ParsedInstruction::MulPercent {
            dst: 3,
            src: 2,
            percent: 80,
        }
        .to_insn()
        .unwrap();
        assert_eq!(insn.opc, OP_MUL_PERCENT);
        assert_eq!(insn.dst, 3);
        assert_eq!(insn.src, 2);
        assert_eq!(insn.imm, 80);
    }

    #[test]
    fn limit_encodes_dst_src_cap() {
        let insn = ParsedInstruction::Limit {
            dst: 0,
            src: 0,
            cap: 50_000,
        }
        .to_insn()
        .unwrap();
        assert_eq!(insn.opc, OP_LIMIT);
        assert_eq!(insn.imm, 50_000);
    }

    #[test]
    fn jmp_encodes_off() {
        let insn = ParsedInstruction::Jmp { off: -3 }.to_insn().unwrap();
        assert_eq!(insn.opc, OP_JMP);
        assert_eq!(insn.off, -3);
    }

    #[test]
    fn jeq_encodes_dst_imm_off() {
        let insn = ParsedInstruction::Jeq {
            dst: 1,
            imm: 0,
            off: 2,
        }
        .to_insn()
        .unwrap();
        assert_eq!(insn.opc, OP_JEQ);
        assert_eq!(insn.dst, 1);
        assert_eq!(insn.imm, 0);
        assert_eq!(insn.off, 2);
    }

    #[test]
    fn call_encodes_key_in_imm() {
        let insn = ParsedInstruction::Call { key: 4 }.to_insn().unwrap();
        assert_eq!(insn.opc, OP_CALL);
        assert_eq!(insn.imm, 4);
    }

    #[test]
    fn exit_encodes_value_in_imm() {
        let insn = ParsedInstruction::Exit { value: 0 }.to_insn().unwrap();
        assert_eq!(insn.opc, OP_EXIT);
        assert_eq!(insn.imm, 0);
    }

    // ---------------- assemble() 批量编码 ----------------

    #[test]
    fn assemble_full_canonical_program() {
        let parsed = vec![
            ParsedInstruction::LoadPrice { dst: 1, field_id: 2 },
            ParsedInstruction::LoadInsurance { dst: 2, item: 2 },
            ParsedInstruction::MulPercent {
                dst: 3,
                src: 2,
                percent: 80,
            },
            ParsedInstruction::Add { dst: 3, src: 1 },
            ParsedInstruction::Limit {
                dst: 3,
                src: 3,
                cap: 50_000,
            },
            ParsedInstruction::Exit { value: 0 },
        ];
        let bytes = assemble(&parsed).expect("合法汇编不应失败");
        assert_eq!(bytes.len(), 6 * crate::bytecode::INSN_SIZE);

        // 反向路径应回到原序列
        let back = bytes_to_parsed(&bytes).unwrap();
        assert_eq!(back, parsed);
    }

    #[test]
    fn assemble_rejects_dst_out_of_range() {
        let parsed = vec![ParsedInstruction::LoadPrice {
            dst: 16, // > 15
            field_id: 2,
        }];
        let err = assemble(&parsed).unwrap_err();
        match err {
            AssembleError::EncodeFailed { insn_index, message } => {
                assert_eq!(insn_index, 0);
                assert!(message.contains("16"));
                assert!(message.contains("越界"));
            }
            other => panic!("期望 EncodeFailed，实得 {other:?}"),
        }
    }

    // ---------------- round-trip：parse → assemble → bytes_to_parsed ----------------

    #[test]
    fn roundtrip_canonical_program() {
        let src = "\
            OP_LOAD_PRICE r1, 2\n\
            OP_LOAD_INSURANCE r2, 2\n\
            OP_MUL_PERCENT r3, src=r2, percent=80\n\
            OP_ADD r3, src=r1\n\
            OP_LIMIT r3, src=r3, cap=50000\n\
            OP_EXIT value=0\n";
        let p1 = parse(src).unwrap();
        let bytes = assemble(&p1.instructions).unwrap();
        let p2 = bytes_to_parsed(&bytes).unwrap();
        assert_eq!(p1.instructions, p2);
    }

    #[test]
    fn roundtrip_through_fixture_file() {
        // fixture 包含额外标签（如 `field_id=2 version=3`），解析器只取第一段数值。
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests")
                .join("fixtures")
                .join("sample_rule.charge.txt"),
        )
        .expect("fixture 存在");
        let p1 = parse(&src).expect("fixture 应被解析");
        let bytes = assemble(&p1.instructions).expect("汇编不应失败");
        let p2 = bytes_to_parsed(&bytes).expect("反向解析不应失败");
        assert_eq!(
            p1.instructions.len(),
            p2.len(),
            "round-trip 长度必须一致"
        );
        assert_eq!(p1.instructions, p2, "round-trip 结构必须等价");
    }

    #[test]
    fn roundtrip_with_assemble_source_combined_entry() {
        let src = "\
            OP_LOAD_PRICE r1, 2\n\
            OP_MUL_PERCENT r0, src=r1, percent=80\n\
            OP_LIMIT r0, src=r0, cap=100000\n\
            OP_EXIT value=0\n";
        let (program, bytes) = assemble_source(src).expect("assemble_source 失败");
        assert_eq!(program.instructions.len(), 4);
        let back = bytes_to_parsed(&bytes).unwrap();
        assert_eq!(back, program.instructions);
    }

    // ---------------- assemble 与手工构造字节等价 ----------------

    #[test]
    fn assemble_matches_manual_insn_construction() {
        let parsed = vec![
            ParsedInstruction::LoadPrice { dst: 1, field_id: 4097 },
            ParsedInstruction::Exit { value: 12_345 },
        ];
        let from_parsed = assemble(&parsed).unwrap();

        let manual: Vec<u8> = [
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 4097),
            Insn::new(OP_EXIT, 0, 0, 0, 12_345),
        ]
        .iter()
        .flat_map(|i| i.to_bytes().to_vec())
        .collect();

        assert_eq!(from_parsed, manual);
    }

    // ---------------- bytes_to_parsed 错误处理 ----------------

    #[test]
    fn bytes_to_parsed_rejects_length_not_aligned() {
        let bad = [OP_EXIT, 0x00, 0x00, 0x00, 0x00, 0x00]; // 6 字节
        let err = bytes_to_parsed(&bad).unwrap_err();
        assert!(matches!(err, AssembleError::BytesRejected { .. }));
    }

    #[test]
    fn bytes_to_parsed_rejects_unknown_opcode() {
        let bad = [0x7F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let err = bytes_to_parsed(&bad).unwrap_err();
        assert!(matches!(err, AssembleError::BytesRejected { .. }));
    }

    #[test]
    fn bytes_to_parsed_empty_returns_empty_vec() {
        let v = bytes_to_parsed(&[]).unwrap();
        assert!(v.is_empty());
    }

    // ---------------- assemble_program 携带 allowlist ----------------

    #[test]
    fn assemble_program_keeps_allowlist() {
        let mut program = ParsedProgram::default();
        program.allowlist = vec![2, 3, 4, 5];
        program.instructions = vec![
            ParsedInstruction::LoadPrice { dst: 1, field_id: 2 },
            ParsedInstruction::Exit { value: 0 },
        ];
        let bytes = assemble_program(&program).unwrap();
        // allowlist 不进字节码
        assert_eq!(bytes.len(), 2 * crate::bytecode::INSN_SIZE);
        // 但 program.allowlist 仍可读
        assert_eq!(program.allowlist, vec![2, 3, 4, 5]);
    }

    // ---------------- 错误信息可读性 ----------------

    #[test]
    fn assemble_error_display_chinese() {
        let err = AssembleError::EncodeFailed {
            insn_index: 3,
            message: "寄存器号 99 越界".to_string(),
        };
        let s = format!("{err}");
        assert!(s.contains("#3"));
        assert!(s.contains("字段编码失败"));
        assert!(s.contains("99"));
    }
}