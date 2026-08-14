//! HIS 价表规则字节码反汇编器。
//!
//! 把 8 字节定长指令序列转为人类可读的 HIS 业务动作字符串，
//! 供审计包导出（`store::audit::export_audit_jsonl`）与调试 / 排错用。
//!
//! 改自 `github_ref/rbpf/src/disassembler.rs` 的 `HLInsn` + `to_insn_vec` 思路：
//! 源产品对 eBPF 80+ opcode 各自渲染，本模块只服务 9 个 HIS 业务动作；
//! 同时不维护 `LD_DW_IMM` 这种双 insn 合并的复杂形态（沙箱定长 8 字节，无合并）。
//!
//! 输出格式样例：
//!
//! ```text
//! OP_LOAD_PRICE       r1, imm=4097
//! OP_LOAD_INSURANCE   r2, imm=4
//! OP_MUL_PERCENT      r3, src=r2 imm=80
//! OP_ADD              r3, src=r1
//! OP_LIMIT            r3, src=r3 imm=50000
//! OP_JMP              off=1
//! OP_JEQ              r3, imm=0 off=2
//! OP_CALL             r0, key=4
//! EXIT（程序终止）     r0, value=0
//! ```
//!
//! ## 与 `assembler` 的可逆契约
//!
//! `format_insn(Insn)` 与 task 18 的汇编器产生的文本格式**不要求字面一致**，
//! 但 `bytes_to_insns(format_insn → bytes) == 原 Insn` 必然成立；
//! `disassemble(assemble(parsed))` 与 `parsed` 在结构上一一对应。
//! `normalize_lines` 提供"剥离空白行 + 注释 + 收尾空格"的规范化函数，
//! 让 round-trip 断言可写、跨实现稳定。

use crate::bytecode::{
    bytes_to_insns, Insn, OP_ADD, OP_CALL, OP_EXIT, OP_JEQ, OP_JMP, OP_LIMIT,
    OP_LOAD_INSURANCE, OP_LOAD_PRICE, OP_MUL_PERCENT,
};

/// 反汇编入口：把字节序列转为人类可读的文本行（每条指令一行）。
///
/// 入参必须满足 `prog.len() % INSN_SIZE == 0`（或为空）；长度不对齐 / 未知 opcode /
/// OP_MUL_PERCENT / OP_LIMIT 越界由底层 `bytes_to_insns` 拒收。
pub fn disassemble(prog: &[u8]) -> Result<Vec<String>, crate::bytecode::BytecodeError> {
    let insns = bytes_to_insns(prog)?;
    Ok(insns.iter().map(format_insn).collect())
}

/// 反汇编入口（字符串合并版本）：把所有指令行用换行符连接为单字符串。
///
/// 空程序返回空字符串（`disassemble(&[]) == Ok(vec![])`）。
pub fn disassemble_to_string(prog: &[u8]) -> Result<String, crate::bytecode::BytecodeError> {
    Ok(disassemble(prog)?.join("\n"))
}

/// 把单条 Insn 渲染为人类可读字符串（每个 opcode 一条规则）。
///
/// 渲染约定：
/// - 寄存器操作数统一以 `r{N}` 形式呈现（无前导 0）
/// - 立即数统一以 `imm={value}` 呈现
/// - 跳转偏移以 `off={signed}` 呈现（保留负号，便于人类辨别向后跳转）
/// - OP_EXIT 单独标记为「EXIT（程序终止）」便于人眼定位程序边界
pub fn format_insn(insn: &Insn) -> String {
    match insn.opc {
        OP_LOAD_PRICE => format!(
            "OP_LOAD_PRICE     r{}, imm={}",
            insn.dst, insn.imm
        ),
        OP_LOAD_INSURANCE => format!(
            "OP_LOAD_INSURANCE r{}, imm={}",
            insn.dst, insn.imm
        ),
        OP_MUL_PERCENT => format!(
            "OP_MUL_PERCENT    r{}, src=r{} imm={}",
            insn.dst, insn.src, insn.imm
        ),
        OP_ADD => format!("OP_ADD            r{}, src=r{}", insn.dst, insn.src),
        OP_LIMIT => format!(
            "OP_LIMIT          r{}, src=r{} imm={}",
            insn.dst, insn.src, insn.imm
        ),
        OP_JMP => format!("OP_JMP            off={}", insn.off),
        OP_JEQ => format!(
            "OP_JEQ            r{}, imm={} off={}",
            insn.dst, insn.imm, insn.off
        ),
        OP_CALL => format!("OP_CALL           r0, key={}", insn.imm),
        OP_EXIT => format!("EXIT（程序终止）    r0, value={}", insn.imm),
        // 防御性分支：`bytes_to_insns` 已对未知 opcode 拒收，本函数仅在外部
        // 直接调用 `format_insn(&Insn { opc: 0x7F, .. })` 这类场景下走这里。
        other => format!("OP_UNKNOWN        0x{:02x}", other),
    }
}

/// 行规范化：剥离尾随空白 + 跳过空行 / 注释行（`#` 起为注释）。
///
/// 用于把「自由形态的 asm 文本」与「`disassemble` 输出」对齐，方便 round-trip 断言。
/// 与 `assembler::parse` 的剥离策略保持一致（task 18）。
pub fn normalize_lines<S: AsRef<str>>(lines: &[S]) -> Vec<String> {
    lines
        .iter()
        .map(|s| s.as_ref().trim_end().to_string())
        .filter(|s| !s.is_empty() && !s.trim_start().starts_with('#'))
        .collect()
}

/// 行规范化（接受字符串切片）：常量化空格的归一化。
///
/// 比 `normalize_lines` 多一步：把行内连续空白压缩为单空格，避免「格式化差异」让
/// round-trip 断言假阳。
pub fn normalize_lines_compact<S: AsRef<str>>(lines: &[S]) -> Vec<String> {
    normalize_lines(lines)
        .into_iter()
        .map(|s| {
            s.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytecode::{BytecodeError, Insn, INSN_SIZE};

    /// 一个完整 6 条指令样例程序的字节：取价 → 查医保 → 按比例 → 累加 → 限价 → EXIT
    fn sample_prog_bytes() -> Vec<u8> {
        let insns = [
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 4097),
            Insn::new(OP_LOAD_INSURANCE, 2, 0, 0, 4),
            Insn::new(OP_MUL_PERCENT, 3, 2, 0, 80),
            Insn::new(OP_ADD, 3, 1, 0, 0),
            Insn::new(OP_LIMIT, 3, 3, 0, 50_000),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ];
        let mut out = Vec::with_capacity(insns.len() * INSN_SIZE);
        for i in &insns {
            out.extend_from_slice(&i.to_bytes());
        }
        out
    }

    /// 样例字节码序列 → 6 行人类可读文本，逐条断言渲染结果。
    #[test]
    fn disassemble_sample_program_yields_human_readable_lines() {
        let bytes = sample_prog_bytes();
        let lines = disassemble(&bytes).expect("合法字节码不应拒收");

        assert_eq!(lines.len(), 6, "应产出 6 行");
        assert!(
            lines[0].starts_with("OP_LOAD_PRICE"),
            "第 1 行应为 OP_LOAD_PRICE，实际：{}",
            lines[0]
        );
        assert!(lines[0].contains("r1"));
        assert!(lines[0].contains("4097"));

        assert!(
            lines[1].starts_with("OP_LOAD_INSURANCE"),
            "第 2 行应为 OP_LOAD_INSURANCE，实际：{}",
            lines[1]
        );

        assert!(
            lines[2].starts_with("OP_MUL_PERCENT"),
            "第 3 行应为 OP_MUL_PERCENT，实际：{}",
            lines[2]
        );
        assert!(lines[2].contains("r3"));
        assert!(lines[2].contains("src=r2"));
        assert!(lines[2].contains("80"));

        assert!(lines[3].starts_with("OP_ADD"));
        assert!(lines[4].starts_with("OP_LIMIT"));
        assert!(
            lines[5].contains("EXIT（程序终止）"),
            "最后一行应标记 EXIT（程序终止），实际：{}",
            lines[5]
        );
    }

    /// 每个 opcode 单独断言一次：避免「format_insn」分支覆盖不全。
    #[test]
    fn format_insn_renders_each_opcode() {
        let cases = [
            (
                Insn::new(OP_LOAD_PRICE, 1, 0, 0, 4097),
                "OP_LOAD_PRICE     r1, imm=4097",
            ),
            (
                Insn::new(OP_LOAD_INSURANCE, 2, 0, 0, 4),
                "OP_LOAD_INSURANCE r2, imm=4",
            ),
            (
                Insn::new(OP_MUL_PERCENT, 3, 2, 0, 80),
                "OP_MUL_PERCENT    r3, src=r2 imm=80",
            ),
            (
                Insn::new(OP_ADD, 3, 1, 0, 0),
                "OP_ADD            r3, src=r1",
            ),
            (
                Insn::new(OP_LIMIT, 3, 3, 0, 50_000),
                "OP_LIMIT          r3, src=r3 imm=50000",
            ),
            (Insn::new(OP_JMP, 0, 0, 4, 0), "OP_JMP            off=4"),
            (
                Insn::new(OP_JEQ, 1, 0, -2, 0),
                "OP_JEQ            r1, imm=0 off=-2",
            ),
            (
                Insn::new(OP_CALL, 0, 0, 0, 4),
                "OP_CALL           r0, key=4",
            ),
            (
                Insn::new(OP_EXIT, 0, 0, 0, 12_345),
                "EXIT（程序终止）    r0, value=12345",
            ),
        ];

        for (insn, expected) in cases {
            let actual = format_insn(&insn);
            assert_eq!(actual, expected, "opcode=0x{:02x}", insn.opc);
        }
    }

    /// 长度不对齐 → BytecodeError 上抛。
    #[test]
    fn disassemble_rejects_length_not_aligned() {
        let bad = [OP_EXIT, 0x00, 0x00, 0x00, 0x00, 0x00]; // 6 字节
        let err = disassemble(&bad).unwrap_err();
        assert!(matches!(err, BytecodeError::UnknownOpcode { .. }));

        let bad = [0u8; 9]; // 9 字节
        let err = disassemble(&bad).unwrap_err();
        assert!(matches!(err, BytecodeError::UnknownOpcode { .. }));
    }

    /// 未知 opcode → BytecodeError 上抛。
    #[test]
    fn disassemble_rejects_unknown_opcode() {
        let bad = [0x7F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let err = disassemble(&bad).unwrap_err();
        assert_eq!(err, BytecodeError::UnknownOpcode { opc: 0x7F });
    }

    /// OP_MUL_PERCENT / OP_LIMIT imm 越界 → BytecodeError 上抛。
    #[test]
    fn disassemble_rejects_imm_out_of_range() {
        // OP_MUL_PERCENT imm=0
        let mut bytes = [OP_MUL_PERCENT, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        bytes[4..8].copy_from_slice(&0i32.to_le_bytes());
        let err = disassemble(&bytes).unwrap_err();
        assert!(matches!(err, BytecodeError::MulPercentOutOfRange { .. }));

        // OP_LIMIT imm=0
        let mut bytes = [OP_LIMIT, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        bytes[4..8].copy_from_slice(&0i32.to_le_bytes());
        let err = disassemble(&bytes).unwrap_err();
        assert!(matches!(err, BytecodeError::LimitOutOfRange { .. }));
    }

    /// 空程序 → 空 Vec（verifier 仍会拒收，本函数只做"反汇编"，不替代 verifier）。
    #[test]
    fn disassemble_empty_returns_empty_vec() {
        let lines = disassemble(&[]).unwrap();
        assert!(lines.is_empty());
        let s = disassemble_to_string(&[]).unwrap();
        assert!(s.is_empty());
    }

    /// `disassemble_to_string` 把多行用 `\n` 连接。
    #[test]
    fn disassemble_to_string_joins_with_newline() {
        let bytes = sample_prog_bytes();
        let s = disassemble_to_string(&bytes).unwrap();
        assert_eq!(s.lines().count(), 6);
        assert!(s.contains("EXIT（程序终止）"));
    }

    /// 正常化函数：剥离空行 / 注释 / 尾随空白。
    #[test]
    fn normalize_lines_strips_comments_and_blank_lines() {
        let raw = [
            "# top-of-file comment",
            "",
            "OP_LOAD_PRICE r1, imm=4097   ",
            "  # indented comment",
            "OP_EXIT r0, value=0",
            "",
        ];
        let out = normalize_lines(&raw);
        assert_eq!(out.len(), 2);
        assert!(out[0].contains("OP_LOAD_PRICE"));
        assert!(out[1].contains("OP_EXIT"));
        assert!(!out[0].ends_with(' '));
    }

    /// 紧凑化：行内多空格压成单空格。
    #[test]
    fn normalize_lines_compact_collapses_internal_whitespace() {
        let raw = ["OP_LOAD_PRICE     r1,    imm=4097", "OP_EXIT    r0,   value=0"];
        let out = normalize_lines_compact(&raw);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], "OP_LOAD_PRICE r1, imm=4097");
        assert_eq!(out[1], "OP_EXIT r0, value=0");
    }

    /// 与未来 asm 文本的 round-trip 假设：先 normalize 期望文本 → 字节序列 → disassemble。
    ///
    /// 本测试**不**调用 task 18 的 assembler（尚未实现），而是用一个稳定的中介：
    /// 把期望的 disassembly 行解析回 Insn（手工一对一映射），验证「bytes → disasm」
    /// 与「手工重建的 bytes → disasm」字面一致 —— 即「disasm(asm(src)) == normalize(src)」
    /// 中 `asm` 由「手工 Insn 构造」代理实现的部分。
    #[test]
    fn disassemble_roundtrip_via_known_program_bytes() {
        // 这是 fixture「取价 → 查医保 → 按比例 → 累加 → 限价 → EXIT」的 canonical 形式，
        // 任何来源（手工 hex / 未来 assembler）只要字节序列相同，disassemble 输出字面一致。
        let canonical_lines = vec![
            "OP_LOAD_PRICE     r1, imm=4097",
            "OP_LOAD_INSURANCE r2, imm=4",
            "OP_MUL_PERCENT    r3, src=r2 imm=80",
            "OP_ADD            r3, src=r1",
            "OP_LIMIT          r3, src=r3 imm=50000",
            "EXIT（程序终止）    r0, value=0",
        ];

        let bytes = sample_prog_bytes();
        let actual = disassemble(&bytes).unwrap();
        let actual_compact = normalize_lines_compact(&actual);
        let canonical_compact = normalize_lines_compact(&canonical_lines);

        assert_eq!(actual_compact, canonical_compact);
    }

    /// 跳转偏移负值正确显示：覆盖向后跳转场景。
    #[test]
    fn disassemble_jmp_off_negative_renders_with_minus_sign() {
        let bytes = [
            Insn::new(OP_JMP, 0, 0, -1, 0).to_bytes(),
            Insn::new(OP_JEQ, 1, 0, -3, 0).to_bytes(),
            Insn::new(OP_EXIT, 0, 0, 0, 0).to_bytes(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<u8>>();

        let lines = disassemble(&bytes).unwrap();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("off=-1"));
        assert!(lines[1].contains("off=-3"));
    }

    /// 未知 opcode 走 `format_insn` 防御性分支：渲染为 `OP_UNKNOWN 0x??`。
    #[test]
    fn format_insn_falls_back_to_unknown_branch() {
        let insn = Insn::new(0x7F, 1, 2, 0, 0);
        let s = format_insn(&insn);
        assert!(s.starts_with("OP_UNKNOWN"));
        assert!(s.contains("0x7f") || s.contains("0x7F"));
    }
}