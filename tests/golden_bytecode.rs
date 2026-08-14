//! Golden 单元测试 — 字节码核心 round-trip 闭环。
//!
//! 用 `insta` snapshot 固化 `tests/fixtures/sample_rule.charge.txt` 的：
//!   (a) `parse → assemble` 字节序列（8 字节定长指令）
//!   (b) `disassemble` 输出的人类可读字符串
//!   (c) `bytes_to_parsed` 反向解析后的 `ParsedInstruction` 序列
//!
//! 任何格式变动都需要**人工** `cargo insta review` 重新接受 snapshot，避免
//! 字段拼写 / 渲染顺序意外回归。spec.md 中"字节码 round-trip（insta snapshot）" 闭环
//! 在本测试文件中落地。
//!
//! 与 github_ref/rbpf 对照：
//!   * 源产品 disasm/asm 用 HashMap<String, (InstructionType, u8)> 运行时查表；
//!     本实现 match 分发 + insta snapshot，编译期固化。
//!   * 源产品 round-trip 校验散落在各模块；本测试集中到 golden_bytecode.rs 单一文件。

use std::path::PathBuf;

use his_pricing_rule_sandbox::bytecode::{
    assembler::{assemble, assemble_source, bytes_to_parsed},
    disassembler::{disassemble_to_string, normalize_lines},
};

fn fixture_path() -> PathBuf {
    // CARGO_MANIFEST_DIR = project root (his-pricing-rule-sandbox/)；fixtures 在 tests/fixtures/
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .expect("CARGO_MANIFEST_DIR 未设置（必须通过 cargo test 启动）");
    PathBuf::from(manifest_dir)
        .join("tests")
        .join("fixtures")
        .join("sample_rule.charge.txt")
}

/// 1. fixture 文件存在性 sanity check（防止 fixture 被误删）
#[test]
fn fixture_file_exists() {
    let p = fixture_path();
    assert!(
        p.exists(),
        "fixture 文件不存在：{:?}（运行前请确认 tests/fixtures/sample_rule.charge.txt 已就位）",
        p
    );
}

/// 2. parse → assemble 闭环：fixture 文本 → 字节序列（golden snapshot）
///
/// 这个 snapshot 一旦落定，`assembler::assemble` 的输出字节就锁死。
/// 任何字节布局变动都会被 insta 拒收。
#[test]
fn golden_assemble_charge_rule_bytes() {
    let src = std::fs::read_to_string(fixture_path()).expect("读取 fixture 失败");
    let (program, bytes) =
        assemble_source(&src).expect("parse + assemble 应成功（fixture 是已知合法文本）");

    // Sanity：白名单头部被解析（4 字段）
    assert_eq!(program.allowlist, vec![2, 3, 4, 5]);

    // Sanity：6 条指令（5 业务 + 1 EXIT 收尾）
    assert_eq!(program.instructions.len(), 6);

    // 字节级 golden snapshot
    insta::assert_yaml_snapshot!("charge_rule_bytes", bytes);
}

/// 3. disassemble 渲染：字节序列 → 人类可读字符串（golden snapshot）
///
/// 审计包导出与排错都依赖 disasm 文本；渲染格式落定后不可随意变动。
#[test]
fn golden_disassemble_charge_rule_text() {
    let src = std::fs::read_to_string(fixture_path()).expect("读取 fixture 失败");
    let (_, bytes) = assemble_source(&src).expect("parse + assemble 应成功");

    let disasm = disassemble_to_string(&bytes).expect("disassemble 应成功（刚 assemble 出来的合法字节）");

    insta::assert_yaml_snapshot!("charge_rule_disasm", disasm);
}

/// 4. 结构 round-trip：bytes_to_parsed(assemble(parsed)) == parsed
///
/// 这是「文本 → 字节 ↔ 强类型」端到端闭环；任一环节错位会被这个测试抓住。
/// 不走 snapshot —— 直接比对 `Vec<ParsedInstruction>` 的 PartialEq。
#[test]
fn golden_roundtrip_bytes_to_parsed_struct_eq() {
    let src = std::fs::read_to_string(fixture_path()).expect("读取 fixture 失败");
    let (program, bytes) = assemble_source(&src).expect("parse + assemble 应成功");

    // 反向：字节 → 强类型
    let parsed_back = bytes_to_parsed(&bytes).expect("bytes_to_parsed 应成功（刚 assemble 出来的合法字节）");

    // 与原文解析结果强类型等价
    assert_eq!(
        parsed_back, program.instructions,
        "bytes_to_parsed(assemble(parsed)) 应与原 parsed 等价"
    );
}

/// 5. 文本 round-trip（disasm → normalize）vs fixture canonical 行
///
/// disassemble 输出与「自由形态 fixture 文本」字面不一致是**预期**行为：
///   - disassemble 使用**位置写法**（`OP_LOAD_PRICE r1, imm=2`），
///     即「dst 寄存器 + imm 立即数」的最小化渲染。
///   - fixture 使用**标签写法**（`OP_LOAD_PRICE r1, field_id=2 version=3`），
///     把 imm 拆分为多个说明性标签便于人眼阅读。
///
/// 本测试守住两点不变量：
///   (a) disasm 行数 == fixture canonical 行数（指令条数一致）
///   (b) 每行 disasm 的助记符（首 token）与 fixture 对应行助记符一致
#[test]
fn golden_roundtrip_disasm_matches_fixture_mnemonics() {
    let src = std::fs::read_to_string(fixture_path()).expect("读取 fixture 失败");
    let (_, bytes) = assemble_source(&src).expect("parse + assemble 应成功");

    // 反向：字节 → disasm
    let disasm_lines: Vec<String> = disassemble_to_string(&bytes)
        .expect("disassemble 应成功")
        .lines()
        .map(|s| s.to_string())
        .collect();

    // fixture canonical 行：normalize 剥离注释 + 空行 + 收尾空白
    let fixture_lines: Vec<String> = normalize_lines(&src.lines().collect::<Vec<_>>());

    // (a) 行数一致
    assert_eq!(
        disasm_lines.len(),
        fixture_lines.len(),
        "disasm 行数应等于 fixture canonical 行数"
    );

    // (b) 助记符（首 token）逐行一致
    for (i, (disasm_line, fixture_line)) in
        disasm_lines.iter().zip(fixture_lines.iter()).enumerate()
    {
        let disasm_mnem = disasm_line.split_whitespace().next().unwrap_or("");
        let fixture_mnem = fixture_line.split_whitespace().next().unwrap_or("");
        // disasm 的 OP_EXIT 渲染为 "EXIT（程序终止）"；fixture 用 "OP_EXIT"
        let normalized_disasm_mnem = if disasm_mnem == "EXIT（程序终止）" {
            "OP_EXIT"
        } else {
            disasm_mnem
        };
        assert_eq!(
            normalized_disasm_mnem, fixture_mnem,
            "第 {i} 行助记符不一致：disasm={disasm_line:?} vs fixture={fixture_line:?}"
        );
    }
}

/// 与 disassembler::normalize_lines 同形但额外把行内连续空白压为单空格。
/// 与 github_ref/rbpf/src/disassembler.rs 的 `pad_insn` 思路对齐：
/// 源产品按列对齐渲染，本实现通过 compact 让 fixture 文本与 disasm 文本可逐行匹配。
#[allow(dead_code)]
fn normalize_lines_compact<S: AsRef<str>>(lines: &[S]) -> Vec<String> {
    use crate::normalize_helper::collapse;
    // 延迟到下面那个 helper 模块，避免在本测试文件内重复定义
    lines
        .iter()
        .map(|s| collapse(s.as_ref()))
        .collect()
}

#[allow(dead_code)]
mod normalize_helper {
    /// 把字符串中任意连续空白字符（空格 / 制表符）压为单空格。
    /// 中文 / 数字 / 英文 / 标点不变；只折叠 ASCII 空白。
    pub fn collapse(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut in_ws = false;
        for ch in s.chars() {
            if ch.is_ascii_whitespace() {
                if !in_ws {
                    out.push(' ');
                    in_ws = true;
                }
            } else {
                out.push(ch);
                in_ws = false;
            }
        }
        out.trim().to_string()
    }
}

/// 6. assemble + bytes_to_parsed 互逆（首匹配 / 末匹配都覆盖）
///
/// 任一 opcode 都验证：assemble 后的字节，bytes_to_parsed 回来后字段不变。
#[test]
fn golden_each_opcode_roundtrip_via_bytes_to_parsed() {
    use his_pricing_rule_sandbox::bytecode::asm_parser::ParsedInstruction;
    use his_pricing_rule_sandbox::bytecode::{
        OP_ADD, OP_CALL, OP_EXIT, OP_JEQ, OP_JMP, OP_LIMIT, OP_LOAD_INSURANCE, OP_LOAD_PRICE,
        OP_MUL_PERCENT,
    };

    let cases = vec![
        ParsedInstruction::LoadPrice { dst: 1, field_id: 2 },
        ParsedInstruction::LoadInsurance { dst: 2, item: 2 },
        ParsedInstruction::MulPercent { dst: 0, src: 1, percent: 80 },
        ParsedInstruction::Add { dst: 3, src: 1 },
        ParsedInstruction::Limit { dst: 3, src: 3, cap: 50_000 },
        ParsedInstruction::Jmp { off: 4 },
        ParsedInstruction::Jeq { dst: 1, imm: 0, off: 2 },
        ParsedInstruction::Call { key: 4 },
        ParsedInstruction::Exit { value: 0 },
    ];

    // Sanity：覆盖全部 9 个 HIS 业务动作
    assert_eq!(cases.len(), 9);

    for p in &cases {
        let bytes = assemble(std::slice::from_ref(p)).expect("assemble 应成功（合法 parsed）");
        assert_eq!(
            bytes.len(),
            8,
            "每条指令 8 字节定长；实际 {} 字节",
            bytes.len()
        );
        let back = bytes_to_parsed(&bytes).expect("bytes_to_parsed 应成功");
        assert_eq!(back.len(), 1, "应解回 1 条 ParsedInstruction");
        assert_eq!(
            &back[0], p,
            "round-trip 字段不一致：{p:?} → bytes → {back:?}"
        );
    }

    // sanity check on opcode constants used
    let _ = (OP_LOAD_PRICE, OP_LOAD_INSURANCE, OP_MUL_PERCENT, OP_ADD, OP_LIMIT,
            OP_JMP, OP_JEQ, OP_CALL, OP_EXIT);
}