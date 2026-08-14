//! HIS 价表规则文本汇编解析器（`parse`）。
//!
//! 改自 `github_ref/rbpf/src/asm_parser.rs`：源产品用 `combine` 解析器组合子（`Parser` trait）
//! 做 eBPF 80+ opcode 的统一解析；本模块只服务 9 个 HIS 业务动作，且把"自由形态文本"压缩成
//! 一个强类型 [`ParsedInstruction`] 枚举，便于 [`assembler`] 直接消费。
//!
//! ## 设计要点
//!
//! 1. **行级状态机**：每行非空、非注释行按第一个 token（助记符）分发到对应的小解析器；
//!    解析失败返回 [`ParseError`] 含 **行号**，便于审计包按指令位置定位。
//! 2. **注释与指令头**：以 `#` 开头的行视为注释；其中 `# allow: ...` 形式被识别为字段白名单声明，
//!    解析后填入 [`ParsedProgram::allowlist`]。
//! 3. **标签容错**：操作数既支持 **位置写法** `r1, 2`，也支持 **标签写法** `dst=r1, field_id=2`；
//!    标签写法仅按标签名匹配位置，未识别的标签被忽略（保证 fixture 中"额外说明性标签"
//!    不会破坏解析）。同一位置的多种写法取最后一个有效值。
//! 4. **强类型输出**：9 个助记符各对应一个 [`ParsedInstruction`] 变体；变体字段与
//!    [`crate::bytecode::Insn`] 字段一一对应，assembler 一行 match 即可编码。
//!
//! ## 与 `disassembler` 的可逆契约
//!
//! `disassemble(assemble(parsed))` 与 `bytes_to_parsed` 配合后，得到的 [`ParsedInstruction`]
//! 序列与原始 `parsed` 在结构上等价（验证见 assembler 单测）。

use thiserror::Error;

/// 解析出的单条 HIS 业务动作指令。变体字段与 [`crate::bytecode::Insn`] 字段一一对应。
///
/// 与源 `github_ref/rbpf/src/asm_parser.rs::Instruction { name, operands }` 的"字符串名 +
/// 操作数向量"相比，本枚举是 **强类型** 的：每个助记符对应一个变体，编译器保证不会出现
/// "OP_ADD 后跟 3 个操作数" 这类不合法组合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedInstruction {
    /// `OP_LOAD_PRICE r{dst}, field_id={imm}` — 取价（按 field_id 查 RuleContext）
    LoadPrice { dst: u8, field_id: i32 },
    /// `OP_LOAD_INSURANCE r{dst}, item={imm}` — 查医保比例（按 item field_id）
    LoadInsurance { dst: u8, item: i32 },
    /// `OP_MUL_PERCENT r{dst}, src=r{src}, percent={imm}` — `r[dst] = r[src] * imm / 100`
    MulPercent { dst: u8, src: u8, percent: i32 },
    /// `OP_ADD r{dst}, src=r{src}` — `r[dst] += r[src]`
    Add { dst: u8, src: u8 },
    /// `OP_LIMIT r{dst}, src=r{src}, cap={imm}` — `r[dst] = min(r[src], imm)`
    Limit { dst: u8, src: u8, cap: i32 },
    /// `OP_JMP off={off}` — 无条件跳转
    Jmp { off: i16 },
    /// `OP_JEQ r{dst}, imm={imm}, off={off}` — `r[dst] == imm` 则跳转
    Jeq { dst: u8, imm: i32, off: i16 },
    /// `OP_CALL key={imm}` — 调用 helper
    Call { key: i32 },
    /// `OP_EXIT value={imm}` — 程序终止
    Exit { value: i32 },
}

/// 解析后的完整程序：白名单声明 + 指令序列。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedProgram {
    /// `# allow:` 头部声明的字段 ID 列表（升序去重）。
    pub allowlist: Vec<u32>,
    /// 解析后的指令序列。
    pub instructions: Vec<ParsedInstruction>,
}

/// 解析错误。`line` 字段让审计包直接落到具体行号。
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    /// 助记符无法识别（不在 9 个 HIS 业务动作内）。
    #[error("第 {line} 行：未知助记符 '{name}'（期望 OP_LOAD_PRICE / OP_LOAD_INSURANCE / OP_MUL_PERCENT / OP_ADD / OP_LIMIT / OP_JMP / OP_JEQ / OP_CALL / OP_EXIT）")]
    UnknownMnemonic { name: String, line: usize },

    /// 助记符后操作数数量不足。
    #[error("第 {line} 行：助记符 '{mnemonic}' 操作数不足（期望 {expected} 个，实得 {actual}）")]
    TooFewOperands {
        line: usize,
        mnemonic: String,
        expected: usize,
        actual: usize,
    },

    /// 寄存器号不在 0..=15 区间（HIS 业务动作寄存器集合 r0..=r5 + r10 帧指针保留）。
    #[error("第 {line} 行：寄存器号 {reg} 越界（期望 0..=15）")]
    RegisterOutOfRange { line: usize, reg: i64 },

    /// 寄存器 token 不符合 `r<digit>+` 形式。
    #[error("第 {line} 行：寄存器 token '{raw}' 非法（期望 r0..=r15）")]
    InvalidRegisterToken { line: usize, raw: String },

    /// 数值解析失败（非十进制 / 非 `0x` 十六进制）。
    #[error("第 {line} 行：数值 '{raw}' 解析失败")]
    InvalidNumber { line: usize, raw: String },

    /// `# allow:` 头部字段 ID 解析失败。
    #[error("字段白名单声明解析失败：'{raw}'（期望 '# allow: id1 id2 ...'，id 为正整数）")]
    AllowlistSyntax { raw: String },
}

// ======================== 公共解析入口 ========================

/// 把 HIS 价表规则文本解析为强类型 [`ParsedProgram`]。
///
/// 解析规则：
/// - 空行 / 纯空白行 跳过
/// - `# ...` 注释行 跳过；若内容是 `# allow: id1 id2 ...` 则作为白名单声明抽取
/// - 其他行视为指令行；首个 token 为助记符，后续 token 为操作数
///
/// 操作数支持两种写法：
/// - **位置写法**：`r1, 2`（第一个操作数为寄存器 / 立即数，逗号可有可无）
/// - **标签写法**：`dst=r1, field_id=2`（`name=value` 形式，`name` 仅作可读性提示，
///   按出现位置匹配；同一位置的多种写法取最后一个）
pub fn parse(src: &str) -> Result<ParsedProgram, ParseError> {
    let mut program = ParsedProgram::default();
    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // 注释行（含 `allow:` 头部抽取）
        if let Some(rest) = trimmed.strip_prefix('#') {
            let content = rest.trim();
            if let Some(ids_str) = content.strip_prefix("allow:") {
                program.allowlist = parse_allowlist(ids_str.trim())?;
            }
            continue;
        }

        // 指令行：先去掉行内注释（`#` 起，但跳过 hex literal 中的 `#`）
        let line = strip_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        let tokens = tokenize(line);
        if tokens.is_empty() {
            continue;
        }
        let mnem = tokens[0].clone();
        let rest = tokens[1..].to_vec();
        let insn = parse_instruction(&mnem, &rest, line_no)?;
        program.instructions.push(insn);
    }
    Ok(program)
}

// ======================== 头部 allowlist 解析 ========================

fn parse_allowlist(raw: &str) -> Result<Vec<u32>, ParseError> {
    let raw_owned = raw.to_string();
    let mut out = Vec::new();
    for tok in raw.split_whitespace() {
        // 跳过尾部注释 / 标点
        let tok = tok.trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != 'x' && c != 'X');
        if tok.is_empty() {
            continue;
        }
        let n: u32 = if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16)
                .map_err(|_| ParseError::AllowlistSyntax { raw: raw_owned.clone() })?
        } else {
            tok.parse::<u32>()
                .map_err(|_| ParseError::AllowlistSyntax { raw: raw_owned.clone() })?
        };
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out.sort_unstable();
    Ok(out)
}

// ======================== 行内注释剥离 ========================

/// 去掉行内 `#` 起的内容；保留 hex literal `0x..` 不被误切。
///
/// 简化规则：`#` 紧贴 **空格 / 行首 / 标点** 时视为注释标记；前一个字符为字母数字或
/// 下划线时（可能是十六进制 0xABC# 这种异常写法）保留。
fn strip_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] != b'#' {
            continue;
        }
        if i > 0 {
            let prev = bytes[i - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                continue;
            }
        }
        return &line[..i];
    }
    line
}

// ======================== 分词 ========================

/// 按空白拆 token；每个 token 去掉尾随逗号。
///
/// 故意不引入 `combine` 这类解析器组合子（HIS 语法只有 9 个助记符，手写分发足够清晰）。
fn tokenize(line: &str) -> Vec<String> {
    line.split_whitespace()
        .map(|t| t.trim_end_matches(',').to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

// ======================== 单条指令解析 ========================

fn parse_instruction(
    mnem: &str,
    operands: &[String],
    line_no: usize,
) -> Result<ParsedInstruction, ParseError> {
    match mnem {
        "OP_LOAD_PRICE" => {
            expect_operands(mnem, operands, 2, line_no)?;
            let dst = parse_register(&label_value(operands, 0, "dst", &[]), line_no)?;
            let field_id = parse_number(&label_value(operands, 1, "field_id", &[]), line_no)?;
            Ok(ParsedInstruction::LoadPrice { dst, field_id })
        }
        "OP_LOAD_INSURANCE" => {
            // 位置布局：dst, item(, [category])
            // 兼容 fixture 中的 `item=2 category=4` 形式：第三个标签被忽略
            expect_operands_min(mnem, operands, 2, line_no)?;
            let dst = parse_register(&label_value(operands, 0, "dst", &[]), line_no)?;
            let item = parse_number(&label_value(operands, 1, "item", &[]), line_no)?;
            Ok(ParsedInstruction::LoadInsurance { dst, item })
        }
        "OP_MUL_PERCENT" => {
            expect_operands(mnem, operands, 3, line_no)?;
            let dst = parse_register(&label_value(operands, 0, "dst", &[]), line_no)?;
            let src = parse_register(&label_value(operands, 1, "src", &["src1", "src2"]), line_no)?;
            let percent = parse_number(&label_value(operands, 2, "percent", &[]), line_no)?;
            Ok(ParsedInstruction::MulPercent {
                dst,
                src,
                percent,
            })
        }
        "OP_ADD" => {
            expect_operands(mnem, operands, 2, line_no)?;
            let dst = parse_register(&label_value(operands, 0, "dst", &[]), line_no)?;
            let src = parse_register(&label_value(operands, 1, "src", &["src1", "src2"]), line_no)?;
            Ok(ParsedInstruction::Add { dst, src })
        }
        "OP_LIMIT" => {
            expect_operands(mnem, operands, 3, line_no)?;
            let dst = parse_register(&label_value(operands, 0, "dst", &[]), line_no)?;
            let src = parse_register(&label_value(operands, 1, "src", &["src1", "src2"]), line_no)?;
            let cap = parse_number(&label_value(operands, 2, "cap", &[]), line_no)?;
            Ok(ParsedInstruction::Limit { dst, src, cap })
        }
        "OP_JMP" => {
            expect_operands(mnem, operands, 1, line_no)?;
            let off = parse_signed(&label_value(operands, 0, "off", &[]), line_no)?;
            let off = i16::try_from(off).map_err(|_| ParseError::InvalidNumber {
                line: line_no,
                raw: operands[0].clone(),
            })?;
            Ok(ParsedInstruction::Jmp { off })
        }
        "OP_JEQ" => {
            expect_operands(mnem, operands, 3, line_no)?;
            let dst = parse_register(&label_value(operands, 0, "dst", &[]), line_no)?;
            let imm = parse_number(&label_value(operands, 1, "imm", &[]), line_no)?;
            let off = parse_signed(&label_value(operands, 2, "off", &[]), line_no)?;
            let off = i16::try_from(off).map_err(|_| ParseError::InvalidNumber {
                line: line_no,
                raw: operands[2].clone(),
            })?;
            Ok(ParsedInstruction::Jeq { dst, imm, off })
        }
        "OP_CALL" => {
            expect_operands(mnem, operands, 1, line_no)?;
            // 兼容 fixture 中的 `key=3 arg1=1 arg2=0 ...` 形式：arg* 标签说明被忽略
            let key = parse_number(&label_value(operands, 0, "key", &["arg1", "arg2", "arg3", "arg4"]), line_no)?;
            Ok(ParsedInstruction::Call { key })
        }
        "OP_EXIT" => {
            expect_operands(mnem, operands, 1, line_no)?;
            let value = parse_number(&label_value(operands, 0, "value", &[]), line_no)?;
            Ok(ParsedInstruction::Exit { value })
        }
        other => Err(ParseError::UnknownMnemonic {
            name: other.to_string(),
            line: line_no,
        }),
    }
}

/// 取第 `idx` 个操作数；若 token 含 `=` 则按 **预期标签名**（或备选标签）匹配，
/// 否则按位置返回。
///
/// **首个匹配优先**（`first match wins`）：fixture 中出现多个同名变体（如 `src1` /
/// `src2` 都视为 `src` 的备选）时取靠前的，避免后位标签覆盖前位。
fn label_value(operands: &[String], idx: usize, expected_label: &str, alt_labels: &[&str]) -> String {
    let positional = operands.get(idx).cloned().unwrap_or_default();
    for tok in operands {
        if let Some((label, value)) = tok.split_once('=') {
            if label == expected_label || alt_labels.contains(&label) {
                return value.to_string();
            }
        }
    }
    positional
}

fn expect_operands(mnem: &str, ops: &[String], n: usize, line_no: usize) -> Result<(), ParseError> {
    // 操作数总数（位置写法 + 标签写法都计入）。`OP_LOAD_INSURANCE` 的 fixture 中
    // 有 `dst=r1, item=2 category=4` 三段，全标签写法也算 3 个操作数。
    let total = count_operands(ops);
    if total < n {
        return Err(ParseError::TooFewOperands {
            line: line_no,
            mnemonic: mnem.to_string(),
            expected: n,
            actual: total,
        });
    }
    Ok(())
}

fn expect_operands_min(mnem: &str, ops: &[String], n: usize, line_no: usize) -> Result<(), ParseError> {
    let total = count_operands(ops);
    if total < n {
        return Err(ParseError::TooFewOperands {
            line: line_no,
            mnemonic: mnem.to_string(),
            expected: n,
            actual: total,
        });
    }
    Ok(())
}

/// 操作数计数：位置写法（`r1`, `42`）+ 标签写法（`dst=r1`, `field_id=2`）都计入。
fn count_operands(ops: &[String]) -> usize {
    ops.len()
}

fn parse_register(tok: &str, line_no: usize) -> Result<u8, ParseError> {
    let raw = tok.to_string();
    if !tok.starts_with('r') || tok.len() < 2 {
        return Err(ParseError::InvalidRegisterToken { line: line_no, raw });
    }
    let num_str = &tok[1..];
    let n: i64 = num_str.parse().map_err(|_| ParseError::InvalidRegisterToken {
        line: line_no,
        raw: raw.clone(),
    })?;
    if !(0..=15).contains(&n) {
        return Err(ParseError::RegisterOutOfRange { line: line_no, reg: n });
    }
    Ok(n as u8)
}

fn parse_number(tok: &str, line_no: usize) -> Result<i32, ParseError> {
    let raw = tok.to_string();
    let v: i64 = if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).map_err(|_| ParseError::InvalidNumber {
            line: line_no,
            raw: raw.clone(),
        })?
    } else {
        tok.parse::<i64>()
            .map_err(|_| ParseError::InvalidNumber {
                line: line_no,
                raw: raw.clone(),
            })?
    };
    i32::try_from(v).map_err(|_| ParseError::InvalidNumber {
        line: line_no,
        raw: raw.clone(),
    })
}

fn parse_signed(tok: &str, line_no: usize) -> Result<i64, ParseError> {
    let raw = tok.to_string();
    let v: i64 = if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        // 十六进制字面量允许带符号
        let (sign, digits) = if let Some(rest) = hex.strip_prefix('-') {
            (-1i64, rest)
        } else if let Some(rest) = hex.strip_prefix('+') {
            (1i64, rest)
        } else {
            (1i64, hex)
        };
        let n = i64::from_str_radix(digits, 16).map_err(|_| ParseError::InvalidNumber {
            line: line_no,
            raw: raw.clone(),
        })?;
        sign * n
    } else {
        tok.parse::<i64>()
            .map_err(|_| ParseError::InvalidNumber {
                line: line_no,
                raw: raw.clone(),
            })?
    };
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------------- tokenize / strip_inline_comment ----------------

    #[test]
    fn tokenize_strips_trailing_commas() {
        let toks = tokenize("OP_LOAD_PRICE r1, 2");
        assert_eq!(toks, vec!["OP_LOAD_PRICE", "r1", "2"]);
        let toks = tokenize("OP_LOAD_PRICE, r1, 2,");
        assert_eq!(toks, vec!["OP_LOAD_PRICE", "r1", "2"]);
    }

    #[test]
    fn strip_inline_comment_skips_line_start_and_skips_hash_after_space() {
        assert_eq!(strip_inline_comment("hello # world"), "hello ");
        assert_eq!(strip_inline_comment("# whole line"), "");
        assert_eq!(strip_inline_comment("OP_LOAD_PRICE r1 # take"), "OP_LOAD_PRICE r1 ");
        // hex literal 后紧跟 #（中间无空格）保持原样返回，避免误切 hex 中的 #：
        assert_eq!(strip_inline_comment("mov 0xA#comment"), "mov 0xA#comment");
    }

    // ---------------- allowlist 头部 ----------------

    #[test]
    fn allowlist_parses_and_dedups() {
        let ids = parse_allowlist("2 3 4 5 2").unwrap();
        assert_eq!(ids, vec![2, 3, 4, 5]);
    }

    #[test]
    fn allowlist_parses_hex_and_dec() {
        let ids = parse_allowlist("0x02 3 0x04").unwrap();
        assert_eq!(ids, vec![2, 3, 4]);
    }

    #[test]
    fn allowlist_empty_returns_empty() {
        let ids = parse_allowlist("").unwrap();
        assert!(ids.is_empty());
        let ids = parse_allowlist("   ").unwrap();
        assert!(ids.is_empty());
    }

    #[test]
    fn allowlist_invalid_number_rejected() {
        let err = parse_allowlist("2 abc 4").unwrap_err();
        assert!(matches!(err, ParseError::AllowlistSyntax { .. }));
    }

    // ---------------- parse 基本助记符 ----------------

    #[test]
    fn parse_load_price_canonical_and_labeled() {
        let src = "OP_LOAD_PRICE r1, 2";
        let p = parse(src).unwrap();
        assert_eq!(
            p.instructions,
            vec![ParsedInstruction::LoadPrice { dst: 1, field_id: 2 }]
        );

        let src = "OP_LOAD_PRICE dst=r1, field_id=2";
        let p = parse(src).unwrap();
        assert_eq!(
            p.instructions,
            vec![ParsedInstruction::LoadPrice { dst: 1, field_id: 2 }]
        );
    }

    #[test]
    fn parse_load_insurance_ignores_extra_category_label() {
        // fixture 中的写法：item=2 category=4，第三个标签被忽略（byte 格式无位置）
        let src = "OP_LOAD_INSURANCE r2, item=2 category=4";
        let p = parse(src).unwrap();
        assert_eq!(
            p.instructions,
            vec![ParsedInstruction::LoadInsurance { dst: 2, item: 2 }]
        );
    }

    #[test]
    fn parse_mul_percent_with_src_label() {
        let src = "OP_MUL_PERCENT r3, src=r2, percent=80";
        let p = parse(src).unwrap();
        assert_eq!(
            p.instructions,
            vec![ParsedInstruction::MulPercent {
                dst: 3,
                src: 2,
                percent: 80,
            }]
        );
    }

    #[test]
    fn parse_add_no_labels() {
        let src = "OP_ADD r3, r1";
        let p = parse(src).unwrap();
        assert_eq!(
            p.instructions,
            vec![ParsedInstruction::Add { dst: 3, src: 1 }]
        );
    }

    #[test]
    fn parse_limit_with_cap_label() {
        let src = "OP_LIMIT r0, src=r0, cap=50000";
        let p = parse(src).unwrap();
        assert_eq!(
            p.instructions,
            vec![ParsedInstruction::Limit {
                dst: 0,
                src: 0,
                cap: 50000,
            }]
        );
    }

    #[test]
    fn parse_jmp_off_accepts_negative() {
        let src = "OP_JMP off=-2";
        let p = parse(src).unwrap();
        assert_eq!(p.instructions, vec![ParsedInstruction::Jmp { off: -2 }]);
    }

    #[test]
    fn parse_jeq_three_operands() {
        let src = "OP_JEQ r1, imm=0, off=2";
        let p = parse(src).unwrap();
        assert_eq!(
            p.instructions,
            vec![ParsedInstruction::Jeq {
                dst: 1,
                imm: 0,
                off: 2,
            }]
        );
    }

    #[test]
    fn parse_call_key() {
        let src = "OP_CALL key=3";
        let p = parse(src).unwrap();
        assert_eq!(p.instructions, vec![ParsedInstruction::Call { key: 3 }]);
    }

    #[test]
    fn parse_exit_value() {
        let src = "OP_EXIT value=0";
        let p = parse(src).unwrap();
        assert_eq!(p.instructions, vec![ParsedInstruction::Exit { value: 0 }]);
    }

    // ---------------- parse 注释 / allowlist 头部 ----------------

    #[test]
    fn parse_collects_allowlist_header_and_skips_other_comments() {
        let src = "# 顶部注释：取价规则\n\
                   # allow: 2 3 4 5\n\
                   # 又一个普通注释\n\
                   OP_LOAD_PRICE r1, 2\n\
                   # 行内注释行\n\
                   OP_EXIT value=0\n";
        let p = parse(src).unwrap();
        assert_eq!(p.allowlist, vec![2, 3, 4, 5]);
        assert_eq!(p.instructions.len(), 2);
    }

    #[test]
    fn parse_strips_inline_comment() {
        let src = "OP_LOAD_PRICE r1, 2  # 这是行内注释";
        let p = parse(src).unwrap();
        assert_eq!(
            p.instructions,
            vec![ParsedInstruction::LoadPrice { dst: 1, field_id: 2 }]
        );
    }

    // ---------------- parse 错误处理 ----------------

    #[test]
    fn parse_unknown_mnemonic_rejected() {
        let src = "OP_FOO r1, 2";
        let err = parse(src).unwrap_err();
        match err {
            ParseError::UnknownMnemonic { name, line } => {
                assert_eq!(name, "OP_FOO");
                assert_eq!(line, 1);
            }
            other => panic!("期望 UnknownMnemonic，实得 {other:?}"),
        }
    }

    #[test]
    fn parse_too_few_operands_rejected() {
        let src = "OP_LOAD_PRICE r1";
        let err = parse(src).unwrap_err();
        assert!(matches!(err, ParseError::TooFewOperands { .. }));
    }

    #[test]
    fn parse_register_out_of_range_rejected() {
        let src = "OP_LOAD_PRICE r99, 2";
        let err = parse(src).unwrap_err();
        assert!(matches!(err, ParseError::RegisterOutOfRange { .. }));
    }

    #[test]
    fn parse_invalid_register_token_rejected() {
        let src = "OP_LOAD_PRICE R1, 2"; // 大写 R 不接受
        let err = parse(src).unwrap_err();
        assert!(matches!(err, ParseError::InvalidRegisterToken { .. }));
    }

    #[test]
    fn parse_invalid_number_rejected() {
        let src = "OP_LOAD_PRICE r1, abc";
        let err = parse(src).unwrap_err();
        assert!(matches!(err, ParseError::InvalidNumber { .. }));
    }

    #[test]
    fn parse_register_error_line_number_correct() {
        let src = "OP_LOAD_PRICE r1, 2\n\
                   OP_LOAD_INSURANCE r99, 3\n";
        let err = parse(src).unwrap_err();
        match err {
            ParseError::RegisterOutOfRange { line, reg } => {
                assert_eq!(line, 2);
                assert_eq!(reg, 99);
            }
            other => panic!("期望 RegisterOutOfRange，实得 {other:?}"),
        }
    }

    #[test]
    fn parse_hex_operands_accepted() {
        let src = "OP_JEQ r1, 0x0, 0x2A";
        let p = parse(src).unwrap();
        assert_eq!(
            p.instructions,
            vec![ParsedInstruction::Jeq {
                dst: 1,
                imm: 0,
                off: 42,
            }]
        );
    }

    // ---------------- fixture 端到端 ----------------

    #[test]
    fn parse_fixture_file_yields_six_instructions_with_allowlist() {
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests")
                .join("fixtures")
                .join("sample_rule.charge.txt"),
        )
        .expect("fixture 存在");
        let p = parse(&src).expect("fixture 应被解析");
        assert_eq!(p.allowlist, vec![2, 3, 4, 5]);
        assert_eq!(p.instructions.len(), 6);
        // 第 1 条：取价（按 item_code 字段 2）
        assert!(matches!(
            p.instructions[0],
            ParsedInstruction::LoadPrice { dst: 1, field_id: 2 }
        ));
        // 最后一条：EXIT
        assert!(matches!(p.instructions[5], ParsedInstruction::Exit { .. }));
    }
}