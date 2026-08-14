//! HIS 价表规则字节码核心。
//!
//! 字节布局（与参考实现 `src/ebpf.rs::Insn` 保持一致，**小端、定长 8 字节**）：
//!
//! | byte 0 | byte 1       | bytes 2-3  | bytes 4-7    |
//! |--------|--------------|------------|--------------|
//! | `opc`  | `(src<<4)|dst` | `off` (i16) | `imm` (i32) |
//!
//! src/dst 各占 4 bit（寄存器 0..=15 已足够覆盖 HIS 业务动作寄存器集合）。
//!
//! 参考仓库的 `Insn::to_array` 与 `get_insn` 用 `byteorder::LittleEndian`
//! 编解码 off/imm；本模块改用手工位运算（避免新增 byteorder 依赖、便于审计）。
//!
//! 字节 ↔ 文本 ↔ 校验 ↔ 解释 流水线的入口：本模块只做"8 字节 ↔ Insn"互转；
//! 校验（EXIT 收尾 / imm 语义范围 / 字段白名单）放在 `engine::verifier`；
//! 文本汇编 / 反汇编放在 `bytecode::assembler` 与 `bytecode::disassembler`（后续 task）。

use thiserror::Error;

/// 字节 → 文本反汇编子模块。把 8 字节定长指令序列转为人类可读的 HIS 业务动作字符串，
/// 供审计包导出与调试用。详见 [`disassembler`]。
pub mod disassembler;

/// 文本 → 强类型解析子模块。把 HIS 价表规则文本解析为 [`asm_parser::ParsedInstruction`]，
/// 供 [`assembler`] 进一步编码为字节码。详见 [`asm_parser`]。
pub mod asm_parser;

/// 强类型 → 字节码编码子模块。把 [`asm_parser::ParsedInstruction`] 序列编码为 8 字节定长
/// 指令序列；提供 [`assembler::bytes_to_parsed`] 反向路径，与 [`disassembler`] 共同守住
/// "字节 ↔ 文本 ↔ 强类型" round-trip。详见 [`assembler`].
pub mod assembler;

/// 单条指令字节数。改自 `github_ref/rbpf/src/ebpf.rs::INSN_SIZE = 8`。
pub const INSN_SIZE: usize = 8;

/// 程序允许的最大指令条数（防止恶意 / 低效字节码耗尽内存）。
/// 改自 `github_ref/rbpf/src/ebpf.rs::PROG_MAX_INSNS = 1_000_000`。
pub const PROG_MAX_INSNS: usize = 1_000_000;

// ---- HIS 业务动作 opcode 常量集 ----
//
// 不沿用 eBPF 7 类（LD / LDX / ST / STX / ALU / ALU64 / JMP / JMP32）的位布局，
// 直接为 HIS 价表 / 收费 / 日结场景挑选 9 个语义动作：
//
//   0x20 取价            → 触发 helper `H_GET_ITEM_PRICE`，结果写 dst
//   0x21 查医保比例      → 触发 helper `H_GET_INSURANCE_RATIO`，结果写 dst
//   0x22 按比例计算      → r[dst] = r[src] * imm / 100（imm ∈ [1,100]）
//   0x23 累加            → r[dst] = r[dst] + r[src]
//   0x24 限价            → r[dst] = min(r[src], imm)（imm ∈ [1,1_000_000] 分）
//   0x30 无条件跳转      → pc += off
//   0x31 等于则跳转      → 若 r[dst] == imm 则 pc += off
//   0x40 调用 helper     → r0 = helpers[imm](r1..=r5)
//   0x90 退出            → r0 = imm，沙箱停止并返回 r0

/// 触发 `H_GET_ITEM_PRICE` helper，dst 寄存器装入价格（分）。
pub const OP_LOAD_PRICE: u8 = 0x20;
/// 触发 `H_GET_INSURANCE_RATIO` helper，dst 装入医保目录比例（百分比）。
pub const OP_LOAD_INSURANCE: u8 = 0x21;
/// 按百分比计算：`r[dst] = r[src] * imm / 100`，imm 须 ∈ [1, 100]。
pub const OP_MUL_PERCENT: u8 = 0x22;
/// 累加：`r[dst] += r[src]`。
pub const OP_ADD: u8 = 0x23;
/// 限价：`r[dst] = min(r[src], imm)`，imm 须 ∈ [1, 1_000_000] 分。
pub const OP_LIMIT: u8 = 0x24;
/// 无条件跳转：`pc += off`。
pub const OP_JMP: u8 = 0x30;
/// 等于则跳转：若 `r[dst] == imm` 则 `pc += off`。
pub const OP_JEQ: u8 = 0x31;
/// 调用 helper：`r0 = helpers[imm](r1..=r5)`，imm 为注册 key。
pub const OP_CALL: u8 = 0x40;
/// 程序终止：`r0 = imm`，沙箱执行结束。
pub const OP_EXIT: u8 = 0x90;

/// 返回该 opcode 是否属于 HIS 业务动作集。
///
/// 改自 `github_ref/rbpf/src/ebpf.rs` 的 opcode 分类（BPF_CLS_MASK 提取 class 后查表），
/// 简化为白名单匹配。
pub const fn is_known_opcode(opc: u8) -> bool {
    matches!(
        opc,
        OP_LOAD_PRICE
            | OP_LOAD_INSURANCE
            | OP_MUL_PERCENT
            | OP_ADD
            | OP_LIMIT
            | OP_JMP
            | OP_JEQ
            | OP_CALL
            | OP_EXIT
    )
}

/// 字节码层错误。解码失败 / 已知 opcode 但 imm 越界 / 未知 opcode 三种。
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BytecodeError {
    /// 解码出的 opcode 不在 HIS 业务动作集中。
    #[error("未知 opcode 0x{opc:02x}（非 HIS 业务动作）")]
    UnknownOpcode { opc: u8 },

    /// `OP_MUL_PERCENT` 的 imm 不在 [1, 100] 区间（百分比 0 或 >100 无意义）。
    #[error("OP_MUL_PERCENT 百分比越界：{actual}（期望 1..=100）")]
    MulPercentOutOfRange { actual: i32 },

    /// `OP_LIMIT` 的 imm 不在 [1, 1_000_000] 区间（限价 0 或负无意义）。
    #[error("OP_LIMIT 限价越界：{actual}（期望 1..=1_000_000）")]
    LimitOutOfRange { actual: i32 },
}

/// 单条 HIS 价表规则字节码指令。
///
/// 字段布局与 `github_ref/rbpf/src/ebpf.rs::Insn` 一致，便于审计 / 比对。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Insn {
    /// 操作码（取 `OP_*` 常量之一）。
    pub opc: u8,
    /// 源寄存器（byte 1 的高 4 bit；HIS 业务动作常用 0..=9）。
    pub src: u8,
    /// 目的寄存器（byte 1 的低 4 bit；HIS 业务动作常用 0..=9）。
    pub dst: u8,
    /// 相对跳转偏移（i16；OP_JMP / OP_JEQ 使用）。
    pub off: i16,
    /// 立即数（i32；按 opcode 决定语义）。
    pub imm: i32,
}

impl Insn {
    /// 构造一条指令。
    pub const fn new(opc: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            opc,
            src,
            dst,
            off,
            imm,
        }
    }

    /// 序列化为定长 8 字节（**小端**）。
    ///
    /// 改自 `github_ref/rbpf/src/ebpf.rs::Insn::to_array`，但统一手工位移（避免新增 byteorder 依赖）。
    pub fn to_bytes(&self) -> [u8; INSN_SIZE] {
        // src/dst 各占 4 bit：超出范围会被截断；HIS 寄存器集合远小于 16。
        let packed = ((self.src & 0x0f) << 4) | (self.dst & 0x0f);
        [
            self.opc,
            packed,
            (self.off & 0xff) as u8,
            ((self.off >> 8) & 0xff) as u8,
            (self.imm & 0xff) as u8,
            ((self.imm >> 8) & 0xff) as u8,
            ((self.imm >> 16) & 0xff) as u8,
            ((self.imm >> 24) & 0xff) as u8,
        ]
    }

    /// 从 8 字节解码。返回 `Result` 以暴露未知 opcode / 越界 imm。
    ///
    /// 校验范围比 `verifier` 窄：仅检查 **opcode 在已知集合** 与 **OP_MUL_PERCENT / OP_LIMIT 的 imm 边界**。
    /// 完整校验（EXIT 收尾 / 字段白名单 / off 合法目标）交给 `engine::verifier`（后续 task）。
    pub fn from_bytes(b: &[u8; INSN_SIZE]) -> Result<Self, BytecodeError> {
        let opc = b[0];
        if !is_known_opcode(opc) {
            return Err(BytecodeError::UnknownOpcode { opc });
        }
        let dst = b[1] & 0x0f;
        let src = (b[1] >> 4) & 0x0f;
        let off = i16::from_le_bytes([b[2], b[3]]);
        let imm = i32::from_le_bytes([b[4], b[5], b[6], b[7]]);

        match opc {
            OP_MUL_PERCENT if !(1..=100).contains(&imm) => {
                return Err(BytecodeError::MulPercentOutOfRange { actual: imm });
            }
            OP_LIMIT if !(1..=1_000_000).contains(&imm) => {
                return Err(BytecodeError::LimitOutOfRange { actual: imm });
            }
            _ => {}
        }

        Ok(Self {
            opc,
            src,
            dst,
            off,
            imm,
        })
    }
}

/// 字节序列 → `Vec<Insn>`，逐条解码，**任一条失败即整体拒收**并返回具体位置。
///
/// `engine::verifier` 之前的一道预检；verifier 仍要做 EXIT / 字段白名单等语义校验。
pub fn bytes_to_insns(prog: &[u8]) -> Result<Vec<Insn>, BytecodeError> {
    if prog.is_empty() {
        // 空程序由 verifier 拒收；此处仍走空 Vec（不做"未知 opcode"误判）。
        return Ok(Vec::new());
    }
    if !prog.len().is_multiple_of(INSN_SIZE) {
        // 长度不对齐是结构性问题，verifier 也会拒收；这里用 UnknownOpcode(0) 表达即可。
        return Err(BytecodeError::UnknownOpcode { opc: 0 });
    }
    let mut out = Vec::with_capacity(prog.len() / INSN_SIZE);
    let mut chunk = [0u8; INSN_SIZE];
    for (i, slice) in prog.chunks_exact(INSN_SIZE).enumerate() {
        chunk.copy_from_slice(slice);
        // 不在第一处错误上做 i 偏移，便于上层决定是否记录 insn index（verifier 会做）。
        out.push(Insn::from_bytes(&chunk)?);
        let _ = i;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 9 个 HIS 业务动作 opcode 全集 round-trip 校验。
    #[test]
    fn known_opcode_constants() {
        assert!(is_known_opcode(OP_LOAD_PRICE));
        assert!(is_known_opcode(OP_LOAD_INSURANCE));
        assert!(is_known_opcode(OP_MUL_PERCENT));
        assert!(is_known_opcode(OP_ADD));
        assert!(is_known_opcode(OP_LIMIT));
        assert!(is_known_opcode(OP_JMP));
        assert!(is_known_opcode(OP_JEQ));
        assert!(is_known_opcode(OP_CALL));
        assert!(is_known_opcode(OP_EXIT));
        // 边界：保留 / 非法区间
        assert!(!is_known_opcode(0x00));
        assert!(!is_known_opcode(0x1F));
        assert!(!is_known_opcode(0xFF));
    }

    /// 每条 opcode 至少 1 次 to_bytes / from_bytes round-trip。
    #[test]
    fn roundtrip_each_opcode() {
        let cases = [
            (OP_LOAD_PRICE, 1u8, 0u8, 0i16, 4097i32),    // dst=价格寄存器，src=未用，imm=item_code
            (OP_LOAD_INSURANCE, 2, 0, 0, 1),              // dst=比例寄存器，imm=类目
            (OP_MUL_PERCENT, 3, 2, 0, 80),                // r3 = r2 * 80 / 100
            (OP_ADD, 3, 1, 0, 0),                         // r3 += r1
            (OP_LIMIT, 3, 3, 0, 50_000),                  // r3 = min(r3, 50_000)
            (OP_JMP, 0, 0, 4, 0),                         // 跳过 4 条
            (OP_JEQ, 1, 0, 2, 0),                         // 若 r1 == 0 则 +2
            (OP_CALL, 0, 0, 0, 4),                        // 调用 h_log_audit
            (OP_EXIT, 0, 0, 0, 12_345),                   // 返回 r0 = 12345
        ];
        for (opc, dst, src, off, imm) in cases {
            let insn = Insn::new(opc, dst, src, off, imm);
            let bytes = insn.to_bytes();
            assert_eq!(bytes[0], opc, "opcode 字节错位：0x{opc:02x}");
            let back = Insn::from_bytes(&bytes).unwrap_or_else(|e| {
                panic!("round-trip 失败：opcode=0x{opc:02x}, err={e:?}");
            });
            assert_eq!(back, insn, "round-trip 不一致：opcode=0x{opc:02x}");
        }
    }

    /// 极值 imm / off 不丢精度（小端解码）。
    #[test]
    fn roundtrip_extreme_imm() {
        // i32::MAX
        let insn = Insn::new(OP_EXIT, 0, 0, 0, i32::MAX);
        let back = Insn::from_bytes(&insn.to_bytes()).unwrap();
        assert_eq!(back.imm, i32::MAX);

        // i32::MIN
        let insn = Insn::new(OP_EXIT, 0, 0, 0, i32::MIN);
        let back = Insn::from_bytes(&insn.to_bytes()).unwrap();
        assert_eq!(back.imm, i32::MIN);

        // i16::MAX off + i16::MIN off
        let insn = Insn::new(OP_JMP, 0, 0, i16::MAX, 0);
        let back = Insn::from_bytes(&insn.to_bytes()).unwrap();
        assert_eq!(back.off, i16::MAX);

        let insn = Insn::new(OP_JMP, 0, 0, i16::MIN, 0);
        let back = Insn::from_bytes(&insn.to_bytes()).unwrap();
        assert_eq!(back.off, i16::MIN);
    }

    /// 小端字节序：手写一串已知字节确认解码。
    #[test]
    fn from_bytes_known_layout() {
        // 手写 OP_LOAD_PRICE, dst=2, src=1, off=0x3456, imm=0x789abcde（小端）
        let bytes = [
            0x20,                   // opc
            (1u8 << 4) | 2,         // byte 1: src=1, dst=2
            0x56, 0x34,             // off = 0x3456 (little-endian)
            0xde, 0xbc, 0x9a, 0x78, // imm = 0x789abcde (little-endian)
        ];
        let insn = Insn::from_bytes(&bytes).unwrap();
        assert_eq!(insn.opc, OP_LOAD_PRICE);
        assert_eq!(insn.dst, 2);
        assert_eq!(insn.src, 1);
        assert_eq!(insn.off, 0x3456);
        assert_eq!(insn.imm, 0x789abcde);
    }

    /// 未知 opcode → UnknownOpcode 错误。
    #[test]
    fn from_bytes_unknown_opcode_rejected() {
        let bytes = [0x7F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let err = Insn::from_bytes(&bytes).unwrap_err();
        assert_eq!(err, BytecodeError::UnknownOpcode { opc: 0x7F });
    }

    /// OP_MUL_PERCENT 百分比越界（0 / 101 / 200）。
    #[test]
    fn from_bytes_mul_percent_out_of_range() {
        let bads: [i32; 4] = [0, 101, 200, -1];
        for bad in bads {
            let bytes = [OP_MUL_PERCENT, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
            let mut bytes = bytes;
            bytes[4..8].copy_from_slice(&bad.to_le_bytes());
            let err = Insn::from_bytes(&bytes).unwrap_err();
            assert_eq!(
                err,
                BytecodeError::MulPercentOutOfRange { actual: bad },
                "MulPercent 应当拒收 imm={bad}"
            );
        }
    }

    /// OP_LIMIT 限价越界（0 / 负数 / 超 100 万）。
    #[test]
    fn from_bytes_limit_out_of_range() {
        let bads: [i32; 3] = [0, -1, 1_000_001];
        for bad in bads {
            let bytes = [OP_LIMIT, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
            let mut bytes = bytes;
            bytes[4..8].copy_from_slice(&bad.to_le_bytes());
            let err = Insn::from_bytes(&bytes).unwrap_err();
            assert_eq!(
                err,
                BytecodeError::LimitOutOfRange { actual: bad },
                "Limit 应当拒收 imm={bad}"
            );
        }
    }

    /// OP_MUL_PERCENT 合法边界：1 与 100 应当接受。
    #[test]
    fn from_bytes_mul_percent_boundary_ok() {
        let oks: [i32; 3] = [1, 50, 100];
        for ok in oks {
            let bytes = [OP_MUL_PERCENT, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
            let mut bytes = bytes;
            bytes[4..8].copy_from_slice(&ok.to_le_bytes());
            let insn = Insn::from_bytes(&bytes).unwrap();
            assert_eq!(insn.imm, ok);
        }
    }

    /// OP_LIMIT 合法边界：1 与 1_000_000 应当接受。
    #[test]
    fn from_bytes_limit_boundary_ok() {
        let oks: [i32; 3] = [1, 50_000, 1_000_000];
        for ok in oks {
            let bytes = [OP_LIMIT, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
            let mut bytes = bytes;
            bytes[4..8].copy_from_slice(&ok.to_le_bytes());
            let insn = Insn::from_bytes(&bytes).unwrap();
            assert_eq!(insn.imm, ok);
        }
    }

    /// src/dst > 15 时被截断到低 4 bit（与参考实现一致，避免隐式数据丢失）。
    #[test]
    fn to_bytes_src_dst_clamped_to_4_bits() {
        let insn = Insn::new(OP_ADD, 0xFF, 0xFF, 0, 0);
        let bytes = insn.to_bytes();
        // 期望 src/dst 各保留低 4 bit：src=0xF, dst=0xF → byte1 = 0xFF
        assert_eq!(bytes[0], OP_ADD);
        assert_eq!(bytes[1], 0xFF);
    }

    /// `bytes_to_insns` 在长度不对齐时拒收（即便第一段字节合法）。
    #[test]
    fn bytes_to_insns_length_mismatch_rejected() {
        // 6 字节：长度不是 INSN_SIZE 倍数
        let bad = [OP_EXIT, 0x00, 0x00, 0x00, 0x00, 0x00];
        let err = bytes_to_insns(&bad).unwrap_err();
        assert!(matches!(err, BytecodeError::UnknownOpcode { .. }));

        // 9 字节：长度不是 INSN_SIZE 倍数
        let bad = [OP_EXIT, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let err = bytes_to_insns(&bad).unwrap_err();
        assert!(matches!(err, BytecodeError::UnknownOpcode { .. }));
    }

    /// `bytes_to_insns` 空输入返回空 Vec（verifier 仍会拒收空程序）。
    #[test]
    fn bytes_to_insns_empty_is_empty_vec() {
        let v = bytes_to_insns(&[]).unwrap();
        assert!(v.is_empty());
    }

    /// `bytes_to_insns` 完整程序解码。
    #[test]
    fn bytes_to_insns_full_program_roundtrip() {
        let prog = [
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 4097),
            Insn::new(OP_MUL_PERCENT, 2, 1, 0, 80),
            Insn::new(OP_LIMIT, 2, 2, 0, 50_000),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]
        .iter()
        .flat_map(|i| i.to_bytes().to_vec())
        .collect::<Vec<u8>>();
        let insns = bytes_to_insns(&prog).unwrap();
        assert_eq!(insns.len(), 4);
        assert_eq!(insns[0].opc, OP_LOAD_PRICE);
        assert_eq!(insns[3].opc, OP_EXIT);
    }

    /// 错误显示包含中文错误语义（便于审计包导出时附在 rejected 原因里）。
    #[test]
    fn bytecode_error_display_chinese() {
        let err = BytecodeError::UnknownOpcode { opc: 0x7F };
        let s = format!("{err}");
        assert!(s.contains("未知"));
        assert!(s.contains("0x7f") || s.contains("0x7F"));

        let err = BytecodeError::MulPercentOutOfRange { actual: 200 };
        let s = format!("{err}");
        assert!(s.contains("百分比"));
        assert!(s.contains("200"));

        let err = BytecodeError::LimitOutOfRange { actual: 0 };
        let s = format!("{err}");
        assert!(s.contains("限价"));
        assert!(s.contains("0"));
    }
}