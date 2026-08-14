//! Rust 链式构造 HIS 价表规则字节码。
//!
//! 改自 `github_ref/rbpf/src/insn_builder.rs`：源产品提供
//! `Instruction` trait + `IntoBytes` trait，让 eBPF 字节码可用 Rust 代码
//! 构造而无需手写 raw 字节。本模块按 HIS 业务动作集（`OP_LOAD_PRICE` /
//! `OP_LOAD_INSURANCE` / `OP_MUL_PERCENT` / `OP_ADD` / `OP_LIMIT` /
//! `OP_JMP` / `OP_JEQ` / `OP_CALL` / `OP_EXIT`）做最小重写：
//!
//! - **`InsnBuilder`**：包裹 [`bytecode::Insn`]，提供 `set_dst / set_src /
//!   set_off / set_imm` 链式方法（消费自身返回新值），`into_bytes` 与
//!   `into_bytes_vec` 与 `Insn::to_bytes` 输出完全一致；
//! - **[`HisAction`]**：便捷构造器命名空间 —— `load_price(dst, item_code)` /
//!   `load_insurance(dst, category)` / `mul_percent(dst, src, percent)` /
//!   `add(dst, src)` / `limit(dst, src, cap)` / `call(dst, key)` /
//!   `exit(dst, value)` / `jmp(off)` / `jeq(dst, value, off)`；
//! - **[`program_bytes`]**：把一组 `InsnBuilder` 平铺为完整字节码程序。
//!
//! 字节布局（与 `bytecode::Insn::to_bytes` 完全一致，便于审计 / 对照）：
//!
//! ```text
//! | byte 0 | byte 1       | bytes 2-3  | bytes 4-7    |
//! |--------|--------------|------------|--------------|
//! | opc    | (src<<4)|dst | off (i16)  | imm (i32)    |
//! ```
//!
//! builder 不做语义校验（OP_MUL_PERCENT 百分比越界 / OP_LIMIT 限价越界
//! 留给 [`crate::engine::verifier`]）；builder 只负责"代码生成不写错字节"，
//! 这是源 `Instruction` trait 的设计同构。

use crate::bytecode::{Insn, INSN_SIZE};

/// 链式构造器：包裹 [`Insn`]，每次 `set_*` 调用消费自身返回新值。
///
/// ## 与源产品对照
///
/// 源 `Instruction` trait 把 `get_dst / set_dst / ...` 抽成 trait 方法
/// 让多个具体指令类型共用同一套 API。本模块不引入 trait（9 个 opcode 直接
/// 落到 [`bytecode::Insn`] 五字段结构上），用具体 struct 的 `set_*` 链式
/// API 即可 —— Rust 2018 之后 `mut self -> Self` 模式足够直观，无需 trait
/// 抽象。
///
/// ## 命名取舍
///
/// - `into_bytes(&self) -> [u8; INSN_SIZE]`：单条指令定长数组；
/// - `into_bytes_vec(&self) -> Vec<u8>`：与源产品 [`IntoBytes`] trait
///   同形（`Vec<u8>`），便于 `extend()` / `Vec::concat` 串接；
/// - `build(self) -> Insn`：回到裸结构体，方便调用方在 builder 与
///   [`Insn`] 之间自由切换。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InsnBuilder {
    inner: Insn,
}

impl InsnBuilder {
    /// 从 opcode 构造（dst / src / off / imm 默认为 0）。
    pub fn new(opc: u8) -> Self {
        Self {
            inner: Insn::new(opc, 0, 0, 0, 0),
        }
    }

    /// 从现成的 [`Insn`] 包裹一层 builder。
    pub fn from_insn(insn: Insn) -> Self {
        Self { inner: insn }
    }

    // ---- 链式 setter（消费自身） ----

    /// 设置目的寄存器。
    pub fn set_dst(mut self, dst: u8) -> Self {
        self.inner.dst = dst;
        self
    }

    /// 设置源寄存器。
    pub fn set_src(mut self, src: u8) -> Self {
        self.inner.src = src;
        self
    }

    /// 设置跳转偏移（i16）。
    pub fn set_off(mut self, off: i16) -> Self {
        self.inner.off = off;
        self
    }

    /// 设置立即数（i32）。
    pub fn set_imm(mut self, imm: i32) -> Self {
        self.inner.imm = imm;
        self
    }

    // ---- 只读访问 ----

    pub fn opc(&self) -> u8 {
        self.inner.opc
    }

    pub fn dst(&self) -> u8 {
        self.inner.dst
    }

    pub fn src(&self) -> u8 {
        self.inner.src
    }

    pub fn off(&self) -> i16 {
        self.inner.off
    }

    pub fn imm(&self) -> i32 {
        self.inner.imm
    }

    // ---- 形态转换 ----

    /// 取只读引用。
    pub fn as_insn(&self) -> &Insn {
        &self.inner
    }

    /// 取可变引用。
    pub fn as_insn_mut(&mut self) -> &mut Insn {
        &mut self.inner
    }

    /// 拆包回到裸 [`Insn`]。
    pub fn into_insn(self) -> Insn {
        self.inner
    }

    /// 序列化为定长 8 字节（小端）。
    ///
    /// 与 [`Insn::to_bytes`] 输出字面一致 —— 这是 builder 与手工构造
    /// "等价"的硬保证：所有 builder 单元测试都断言 builder.into_bytes()
    /// 与手写 `Insn::new(...).to_bytes()` 完全相同。
    pub fn into_bytes(&self) -> [u8; INSN_SIZE] {
        self.inner.to_bytes()
    }

    /// 序列化为 `Vec<u8>`（8 字节），与源产品 `IntoBytes` 同形。
    ///
    /// 便于 `extend()` / `Vec::concat` 串接多个 builder。
    pub fn into_bytes_vec(&self) -> Vec<u8> {
        self.inner.to_bytes().to_vec()
    }

    /// 等价于 [`Self::into_insn`]：取名 `build` 是约定俗成（builder 模式）。
    pub fn build(self) -> Insn {
        self.into_insn()
    }
}

/// 便捷构造器命名空间。
///
/// 所有方法消费参数返回 [`InsnBuilder`]，可继续链式 `set_*` 调整，
/// 或直接 `into_bytes / into_insn` 落锤。
///
/// ## 与源 `make_instruction_map` 对照
///
/// 源 `assembler.rs::make_instruction_map` 用 `HashMap<String, (Type, u8)>`
/// 做"字符串助记符 → (类型, opcode)" 映射。本模块用模块级 `fn` 命名空间
/// 取代 HashMap，编译期即查表，无运行时开销。
pub mod his_action {
    use super::{Insn, InsnBuilder};
    use crate::bytecode::{
        OP_ADD, OP_CALL, OP_EXIT, OP_JEQ, OP_JMP, OP_LIMIT, OP_LOAD_INSURANCE, OP_LOAD_PRICE,
        OP_MUL_PERCENT,
    };

    /// `r[dst] = H_GET_ITEM_PRICE(item_code=imm)` —— 取价。
    pub fn load_price(dst: u8, item_code: i32) -> InsnBuilder {
        InsnBuilder::from_insn(Insn::new(OP_LOAD_PRICE, dst, 0, 0, item_code))
    }

    /// `r[dst] = H_GET_INSURANCE_RATIO(category=imm)` —— 查医保比例 / 类目。
    pub fn load_insurance(dst: u8, category: i32) -> InsnBuilder {
        InsnBuilder::from_insn(Insn::new(OP_LOAD_INSURANCE, dst, 0, 0, category))
    }

    /// `r[dst] = r[src] * imm / 100`（imm ∈ [1, 100]，由 verifier 校验）。
    pub fn mul_percent(dst: u8, src: u8, percent: i32) -> InsnBuilder {
        InsnBuilder::from_insn(Insn::new(OP_MUL_PERCENT, dst, src, 0, percent))
    }

    /// `r[dst] += r[src]`。
    ///
    /// 注：源任务说明曾给出 `add(dst, src1, src2)` 形态 —— HIS ISA 的
    /// `OP_ADD` 仅一个 src 槽（与 eBPF ALU 共享布局），故本实现按 ISA
    /// 实际形态收为单 src 参数；如需"两源相加"，可连发两条 `add`。
    pub fn add(dst: u8, src: u8) -> InsnBuilder {
        InsnBuilder::from_insn(Insn::new(OP_ADD, dst, src, 0, 0))
    }

    /// `r[dst] = min(r[src], imm)`（imm ∈ [1, 1_000_000]，由 verifier 校验）。
    pub fn limit(dst: u8, src: u8, cap: i32) -> InsnBuilder {
        InsnBuilder::from_insn(Insn::new(OP_LIMIT, dst, src, 0, cap))
    }

    /// `r[dst] = helpers[imm](r1..=r5)` —— 调用已注册 helper。
    ///
    /// imm 取 [`crate::helpers`] 中定义的 key 常量（如 `H_GET_ITEM_PRICE=1`）。
    pub fn call(dst: u8, key: i32) -> InsnBuilder {
        InsnBuilder::from_insn(Insn::new(OP_CALL, dst, 0, 0, key))
    }

    /// `r[dst] = imm; return dst` —— 程序终止（imm==0 时返回 r0）。
    pub fn exit(dst: u8, value: i32) -> InsnBuilder {
        InsnBuilder::from_insn(Insn::new(OP_EXIT, dst, 0, 0, value))
    }

    /// `pc += off` —— 无条件跳转。
    pub fn jmp(off: i16) -> InsnBuilder {
        InsnBuilder::from_insn(Insn::new(OP_JMP, 0, 0, off, 0))
    }

    /// `if r[dst] == imm { pc += off }` —— 等于则跳转。
    pub fn jeq(dst: u8, value: i32, off: i16) -> InsnBuilder {
        InsnBuilder::from_insn(Insn::new(OP_JEQ, dst, 0, off, value))
    }
}

/// 把一组 `InsnBuilder` 平铺为完整字节码程序（每条 8 字节小端）。
///
/// 改自源产品 `BpfCode` 的聚合思路（多个 `Instruction` → `Vec<u8>`），
/// 这里用 `extend` 拼接 `into_bytes_vec` 输出，避免 `Vec::concat` 复制。
pub fn program_bytes(builders: &[InsnBuilder]) -> Vec<u8> {
    let mut out = Vec::with_capacity(builders.len() * INSN_SIZE);
    for b in builders {
        out.extend_from_slice(&b.into_bytes());
    }
    out
}

// ============================================================================
// 单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::his_action::*;
    use super::*;
    use crate::bytecode::{bytes_to_insns, OP_ADD, OP_EXIT, OP_LIMIT, OP_LOAD_PRICE, OP_MUL_PERCENT};

    /// 链式调用：load_price → mul_percent → limit → exit 与手写 Insn 字面一致。
    #[test]
    fn chain_load_price_mul_percent_limit_exit_equivalent_to_manual() {
        // 链式 builder
        let program: Vec<InsnBuilder> = vec![
            load_price(1, 4097),            // r1 = price(item_code=4097)
            mul_percent(3, 2, 80),          // r3 = r2 * 80 / 100（假设 r2 是医保比例）
            limit(3, 3, 50_000),            // r3 = min(r3, 50000)
            exit(0, 0),                     // return r0
        ];

        // 手写等价 Insn
        let manual = vec![
            Insn::new(OP_LOAD_PRICE, 1, 0, 0, 4097),
            Insn::new(OP_MUL_PERCENT, 3, 2, 0, 80),
            Insn::new(OP_LIMIT, 3, 3, 0, 50_000),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ];

        // 逐条断言 builder 与手写 Insn 输出字面一致
        for (i, (b, m)) in program.iter().zip(manual.iter()).enumerate() {
            assert_eq!(
                b.into_bytes(),
                m.to_bytes(),
                "第 {} 条 builder 与手写 Insn 字节不一致",
                i
            );
            assert_eq!(b.opc(), m.opc, "第 {} 条 opcode 不一致", i);
            assert_eq!(b.dst(), m.dst, "第 {} 条 dst 不一致", i);
            assert_eq!(b.src(), m.src, "第 {} 条 src 不一致", i);
            assert_eq!(b.imm(), m.imm, "第 {} 条 imm 不一致", i);
        }
    }

    /// 链式 setter：set_dst / set_off 后 into_bytes 与手工构造等价。
    #[test]
    fn chain_set_dst_and_set_off_equivalent_to_manual() {
        let built = InsnBuilder::new(OP_ADD)
            .set_dst(7)
            .set_src(3)
            .set_off(-2)
            .set_imm(999);
        let manual = Insn::new(OP_ADD, 7, 3, -2, 999);

        assert_eq!(built.into_bytes(), manual.to_bytes());
        assert_eq!(built.opc(), manual.opc);
        assert_eq!(built.dst(), manual.dst);
        assert_eq!(built.src(), manual.src);
        assert_eq!(built.off(), manual.off);
        assert_eq!(built.imm(), manual.imm);
    }

    /// `into_bytes_vec` 与 `into_bytes` 内容一致（Vec<u8} vs [u8;8]）。
    #[test]
    fn into_bytes_vec_matches_into_bytes() {
        let b = mul_percent(2, 1, 75);
        let arr: [u8; INSN_SIZE] = b.into_bytes();
        let vec = b.into_bytes_vec();
        assert_eq!(vec.len(), INSN_SIZE);
        assert_eq!(vec.as_slice(), &arr[..]);
    }

    /// `program_bytes` 把多个 builder 平铺为定长字节序列，
    /// 且能被 [`bytes_to_insns`] 完整解码回来。
    #[test]
    fn program_bytes_roundtrip_through_bytes_to_insns() {
        let program = vec![
            load_price(1, 1001),
            mul_percent(2, 2, 80),
            limit(2, 2, 80_000),
            call(0, 4), // H_LOG_AUDIT
            exit(0, 0),
        ];
        let bytes = program_bytes(&program);
        assert_eq!(bytes.len(), program.len() * INSN_SIZE);

        let decoded = bytes_to_insns(&bytes).expect("builder 产出的字节应可解码");
        assert_eq!(decoded.len(), program.len());

        // 逐条断言 decoded 与原 InsnBuilder 字段一致
        for (i, (orig, back)) in program.iter().zip(decoded.iter()).enumerate() {
            assert_eq!(back.opc, orig.opc(), "第 {} 条 opc 失配", i);
            assert_eq!(back.dst, orig.dst(), "第 {} 条 dst 失配", i);
            assert_eq!(back.src, orig.src(), "第 {} 条 src 失配", i);
            assert_eq!(back.imm, orig.imm(), "第 {} 条 imm 失配", i);
        }
    }

    /// 所有 9 个便捷构造器都产出与手写 Insn 完全相同的字节。
    #[test]
    fn every_convenience_constructor_matches_manual_insn() {
        use crate::bytecode::{
            OP_CALL, OP_JEQ, OP_JMP, OP_LIMIT, OP_LOAD_INSURANCE, OP_LOAD_PRICE, OP_MUL_PERCENT,
            OP_EXIT,
        };

        let cases: Vec<(InsnBuilder, Insn)> = vec![
            (load_price(1, 4097), Insn::new(OP_LOAD_PRICE, 1, 0, 0, 4097)),
            (
                load_insurance(2, 1),
                Insn::new(OP_LOAD_INSURANCE, 2, 0, 0, 1),
            ),
            (mul_percent(3, 2, 80), Insn::new(OP_MUL_PERCENT, 3, 2, 0, 80)),
            (add(4, 3), Insn::new(OP_ADD, 4, 3, 0, 0)),
            (limit(5, 4, 50_000), Insn::new(OP_LIMIT, 5, 4, 0, 50_000)),
            (call(0, 4), Insn::new(OP_CALL, 0, 0, 0, 4)),
            (exit(0, 0), Insn::new(OP_EXIT, 0, 0, 0, 0)),
            (jmp(3), Insn::new(OP_JMP, 0, 0, 3, 0)),
            (jeq(1, 0, 2), Insn::new(OP_JEQ, 1, 0, 2, 0)),
        ];

        assert_eq!(cases.len(), 9, "应覆盖全部 9 个 HIS 业务动作");
        for (i, (built, manual)) in cases.iter().enumerate() {
            assert_eq!(
                built.into_bytes(),
                manual.to_bytes(),
                "第 {} 个便捷构造器字节失配",
                i
            );
        }
    }

    /// builder 链式 setter 可与便捷构造器混合使用：先构造再覆盖 imm。
    #[test]
    fn chain_can_override_after_convenience_constructor() {
        let b = load_price(1, 4097).set_imm(5005).set_off(-3);
        assert_eq!(b.opc(), OP_LOAD_PRICE);
        assert_eq!(b.dst(), 1);
        assert_eq!(b.off(), -3);
        assert_eq!(b.imm(), 5005);

        // 与手写等价
        let manual = Insn::new(OP_LOAD_PRICE, 1, 0, -3, 5005);
        assert_eq!(b.into_bytes(), manual.to_bytes());
    }

    /// `build / into_insn` 拆包回到裸 Insn 后字段不变。
    #[test]
    fn build_into_insn_returns_plain_insn() {
        let b = limit(3, 2, 80_000);
        let insn: Insn = b.build();
        assert_eq!(insn.opc, OP_LIMIT);
        assert_eq!(insn.dst, 3);
        assert_eq!(insn.src, 2);
        assert_eq!(insn.imm, 80_000);
        assert_eq!(insn.off, 0);
    }
}
