//! 字段白名单（FieldAllowlist）独立模块。
//!
//! 改自 `github_ref/rbpf/src/lib.rs::register_allowed_memory` 的"允许内存区域"概念，
//! 平移到 HIS 业务字段访问控制。字段 ID 映射见
//! [`crate::context::RuleContext::field_by_id`]：
//!
//! | field_id | 含义                |
//! |----------|---------------------|
//! | 1        | visit_id            |
//! | 2        | item_code           |
//! | 3        | price_version       |
//! | 4        | insurance_category  |
//! | 5        | prepayment          |
//! | 11       | settle_batch_id     |
//! | 12       | item_codes.len()    |
//! | 13       | audit_marker        |
//!
//! ## 与 verifier.rs 的关系
//!
//! 本模块是 **FieldAllowlist 的唯一权威定义点**；
//! [`crate::engine::verifier`] 通过 `pub use` 重新导出，保持既有 `verifier::FieldAllowlist`
//! 引用路径向后兼容（已发布的 `api/load.rs` / `cli/load.rs` / `state.rs` /
//! `adapters/settlement.rs` 等无需修改）。
//!
//! ## 与 asm_parser.rs 的协作
//!
//! [`from_parsed_program`] 接受 [`crate::bytecode::asm_parser::ParsedProgram`]，
//! 从 `# allow: id1 id2 ...` 注释头部抽取出的字段 ID 列表构造白名单。
//! 校验器（[`crate::engine::verifier::verify_with_allowlist`]）与
//! 解释器（[`crate::engine::interpreter`]）仍按 `&FieldAllowlist` 访问，
//! 不感知 allowlist 的来源（手工构造 / HTTP 请求体 / CLI 参数 / 文本头部）。
//!
//! ## u64 vs u32
//!
//! 字段 ID 实际范围在 1..=20 之间（业务字段 + 扩展上下文字段），用 `u32` 足够；
//! 但装载流水线（asm_parser / Insn::imm）有 `i32 → u64` 的自然转换路径，
//! 因此 `check_field_access_u64(field_id: u64)` 作为对外首选入口，
//! `check_field_access(field_id: u32)` 保留供内部既有 verifier 调用。
//! 两者语义等价（u32 内部转换为 u64 即可）。

use std::collections::HashSet;

use thiserror::Error;

use crate::bytecode::asm_parser::ParsedProgram;

/// 字段白名单错误：白名单外访问被拒收。
///
/// 携带 **被拒字段 ID** + **当前已声明白名单**，便于审计包按"应该补哪些字段"
/// 给出可读建议。
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FieldAllowlistError {
    /// 规则尝试访问白名单外的字段 ID。
    #[error("字段 {field_id} 不在白名单（已声明：{allowed:?}）。建议将该字段加入白名单后重试。")]
    FieldNotAllowed { field_id: u64, allowed: Vec<u32> },
}

impl FieldAllowlistError {
    /// 当前已声明白名单字段 ID（按数值升序）。
    pub fn allowed_ids(&self) -> &[u32] {
        match self {
            FieldAllowlistError::FieldNotAllowed { allowed, .. } => allowed.as_slice(),
        }
    }

    /// 被拒字段 ID。
    pub fn field_id(&self) -> u64 {
        match self {
            FieldAllowlistError::FieldNotAllowed { field_id, .. } => *field_id,
        }
    }
}

/// 字段白名单：声明本规则允许访问的 [`crate::context::RuleContext`] 字段 ID 集合。
///
/// ## 与源仓库的差异
///
/// 源 `github_ref/rbpf/src/lib.rs::register_allowed_memory` 把"允许访问的内存区间"
/// 注册进 `EbpfVm`；本模块把"允许访问的字段 ID 集合"封装为独立结构，与 `FieldAllowlist`
/// 的 verifier 流水线（[`crate::engine::verifier::verify_with_allowlist`]）和
/// 解释器运行期闸门（[`crate::engine::interpreter::load_field`]）解耦。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldAllowlist {
    allowed: HashSet<u32>,
}

impl FieldAllowlist {
    /// 创建空白名单。空白名单视为"不允许任何字段访问"，所有
    /// `OP_LOAD_PRICE` / `OP_LOAD_INSURANCE` 都会被拒收。
    pub fn new() -> Self {
        Self::default()
    }

    /// 链式追加一个允许访问的字段 ID。
    pub fn allow(mut self, field_id: u32) -> Self {
        self.allowed.insert(field_id);
        self
    }

    /// 从迭代器构造白名单（自动去重）。
    pub fn from_iter<I: IntoIterator<Item = u32>>(iter: I) -> Self {
        Self {
            allowed: iter.into_iter().collect(),
        }
    }

    /// 从 [`ParsedProgram`] 构造白名单——读取 asm_parser 在 `# allow:` 头部抽取的
    /// 字段 ID 列表。
    ///
    /// 若规则文本未声明 `# allow:` 头部，asm_parser 的 `ParsedProgram.allowlist` 为空，
    /// 本构造器同样返回空白名单（与 [`FieldAllowlist::new`] 等价）。
    pub fn from_parsed_program(program: &ParsedProgram) -> Self {
        Self::from_iter(program.allowlist.iter().copied())
    }

    /// 是否包含某字段 ID。
    pub fn contains(&self, field_id: u32) -> bool {
        self.allowed.contains(&field_id)
    }

    /// 已声明字段数量。
    pub fn len(&self) -> usize {
        self.allowed.len()
    }

    /// 是否未声明任何字段（空白名单）。
    pub fn is_empty(&self) -> bool {
        self.allowed.is_empty()
    }

    /// 已声明字段 ID 列表（按数值升序）。
    pub fn allowed_ids(&self) -> Vec<u32> {
        let mut sorted: Vec<u32> = self.allowed.iter().copied().collect();
        sorted.sort_unstable();
        sorted
    }

    /// 校验某字段访问是否在白名单内（u32 输入，向后兼容旧 verifier 流水线）。
    ///
    /// 返回 `Ok(())` 或可读中文错误信息（含已声明白名单 + 建议）。
    /// **新代码优先使用** [`check_field_access_u64`]，类型更明确。
    pub fn check_field_access(&self, field_id: u32) -> Result<(), String> {
        if self.allowed.contains(&field_id) {
            Ok(())
        } else {
            let allowed = self.allowed_ids();
            Err(format!(
                "字段 {field_id} 不在白名单（已声明：{allowed:?}）。建议将该字段加入白名单后重试。"
            ))
        }
    }

    /// 校验某字段访问是否在白名单内（u64 输入，**新代码首选入口**）。
    ///
    /// 白名单外返回 [`FieldAllowlistError::FieldNotAllowed`]，携带被拒字段 ID
    /// 与当前已声明白名单（按升序），便于审计包直接落到"应补哪些字段"。
    pub fn check_field_access_u64(&self, field_id: u64) -> Result<(), FieldAllowlistError> {
        // 业务字段 ID 在 u32 范围内；超出范围的 ID 一律视为越权
        let Ok(field_id_u32) = u32::try_from(field_id) else {
            return Err(FieldAllowlistError::FieldNotAllowed {
                field_id,
                allowed: self.allowed_ids(),
            });
        };
        if self.allowed.contains(&field_id_u32) {
            Ok(())
        } else {
            Err(FieldAllowlistError::FieldNotAllowed {
                field_id,
                allowed: self.allowed_ids(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytecode::asm_parser::{parse, ParsedInstruction};

    // ============================================================
    // 1) 声明解析：from_parsed_program 从 # allow: 头部抽取字段
    // ============================================================

    #[test]
    fn from_parsed_program_extracts_allow_header() {
        let src = "# allow: 2 3 4 5\n\
                   OP_LOAD_PRICE r1, field_id=2\n\
                   OP_EXIT value=0\n";
        let program = parse(src).expect("应能解析");
        let allowlist = FieldAllowlist::from_parsed_program(&program);
        assert_eq!(allowlist.len(), 4);
        assert_eq!(allowlist.allowed_ids(), vec![2, 3, 4, 5]);
    }

    #[test]
    fn from_parsed_program_dedups_and_sorts() {
        let src = "# allow: 5 3 5 2 3 4\n\
                   OP_EXIT value=0\n";
        let program = parse(src).expect("应能解析");
        let allowlist = FieldAllowlist::from_parsed_program(&program);
        assert_eq!(allowlist.allowed_ids(), vec![2, 3, 4, 5]);
    }

    #[test]
    fn from_parsed_program_with_no_header_returns_empty() {
        // fixture-style 文本但未声明 # allow:
        let src = "OP_LOAD_PRICE r1, 2\n\
                   OP_EXIT value=0\n";
        let program = parse(src).expect("应能解析");
        let allowlist = FieldAllowlist::from_parsed_program(&program);
        assert!(allowlist.is_empty());
    }

    #[test]
    fn from_parsed_program_accepts_hex_ids_in_header() {
        let src = "# allow: 0x02 0x04\n\
                   OP_EXIT value=0\n";
        let program = parse(src).expect("应能解析");
        let allowlist = FieldAllowlist::from_parsed_program(&program);
        assert_eq!(allowlist.allowed_ids(), vec![2, 4]);
    }

    #[test]
    fn from_parsed_program_ignores_other_comment_lines() {
        let src = "# 普通注释\n\
                   # allow: 2 4\n\
                   # 又一个普通注释\n\
                   OP_EXIT value=0\n";
        let program = parse(src).expect("应能解析");
        let allowlist = FieldAllowlist::from_parsed_program(&program);
        assert_eq!(allowlist.allowed_ids(), vec![2, 4]);
    }

    #[test]
    fn from_parsed_program_with_fixture_extracts_expected_fields() {
        // 验证 fixture sample_rule.charge.txt 的 # allow: 2 3 4 5 端到端
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests")
                .join("fixtures")
                .join("sample_rule.charge.txt"),
        )
        .expect("fixture 存在");
        let program = parse(&src).expect("fixture 应被解析");
        assert_eq!(program.allowlist, vec![2, 3, 4, 5]);
        let allowlist = FieldAllowlist::from_parsed_program(&program);
        assert_eq!(allowlist.allowed_ids(), vec![2, 3, 4, 5]);
        // 6 条指令（取价 → 查医保 → 按比例 → CALL → 限价 → EXIT）
        assert_eq!(program.instructions.len(), 6);
        // 第 1 条：LoadPrice（field_id=2，与白名单一致）
        assert!(matches!(
            program.instructions[0],
            ParsedInstruction::LoadPrice { field_id: 2, .. }
        ));
    }

    // ============================================================
    // 2) 运行时拒收：check_field_access_u64 白名单外立即返错
    // ============================================================

    #[test]
    fn check_field_access_u64_accepts_declared_id() {
        let allowlist = FieldAllowlist::from_iter([2u32, 3, 4]);
        assert!(allowlist.check_field_access_u64(2).is_ok());
        assert!(allowlist.check_field_access_u64(3).is_ok());
        assert!(allowlist.check_field_access_u64(4).is_ok());
    }

    #[test]
    fn check_field_access_u64_rejects_undeclared_id() {
        let allowlist = FieldAllowlist::from_iter([2u32, 3, 4]);
        let err = allowlist.check_field_access_u64(99).unwrap_err();
        match err {
            FieldAllowlistError::FieldNotAllowed { field_id, allowed } => {
                assert_eq!(field_id, 99);
                assert_eq!(allowed, vec![2, 3, 4]);
            }
        }
    }

    #[test]
    fn check_field_access_u64_rejects_when_allowlist_is_empty() {
        let allowlist = FieldAllowlist::new();
        // 空白名单连字段 1 也拒收
        let err = allowlist.check_field_access_u64(1).unwrap_err();
        assert!(matches!(
            err,
            FieldAllowlistError::FieldNotAllowed { field_id: 1, .. }
        ));
    }

    #[test]
    fn check_field_access_u64_rejects_id_out_of_u32_range() {
        // u64 大于 u32::MAX 的字段 ID 一律视为越权（业务字段不应超过此范围）
        let allowlist = FieldAllowlist::from_iter([2u32]);
        let err = allowlist
            .check_field_access_u64(u64::from(u32::MAX) + 1)
            .unwrap_err();
        match err {
            FieldAllowlistError::FieldNotAllowed { field_id, allowed } => {
                assert_eq!(field_id, u64::from(u32::MAX) + 1);
                assert_eq!(allowed, vec![2]);
            }
        }
    }

    // ============================================================
    // 3) 推荐加入白名单：错误信息可读，含字段 ID + 已声明白名单 + 建议
    // ============================================================

    #[test]
    fn field_not_allowed_error_lists_declared_ids_and_suggests_add() {
        let allowlist = FieldAllowlist::from_iter([2u32, 3, 4]);
        let err = allowlist.check_field_access_u64(99).unwrap_err();
        let s = format!("{err}");
        assert!(s.contains("99"), "错误信息应包含被拒字段 ID 99：{s}");
        assert!(s.contains("不在白名单"), "错误信息应说明被拒原因：{s}");
        assert!(s.contains("建议"), "错误信息应给出建议：{s}");
        assert!(
            s.contains("[2, 3, 4]"),
            "错误信息应列出已声明白名单：{s}"
        );
    }

    #[test]
    fn field_not_allowed_error_lists_empty_allowlist_when_no_fields_declared() {
        let allowlist = FieldAllowlist::new();
        let err = allowlist.check_field_access_u64(7).unwrap_err();
        let s = format!("{err}");
        assert!(s.contains("7"), "错误信息应包含被拒字段 ID 7：{s}");
        assert!(s.contains("[]"), "空白名单错误信息应显示空列表：{s}");
        assert!(s.contains("建议"), "错误信息应给出建议：{s}");
    }

    #[test]
    fn field_not_allowed_error_helpers_expose_field_id_and_allowed() {
        let allowlist = FieldAllowlist::from_iter([10u32, 20, 30]);
        let err = allowlist.check_field_access_u64(99).unwrap_err();
        assert_eq!(err.field_id(), 99);
        assert_eq!(err.allowed_ids(), &[10u32, 20, 30]);
    }

    // ============================================================
    // 4) 向后兼容：旧 API（u32 → Result<(), String>）仍工作
    // ============================================================

    #[test]
    fn legacy_u32_check_still_returns_readable_chinese_string() {
        let allowlist = FieldAllowlist::from_iter([2u32, 3, 4]);
        let ok = allowlist.check_field_access(2).expect("字段 2 应放行");
        assert_eq!(ok, ());

        let err = allowlist
            .check_field_access(99)
            .expect_err("字段 99 应被拒");
        assert!(err.contains("99"));
        assert!(err.contains("不在白名单"));
        assert!(err.contains("建议"));
        assert!(err.contains("[2, 3, 4]"));
    }

    #[test]
    fn legacy_from_iter_still_dedups() {
        let allowlist = FieldAllowlist::from_iter([2u32, 2, 3, 3, 3]);
        assert_eq!(allowlist.len(), 2);
        assert_eq!(allowlist.allowed_ids(), vec![2, 3]);
    }
}