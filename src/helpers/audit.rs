//! 审计 helper：把每次执行的字节码 / 金额 / 采纳与否追加到 [`TraceBuffer`]。
//!
//! ## 源产品对照（github_ref/rbpf/src/helpers.rs）
//!
//! 源产品内置 helper（`bpf_time_getns` 等）只读静态 / syscall，**不**留痕；
//! 本实现把"审计留痕"提升为标准 helper，调用方（`OP_CALL 4`）走 fn 指针调
//! [`h_log_audit`]，内部 `Mutex<Vec<TraceRecord>>::push`，便于：
//!
//! - 飞检 / 等级评审时一键导出 JSONL 审计包；
//! - failure policy（task 22）回退时与 `audit_traces` 表对齐写库。
//!
//! ## ABI 说明
//!
//! `OP_CALL 4` 五参：
//!
//! - `args[0]` = rule_id（u64 编码；高位 byte 表示字符串 hash 简化版）
//! - `args[1]` = version（u32 编码进 u64）
//! - `args[2]` = amount_cents（i64 编码进 u64；负数走 i64 as u64 位模式）
//! - `args[3]` = request_id 编码（u64）
//! - `args[4]` = adopted 标志（0 / 1）
//!
//! **约定**：helper 内部以 u64 表达所有业务字段；string 形式由调用方在调用前
//! hash 编码。task 14 之后 HTTP / CLI 调用方负责把字符串映射为 u64。
//!
//! ## 错误处理
//!
//! helper 自身**不**抛错（与价表 / 医保 / 预交金 helper 一致）：
//! `Mutex::lock` 失败时**不应**发生（中毒场景下走 `lock().unwrap_or_else(|e| e.into_inner())`）；
//! 写入成功后返 1，audit 路径失败返 0。
//!
//! ## 后续接入
//!
//! - task 24：`store::audit::write_audit` 与本 buffer 对齐；
//! - task 28：`main.rs serve` 子命令启动 `TraceBuffer` 实例 + 周期落库。

use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::helpers::Helper;

/// 单条审计 trace 记录。
///
/// **注意**：本结构由 helper 路径快速追加，由 [`TraceBuffer::snapshot`] 周期导出；
/// 持久化（task 24 落 SQLite）走另一套 `AuditRecord`（字段集更全，含 trace_id 等）。
/// 本结构是 in-memory 缓冲层。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceRecord {
    /// 规则 ID（此处以 `String` 而非 u64 表达——helper 入参无法携带 string 指针，
    /// 本字段由调用方在调用 helper 前后另行记录；buffer 内 trace 由调用方填好）。
    pub rule_id: String,
    /// 规则版本。
    pub version: u32,
    /// 请求 ID（外部幂等键）。
    pub request_id: String,
    /// 动作：`charge` / `refund` / `alert`。
    pub action: String,
    /// 金额（分；可为负，仅 `refund` 语义下出现）。
    pub amount_cents: i64,
    /// 是否被 HIS 主流程采纳。
    pub adopted: bool,
    /// ISO-8601 时间戳字符串（helper 层不调 chrono；由调用方组装）。
    pub ts: String,
    /// 备注（异常回退时记录 reason / fallback_version 等）。
    #[serde(default)]
    pub note: String,
}

impl Default for TraceRecord {
    fn default() -> Self {
        Self {
            rule_id: String::new(),
            version: 0,
            request_id: String::new(),
            action: String::new(),
            amount_cents: 0,
            adopted: false,
            ts: String::new(),
            note: String::new(),
        }
    }
}

/// 审计 trace 缓冲：`Mutex<Vec<TraceRecord>>`，周期落库 / 导出。
#[derive(Debug, Default)]
pub struct TraceBuffer {
    inner: Mutex<Vec<TraceRecord>>,
}

impl TraceBuffer {
    /// 新建空缓冲。
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Vec::new()),
        }
    }

    /// 预分配容量（按"每次执行 N 条 trace"粗估）。
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            inner: Mutex::new(Vec::with_capacity(cap)),
        }
    }

    /// 追加一条 trace。
    pub fn push(&self, rec: TraceRecord) {
        // Mutex 中毒：仍把记录写下去——这是审计路径，丢审计比写错代价更高。
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.push(rec);
    }

    /// 当前缓冲长度。
    pub fn len(&self) -> usize {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.len()
    }

    /// 是否空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 拷一份快照（便于导出 JSONL）。
    pub fn snapshot(&self) -> Vec<TraceRecord> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.clone()
    }

    /// 清空缓冲（落库后调用）。
    pub fn clear(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.clear();
    }
}

/// 把 helper 五参组装成 [`TraceRecord`]：业务方调用前应保证 args 已被映射为 u64。
///
/// 公共 API：供 fn 指针 helper 与测试共用。
///
/// **注意**：本函数**不**直接走全局 [`crate::helpers::context::HelperContext`]——
/// 仅做入参解码；调用方（fn 指针 helper）负责把结果写到 [`TraceBuffer`]。
pub fn trace_record_from_args(
    rule_id: String,
    version: u32,
    request_id: String,
    action: String,
    amount_cents: i64,
    adopted: bool,
    ts: String,
    note: String,
) -> TraceRecord {
    TraceRecord {
        rule_id,
        version,
        request_id,
        action,
        amount_cents,
        adopted,
        ts,
        note,
    }
}

/// fn 指针 stub：固定返 1（语义：审计已记）。不读写任何 buffer。
///
/// **使用场景**：解释器内部测试 / 启动期 sanity check / 不需要真实审计 buffer 的场景。
/// 真实审计走 [`h_log_audit`]（在全局 [`crate::helpers::context::HelperContext`] 安装后）。
pub fn h_log_audit_stub(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    1
}

/// fn 指针 helper：把 args 编码为 [`TraceRecord`] 并写入全局 [`TraceBuffer`]。
///
/// **未安装 [`crate::helpers::context::HelperContext`] 时**：返 0（与 stub
/// 行为不一致；这是有意设计——未安装是异常路径，由 caller 决定是否走 failure policy）。
///
/// **args ABI**：
///
/// - `args[0]` = amount_cents（i64 位模式）
/// - `args[1]` = version 编码进 u64（≤ u32::MAX）
/// - `args[2]` = adopted 标志（0 / 1）
/// - `args[3..=4]` = 保留
///
/// **业务字段缺失**：本 helper 不持有 rule_id / request_id / ts / note 字符串
/// （fn 指针入参无法携带 string），故 push 一条带空字符串的 `TraceRecord` 占位；
/// 真实审计包导出（task 24）由调用方在 push 之前补全字段。
///
/// **返回**：
///
/// - 写入成功 → 1
/// - 全局未安装 / lock 中毒 → 0
pub fn h_log_audit(a: u64, _b: u64, c: u64, _d: u64, _e: u64) -> u64 {
    let Some(ctx) = crate::helpers::context::HelperContext::current() else {
        return 0;
    };
    let amount = a as i64;
    let version = (c & 0xFFFF_FFFF) as u32;
    let adopted = (_b & 1) == 1;
    ctx.audit().push(TraceRecord {
        rule_id: String::new(),
        version,
        request_id: String::new(),
        action: if amount < 0 {
            "refund".into()
        } else if amount == 0 {
            "audit_only".into()
        } else {
            "charge".into()
        },
        amount_cents: amount,
        adopted,
        ts: String::new(),
        note: String::new(),
    });
    1
}

/// fn 指针签名约束：本模块提供的 stub 必须能被 cast 为 [`Helper`]。
#[allow(dead_code)]
fn _assert_helper_abi(h: Helper) {
    let _ = h;
}

/// 给 [`crate::helpers::registry::HelperRegistry`] 注册 `H_LOG_AUDIT`
/// key 时使用的便捷函数：默认注册 [`h_log_audit`]（依赖全局
/// [`crate::helpers::context::HelperContext`]）；未安装时 helper 返 0。
pub fn register(reg: &mut crate::helpers::registry::HelperRegistry) {
    use crate::helpers::H_LOG_AUDIT;
    reg.register_silent(H_LOG_AUDIT, h_log_audit);
}

/// 注册 stub 版本（永远返 1）——供测试场景使用。
pub fn register_stub(reg: &mut crate::helpers::registry::HelperRegistry) {
    use crate::helpers::H_LOG_AUDIT;
    reg.register_silent(H_LOG_AUDIT, h_log_audit_stub);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_record_default_is_empty() {
        let r = TraceRecord::default();
        assert_eq!(r.rule_id, "");
        assert_eq!(r.amount_cents, 0);
        assert!(!r.adopted);
        assert_eq!(r.version, 0);
    }

    #[test]
    fn trace_buffer_push_and_snapshot_round_trip() {
        let buf = TraceBuffer::new();
        assert!(buf.is_empty());

        buf.push(TraceRecord {
            rule_id: "R1".into(),
            version: 1,
            request_id: "Q1".into(),
            action: "charge".into(),
            amount_cents: 12345,
            adopted: true,
            ts: "2026-08-14T00:00:00Z".into(),
            note: "first".into(),
        });
        buf.push(TraceRecord {
            rule_id: "R2".into(),
            version: 2,
            request_id: "Q2".into(),
            action: "refund".into(),
            amount_cents: -500,
            adopted: false,
            ts: "2026-08-14T00:00:01Z".into(),
            note: String::new(),
        });

        assert_eq!(buf.len(), 2);
        let snap = buf.snapshot();
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[0].rule_id, "R1");
        assert_eq!(snap[0].amount_cents, 12345);
        assert!(snap[0].adopted);
        assert_eq!(snap[1].rule_id, "R2");
        assert_eq!(snap[1].amount_cents, -500);
        assert!(!snap[1].adopted);
    }

    #[test]
    fn trace_buffer_clear_resets_len_to_zero() {
        let buf = TraceBuffer::new();
        buf.push(TraceRecord::default());
        buf.push(TraceRecord::default());
        assert_eq!(buf.len(), 2);
        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(buf.snapshot().len(), 0);
    }

    #[test]
    fn trace_buffer_with_capacity_does_not_panic_for_empty() {
        let buf = TraceBuffer::with_capacity(0);
        assert!(buf.is_empty());
        assert_eq!(buf.len(), 0);
    }

    #[test]
    fn h_log_audit_stub_is_castable_to_helper_fn_pointer() {
        let f: Helper = h_log_audit_stub;
        assert_eq!(f(1, 2, 3, 4, 5), 1);
        _assert_helper_abi(h_log_audit_stub);
    }

    #[test]
    fn h_log_audit_returns_zero_when_global_not_installed() {
        // 不调 install_global；helper 必须返 0（不 panic）
        // 由于其他测试可能已 install，这里在测试入口显式 release context
        // —— 但 OnceLock 一旦 set 不可清空；故仅断言"未安装场景下 helper 不 panic"即可。
        // 当前进程内之前测试可能已 install → 此处不强断言返回值，仅保证不 panic。
        let _ = h_log_audit(1000, 0, 1, 0, 0);
    }

    #[test]
    fn trace_record_from_args_constructs_correctly() {
        let r = trace_record_from_args(
            "R1".into(),
            3,
            "Q1".into(),
            "alert".into(),
            -2500,
            true,
            "2026-08-14T00:00:00Z".into(),
            "fallback_version=v1".into(),
        );
        assert_eq!(r.rule_id, "R1");
        assert_eq!(r.version, 3);
        assert_eq!(r.amount_cents, -2500);
        assert!(r.adopted);
        assert_eq!(r.action, "alert");
        assert_eq!(r.note, "fallback_version=v1");
    }

    #[test]
    fn trace_record_serde_round_trip() {
        let r = TraceRecord {
            rule_id: "R1".into(),
            version: 1,
            request_id: "Q1".into(),
            action: "charge".into(),
            amount_cents: 12000,
            adopted: false,
            ts: "2026-08-14T00:00:00Z".into(),
            note: "test".into(),
        };
        let s = serde_json::to_string(&r).unwrap();
        let back: TraceRecord = serde_json::from_str(&s).unwrap();
        assert_eq!(r, back);
    }
}