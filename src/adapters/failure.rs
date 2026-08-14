//! 失败回退策略：verifier / helper / 字段三类异常的统一降级通路。
//!
//! ## 产品主路径
//!
//! ```text
//! 沙箱执行 → 遇三类异常 → FailurePolicy::on_* →
//!   ├─ verifier 拒收 / helper 超时 → 查上一可用版本 →
//!   │    ├─ 找到 → status=Retired + 回退 FallbackDecision::RollbackTo(v)
//!   │    └─ 没有 → FallbackDecision::HaltAndAlert（全停待人工）
//!   └─ 字段越界 / helper 未注册 → 不动 status → FallbackDecision::RejectAndSuggest
//! 所有路径必须写一条 audit_traces（adopted=false, action='alert', reason=具体原因）
//! ```
//!
//! **设计原则**（与 `spec.md` `closure_dimensions` 对齐）：
//!
//! 1. **不静默推进**：任何降级路径都必须落审计 + 改 `rules.status`（verifier/helper 路径）；
//! 2. **业务侧只看到回退决策**：本模块不返回错误给 HIS 主流程——回退本身就是结论；
//! 3. **时间戳与 UUID 落库**：trace_id 走 uuid v4，ts 走 ISO-8601（与 `helpers/audit.rs` 保持一致）。
//!
//! ## 与源产品对照（github_ref/rbpf/src/error.rs）
//!
//! 源产品的 `EbpfError` 仅返回错误枚举；上层（用户态 VM）决定是 abort 还是 retry。
//! 本实现把"上层决策"显式建模为 [`FailurePolicy`]：把"verifier 拒收 / helper 超时 / 字段越界"
//! 三种错误统一折成「回退决策 + 审计写入 + 状态变更」的复合动作，与医院 HIS 主流程的
//! 「试运行失败 → 立即回退」运维约定对齐。
//!
//! ## 与 task 24 的边界
//!
//! - 本模块**只写 `audit_traces` 表**，不读、不导出；task 24 的 `store::audit::export_audit_jsonl`
//!   会自然地把 `reason` 列带进 JSONL；
//! - 本模块**只改 `rules.status` 到 Retired**，不动其他列；task 23 的 `RuleStatus` 枚举与
//!   五态状态机表会复用 `STATUS_RETIRED` 常量。

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};
use thiserror::Error;
use uuid::Uuid;

use super::settlement::RuleProgramSource;
use crate::ids::{RequestId, RuleId, Version};
use crate::store::db::DbError;
use crate::store::rules::{self, RuleStatus};

/// 失败类型分类（决定回退路径与审计 reason 文案）。
///
/// 五个变体映射到沙箱执行流水线上的五个"明确中止点"：
/// - `VerifierReject`：装载期 `verify_with_allowlist` 拒收（未 EXIT / 长度 / 字段 / 立即数）。
/// - `HelperTimeout`：运行期 `dispatch_with_timeout` 超时（HELPER_TIMEOUT_MS 触发）。
/// - `FieldViolation`：运行期 `FieldAllowlist::check_field_access_u64` 拒收（白名单外）。
/// - `HelperNotRegistered`：运行期 `HelperRegistry::dispatch` 命中未注册 key。
/// - `InterpreterAbort`：运行期 `execute_for_view_traced` 兜底抛错（步数 / 栈深超限等）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureKind {
    /// 装载期 verifier 拒收（EXIT / 长度 / 字段白名单 / 立即数 / 指令超限）。
    VerifierReject,
    /// 运行期 helper 调度超时。
    HelperTimeout,
    /// 运行期字段白名单外访问。
    FieldViolation,
    /// 运行期 helper 未注册。
    HelperNotRegistered,
    /// 运行期解释器异常中止（步数 / 栈深超限等）。
    InterpreterAbort,
}

impl FailureKind {
    /// 审计 `reason` 字段前缀（中文可读，进 JSONL 与飞检材料）。
    pub fn reason_zh(&self) -> &'static str {
        match self {
            Self::VerifierReject => "verifier 拒收",
            Self::HelperTimeout => "helper 超时",
            Self::FieldViolation => "字段白名单越界",
            Self::HelperNotRegistered => "helper 未注册",
            Self::InterpreterAbort => "解释器中止",
        }
    }

    /// 审计 `action` 字符串：恒为 `"alert"`（与 `spec.md` 输出闭环的 `action` 枚举对齐）。
    pub fn action_str(&self) -> &'static str {
        "alert"
    }
}

impl fmt::Display for FailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason_zh())
    }
}

/// 回退决策——HIS 主流程据此决定如何落地。
///
/// 三种变体由 [`FailurePolicy`] 根据"失败类型 + 是否有上一可用版本"决定：
///
/// - [`FallbackDecision::RollbackTo`]：verifier / helper 类异常 + 找到上一版本 → 改 `Retired`，
///   把执行路由切回 `fallback_version`。
/// - [`FallbackDecision::HaltAndAlert`]：verifier / helper 类异常 + 没有上一版本 → 全停，
///   等待人工确认上线（**不**自动降级到老规则，因为不存在老规则）。
/// - [`FallbackDecision::RejectAndSuggest`]：字段越界 / helper 未注册 → 单点拒采纳，
///   不影响规则主状态；建议信息进审计 + 走人工通道。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FallbackDecision {
    /// 回退到上一可用版本。`Status` 字段已同步落到 `Retired`。
    RollbackTo(Version),
    /// 全停待人工：当前规则链上没有已发布版本可回退。
    HaltAndAlert,
    /// 单点拒采纳，不影响规则主状态。`suggestion` 给出可读修复建议。
    RejectAndSuggest { suggestion: String },
}

impl FallbackDecision {
    /// 是否要求"全停"（HIS 主流程不得继续执行）。
    pub fn is_halt(&self) -> bool {
        matches!(self, Self::HaltAndAlert)
    }

    /// 若决策指向具体回退版本则返回之；否则返回 `None`。
    pub fn rollback_target(&self) -> Option<Version> {
        match self {
            Self::RollbackTo(v) => Some(*v),
            _ => None,
        }
    }
}

/// 失败回退策略：包装 DB 连接 + 规则源，提供三类降级入口。
///
/// 内部约定：
///
/// - `conn` 必须是已通过 [`crate::store::db::open`] 完成 v1+v2 迁移的 SQLite 连接；
/// - `rules` 负责"查上一可用版本"（[`.previous_version`]），本模块不感知 byte 形态；
/// - 所有写入走 `Mutex<Connection>` 串行化（axum 单进程模型足够）。
///
/// [`crate::store::db::open`]: crate::store::db::open
/// [`.previous_version`]: crate::adapters::settlement::RuleProgramSource::previous_version
pub struct FailurePolicy {
    conn: Arc<Mutex<Connection>>,
    rules: Arc<dyn RuleProgramSource>,
}

/// 失败回退策略自身的错误——DB 锁中毒或 SQLite 错误。
///
/// **注意**：本模块的三个 `on_*` 方法**不会**因为"找不到上一版本"而返回错误；
/// 找不到会折成 [`FallbackDecision::HaltAndAlert`]。仅 DB 写入失败才返回 [`FailureError`]。
#[derive(Debug, Error)]
pub enum FailureError {
    /// SQLite 连接 `Mutex` 中毒（lock failed）。罕见；通常意味着另一个持有者 panic。
    #[error("FailurePolicy DB 连接锁失败：{0}")]
    Lock(String),

    /// DB 写入错误（audit insert / status update）。
    #[error("FailurePolicy DB 写入失败：{0}")]
    Db(#[from] DbError),
}

impl FailurePolicy {
    /// 构造失败回退策略。
    ///
    /// - `conn` 通常是 [`crate::api::state::AppState::db`] 同一份 `Arc<Mutex<Connection>>`；
    /// - `rules` 通常是装载期已经持有规则字节码的 [`RuleProgramSource`] 实现
    ///   （首版 [`InMemoryRuleSource`]，task 14 后接入 SQLite `RuleStore`）。
    ///
    /// [`crate::api::state::AppState::db`]: crate::api::state::AppState::db
    /// [`InMemoryRuleSource`]: crate::adapters::settlement::InMemoryRuleSource
    pub fn new(conn: Arc<Mutex<Connection>>, rules: Arc<dyn RuleProgramSource>) -> Self {
        Self { conn, rules }
    }

    /// **verifier 拒收**回退入口（装载期触发）。
    ///
    /// 典型触发场景：
    /// - 物价员上传一条未以 `OP_EXIT` 结尾的字节码；
    /// - 字段白名单与规则声明字段不一致；
    /// - 立即数越界（百分比 200、限价 0 等）；
    /// - 指令数超过 `PROG_MAX_INSNS`。
    ///
    /// 行为：
    /// 1. 查 `rules.previous_version(rule_id, version)` 找上一可用版本；
    /// 2. **若找到**：把当前 `(rule_id, version)` 的 `status` 置为 `Retired`（仅状态变更），
    ///    返回 [`FallbackDecision::RollbackTo(prev)`]；
    /// 3. **若没有**：返回 [`FallbackDecision::HaltAndAlert`]（**不**改 `Retired`，避免历史
    ///    状态被覆盖；
    /// 4. 写一条 `audit_traces`：`action="alert"` / `adopted=0` / `reason="verifier 拒收: ..."`。
    pub fn on_verifier_reject(
        &self,
        rule_id: &RuleId,
        version: Version,
        insn_index: Option<usize>,
        reason: &str,
    ) -> Result<FallbackDecision, FailureError> {
        let fallback = self.rules.previous_version(rule_id, version);
        let detail = match (insn_index, reason) {
            (Some(idx), r) => format!("insn #{idx}：{r}"),
            (None, r) => r.to_string(),
        };
        match fallback {
            Some(prev) => {
                self.retire_version(rule_id, version)?;
                self.write_audit(
                    rule_id,
                    version,
                    None,
                    FailureKind::VerifierReject,
                    None,
                    &detail,
                )?;
                Ok(FallbackDecision::RollbackTo(prev))
            }
            None => {
                // 全停：不改 status（避免历史 Retired 记录被擦），但仍写审计。
                self.write_audit(
                    rule_id,
                    version,
                    None,
                    FailureKind::VerifierReject,
                    None,
                    &detail,
                )?;
                Ok(FallbackDecision::HaltAndAlert)
            }
        }
    }

    /// **helper 调度超时**回退入口（运行期触发）。
    ///
    /// 典型触发场景：
    /// - `h_get_item_price` 调用 HIS 价格服务超时（> `HELPER_TIMEOUT_MS`）；
    /// - `h_get_insurance_ratio` 调用医保目录接口超时；
    /// - `h_calc_prepayment` 调用结算服务超时。
    ///
    /// 行为：与 [`on_verifier_reject`] 一致——查上一版本 → 找到则 `Retired` + 回退，
    /// 没有则全停 + 审计；reason 字段包含 `helper key + 超时时长`，便于运维按 helper 维度聚合告警。
    pub fn on_helper_timeout(
        &self,
        rule_id: &RuleId,
        version: Version,
        helper_key: u32,
        request_id: Option<RequestId>,
        timeout_ms: u64,
    ) -> Result<FallbackDecision, FailureError> {
        let fallback = self.rules.previous_version(rule_id, version);
        let detail = format!(
            "helper key={helper_key} 在 {timeout_ms}ms 内未返回（建议探活该 helper 对接的服务）"
        );
        match fallback {
            Some(prev) => {
                self.retire_version(rule_id, version)?;
                self.write_audit(
                    rule_id,
                    version,
                    request_id,
                    FailureKind::HelperTimeout,
                    Some(helper_key),
                    &detail,
                )?;
                Ok(FallbackDecision::RollbackTo(prev))
            }
            None => {
                self.write_audit(
                    rule_id,
                    version,
                    request_id,
                    FailureKind::HelperTimeout,
                    Some(helper_key),
                    &detail,
                )?;
                Ok(FallbackDecision::HaltAndAlert)
            }
        }
    }

    /// **字段白名单越界**回退入口（运行期触发）。
    ///
    /// 与 verifier / helper 路径**不同**：字段越界是**规则声明问题**而非**对接层 / 字节码
    /// 问题**——把当前版本 `Retired` 会让"加白名单后重试"的用户路径被堵死。
    ///
    /// 行为：
    /// 1. **不**改 `rules.status`（保持规则主状态不变）；
    /// 2. 写 `audit_traces`：`action="alert"` / `adopted=0` / `reason="字段 X 不在白名单（已声明：..）"`；
    /// 3. 返回 [`FallbackDecision::RejectAndSuggest`]，`suggestion` 给出可读修复建议
    ///    （"请将该字段加入白名单后重试"）。
    pub fn on_field_violation(
        &self,
        rule_id: &RuleId,
        version: Version,
        field_id: u32,
        allowed: &[u32],
        opc: Option<u32>,
    ) -> Result<FallbackDecision, FailureError> {
        let mut allowed_sorted = allowed.to_vec();
        allowed_sorted.sort_unstable();
        let detail = format!(
            "字段 {field_id} 不在白名单（已声明：{allowed_sorted:?}）"
        );
        let suggestion = format!(
            "字段 {field_id} 不在白名单（已声明：{allowed_sorted:?}）。请将该字段加入白名单后重试。"
        );
        self.write_audit(
            rule_id,
            version,
            None,
            FailureKind::FieldViolation,
            opc,
            &detail,
        )?;
        Ok(FallbackDecision::RejectAndSuggest { suggestion })
    }

    /// **helper 未注册**回退入口（运行期触发）。
    ///
    /// 与 [`on_field_violation`] 同形：单点拒采纳，不动规则主状态，suggestion 提示注册 helper。
    pub fn on_helper_not_registered(
        &self,
        rule_id: &RuleId,
        version: Version,
        helper_key: u32,
    ) -> Result<FallbackDecision, FailureError> {
        let detail = format!("helper key={helper_key} 未注册到 HelperRegistry");
        let suggestion = format!(
            "helper key={helper_key} 未注册。请在启动配置中通过 register_default / register_silent 注册该 helper 后重试。"
        );
        self.write_audit(
            rule_id,
            version,
            None,
            FailureKind::HelperNotRegistered,
            Some(helper_key),
            &detail,
        )?;
        Ok(FallbackDecision::RejectAndSuggest { suggestion })
    }

    /// **解释器中止**回退入口（运行期触发）。
    ///
    /// 典型场景：`execute_for_view_traced` 返回 `Err`（如步数耗尽、栈深超限等 verifier 漏检
    /// 的兜底情形）。行为与 verifier 拒收一致——查上一版本 → 回退或全停。
    pub fn on_interpreter_abort(
        &self,
        rule_id: &RuleId,
        version: Version,
        request_id: Option<RequestId>,
        reason: &str,
    ) -> Result<FallbackDecision, FailureError> {
        let fallback = self.rules.previous_version(rule_id, version);
        match fallback {
            Some(prev) => {
                self.retire_version(rule_id, version)?;
                self.write_audit(
                    rule_id,
                    version,
                    request_id,
                    FailureKind::InterpreterAbort,
                    None,
                    reason,
                )?;
                Ok(FallbackDecision::RollbackTo(prev))
            }
            None => {
                self.write_audit(
                    rule_id,
                    version,
                    request_id,
                    FailureKind::InterpreterAbort,
                    None,
                    reason,
                )?;
                Ok(FallbackDecision::HaltAndAlert)
            }
        }
    }

    // ---- 内部实现 ----

    /// 把指定 `(rule_id, version)` 的状态置为 `Retired`。
    ///
    /// 若记录不存在（罕见：rule 装载流水线中途被人工删除）则**不报错**——审计照常写，
    /// FallbackDecision 仍按"查到的上一版本"返回。
    fn retire_version(&self, rule_id: &RuleId, version: Version) -> Result<(), FailureError> {
        let conn = self.lock_conn()?;
        let _updated = rules::update_status(&conn, rule_id, version, RuleStatus::Retired)?;
        Ok(())
    }

    /// 写一条 `audit_traces`（`action="alert"` / `adopted=0`）。
    ///
    /// `opc` 字段语义视 `kind` 而定：
    /// - `HelperTimeout` / `HelperNotRegistered` → helper key（u32）；
    /// - `FieldViolation` → 触发越界的指令 opcode（u32）；
    /// - `VerifierReject` / `InterpreterAbort` → 不填（`opc=0`）。
    ///
    /// `reason` 字段填充中文可读原因；schema v2 已添加 `reason TEXT NOT NULL DEFAULT ''`。
    fn write_audit(
        &self,
        rule_id: &RuleId,
        version: Version,
        request_id: Option<RequestId>,
        kind: FailureKind,
        opc: Option<u32>,
        reason: &str,
    ) -> Result<(), FailureError> {
        let conn = self.lock_conn()?;
        let trace_id = Uuid::new_v4().to_string();
        let req_id_str = request_id.map(|r| r.to_string()).unwrap_or_default();
        let ts = now_iso8601();
        let opc_i64 = opc.map(|v| v as i64).unwrap_or(0);
        let full_reason = format!("{}：{}", kind.reason_zh(), reason);
        conn.execute(
            r#"
            INSERT INTO audit_traces (
                trace_id, rule_id, version, request_id, opc, action,
                amount_cents, adopted, helper_calls, ts, reason
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            "#,
            params![
                trace_id,
                rule_id.to_string(),
                version.value() as i64,
                req_id_str,
                opc_i64,
                kind.action_str(), // "alert"
                0_i64,             // amount_cents
                0_i64,             // adopted = false (per task 22 spec)
                0_i64,             // helper_calls
                ts,
                full_reason,
            ],
        )
        .map_err(|e| {
            DbError::Open {
                path: std::path::PathBuf::from("<audit_traces>"),
                source: e,
            }
        })?;
        Ok(())
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, FailureError> {
        self.conn.lock().map_err(|e| FailureError::Lock(e.to_string()))
    }
}

/// 当前 UTC 时间的 ISO-8601 字符串（秒级精度，`YYYY-MM-DDTHH:MM:SSZ`）。
///
/// **实现说明**：本模块刻意不引入 `chrono` / `time` crate——`Cargo.toml` 无此依赖，
/// 且 helper 层（`helpers/audit.rs`）明示「helper 层不调 chrono；由调用方组装」，
/// 本模块沿用同一约定。系统时间回退到 `UNIX_EPOCH` 时回退字符串 `"1970-01-01T00:00:00Z"`。
fn now_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // 简单 UTC 日期时间换算（不依赖 chrono）
    format_unix_seconds_as_iso8601(secs)
}

/// 把 UNIX 秒数格式化为 `YYYY-MM-DDTHH:MM:SSZ`（UTC）。
///
/// 借鉴 chrono's civil-from-days 算法：避免引入 chrono 依赖。
/// 范围支持 1970-01-01 至 9999-12-31（u64 秒数下足够到 2106 年）。
fn format_unix_seconds_as_iso8601(secs: u64) -> String {
    // 把秒数拆成"自 1970-01-01 起的天数 + 当日秒数"
    let secs_per_day = 86_400_u64;
    let days = (secs / secs_per_day) as i64;
    let secs_of_day = (secs % secs_per_day) as u32;

    let (hour, min, sec) = (
        (secs_of_day / 3600) as u8,
        ((secs_of_day % 3600) / 60) as u8,
        (secs_of_day % 60) as u8,
    );

    // civil_from_days 逆运算（Howard Hinnant 算法）→ year / month / day
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y, m, d, hour, min, sec
    )
}

/// Howard Hinnant civil_from_days：自 1970-01-01 起的天数 → (年, 月, 日)。
///
/// 与 chrono::NaiveDate 的内部实现完全一致；本模块独立实现以避免新增依赖。
/// 算法描述：https://howardhinnant.github.io/date_algorithms.html
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    // z 是自 1970-01-01 起的天数（可为负）。
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::settlement::InMemoryRuleSource;
    use crate::store::db::open as open_db;
    use crate::store::db::STATUS_RETIRED;
    use tempfile::tempdir;

    /// 测试 fixture：open 一个 in-memory 化的临时 SQLite + 一个内存规则源。
    /// 把 `v1` / `v2` 两条字节码塞进去（v1 合法 / v2 可故意设为非法）。
    struct Fixture {
        conn: Arc<Mutex<Connection>>,
        rules: Arc<InMemoryRuleSource>,
        rule_id: RuleId,
        // 可选 v2 字节码；None 表示 v2 没装载（用于"无上一版本"测试）
        #[allow(dead_code)]
        v2: Option<Vec<u8>>,
    }

    fn make_fixture(v2: Option<Vec<u8>>) -> Fixture {
        let dir = tempdir().expect("tempdir");
        let conn = open_db(dir.path().join("failure.db")).expect("open_db");

        // v1 合法：OP_LOAD_PRICE → OP_EXIT
        let v1: Vec<u8> = {
            use crate::bytecode::{Insn, OP_EXIT, OP_LOAD_PRICE};
            let insns = [
                Insn::new(OP_LOAD_PRICE, 0, 0, 0, 2),
                Insn::new(OP_EXIT, 0, 0, 0, 0),
            ];
            insns.iter().flat_map(|i| i.to_bytes().to_vec()).collect()
        };

        let rule_id = RuleId::new();
        let mut src = InMemoryRuleSource::new();
        src.insert(&rule_id, Version(1), v1);
        if let Some(v2_bytes) = v2.clone() {
            src.insert(&rule_id, Version(2), v2_bytes);
        }

        // 也写入 rules 表（让 status update 有真实目标）
        conn.execute(
            "INSERT INTO rules (rule_id, version, status, bytecode, bytecode_hash)
             VALUES (?1, ?2, 'Published', ?3, 'hash-v1')",
            rusqlite::params![rule_id.to_string(), 1i64, vec![0u8; 16]],
        )
        .expect("insert v1");
        if v2.is_some() {
            conn.execute(
                "INSERT INTO rules (rule_id, version, status, bytecode, bytecode_hash)
                 VALUES (?1, ?2, 'Published', ?3, 'hash-v2')",
                rusqlite::params![rule_id.to_string(), 2i64, vec![0u8; 16]],
            )
            .expect("insert v2");
        }

        Fixture {
            conn: Arc::new(Mutex::new(conn)),
            rules: Arc::new(src),
            rule_id,
            v2,
        }
    }

    /// 读 rules 表某版本状态。
    fn read_status(conn: &Connection, rule_id: &RuleId, version: Version) -> Option<String> {
        conn.query_row(
            "SELECT status FROM rules WHERE rule_id = ?1 AND version = ?2",
            rusqlite::params![rule_id.to_string(), version.value()],
            |row| row.get(0),
        )
        .ok()
    }

    /// 读 audit_traces 表行数。
    fn count_audit(conn: &Connection, rule_id: &RuleId) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM audit_traces WHERE rule_id = ?1",
            rusqlite::params![rule_id.to_string()],
            |row| row.get(0),
        )
        .unwrap_or(0)
    }

    /// 读 audit_traces 表最新一行（按 ts 倒序）。
    ///
    /// `adopted` 列在 schema 中为 INTEGER（0/1），故按 `i64` 读取并在测试中比 0。
    fn last_audit(
        conn: &Connection,
        rule_id: &RuleId,
    ) -> (String, i64, i64, String) {
        conn.query_row(
            "SELECT action, adopted, version, reason FROM audit_traces \
             WHERE rule_id = ?1 ORDER BY ts DESC LIMIT 1",
            rusqlite::params![rule_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .expect("last audit row")
    }

    // ---------------- FailureKind 文案 ----------------

    #[test]
    fn failure_kind_reason_zh_and_action_str_are_chinese_and_stable() {
        assert_eq!(FailureKind::VerifierReject.reason_zh(), "verifier 拒收");
        assert_eq!(FailureKind::HelperTimeout.reason_zh(), "helper 超时");
        assert_eq!(FailureKind::FieldViolation.reason_zh(), "字段白名单越界");
        assert_eq!(FailureKind::HelperNotRegistered.reason_zh(), "helper 未注册");
        assert_eq!(FailureKind::InterpreterAbort.reason_zh(), "解释器中止");
        for k in [
            FailureKind::VerifierReject,
            FailureKind::HelperTimeout,
            FailureKind::FieldViolation,
            FailureKind::HelperNotRegistered,
            FailureKind::InterpreterAbort,
        ] {
            assert_eq!(k.action_str(), "alert");
        }
    }

    #[test]
    fn failure_kind_display_uses_reason_zh() {
        let k = FailureKind::HelperTimeout;
        let s = format!("{k}");
        assert_eq!(s, "helper 超时");
    }

    // ---------------- FallbackDecision 辅助 ----------------

    #[test]
    fn fallback_decision_halt_and_target_helpers() {
        let d = FallbackDecision::RollbackTo(Version(3));
        assert!(!d.is_halt());
        assert_eq!(d.rollback_target(), Some(Version(3)));

        let d = FallbackDecision::HaltAndAlert;
        assert!(d.is_halt());
        assert_eq!(d.rollback_target(), None);

        let d = FallbackDecision::RejectAndSuggest {
            suggestion: "请重试".into(),
        };
        assert!(!d.is_halt());
        assert_eq!(d.rollback_target(), None);
    }

    // ---------------- on_verifier_reject ----------------

    #[test]
    fn on_verifier_reject_falls_back_to_previous_version_and_writes_audit() {
        // 既有 v1 又有 v2：v2 拒收 → 回退 v1
        let fx = make_fixture(Some(vec![0u8; 8])); // v2 故意 8 字节 0
        let policy = FailurePolicy::new(fx.conn.clone(), fx.rules.clone());

        let decision = policy
            .on_verifier_reject(&fx.rule_id, Version(2), Some(0), "未以 EXIT 结尾")
            .expect("on_verifier_reject");

        // 1) 决策：RollbackTo(v1)
        match decision {
            FallbackDecision::RollbackTo(v) => assert_eq!(v, Version(1)),
            other => panic!("期望 RollbackTo(v1)，实得 {other:?}"),
        }

        // 2) rules.status(v2) → Retired
        let conn = fx.conn.lock().unwrap();
        assert_eq!(
            read_status(&conn, &fx.rule_id, Version(2)).as_deref(),
            Some(STATUS_RETIRED),
        );
        // v1 状态保持 Published（不被波及）
        assert_eq!(
            read_status(&conn, &fx.rule_id, Version(1)).as_deref(),
            Some("Published"),
        );

        // 3) 审计行：adopted=0 / action=alert / reason 含 verifier 拒收 + insn_index
        assert_eq!(count_audit(&conn, &fx.rule_id), 1);
        let (action, adopted, version, reason) = last_audit(&conn, &fx.rule_id);
        assert_eq!(action, "alert");
        assert_eq!(adopted, 0, "adopted 列 INTEGER，0 = false");
        assert_eq!(version, 2);
        assert!(reason.contains("verifier 拒收"));
        assert!(reason.contains("未以 EXIT 结尾"));
        assert!(reason.contains("insn #0"));
    }

    #[test]
    fn on_verifier_reject_halts_when_no_previous_version() {
        // 只有 v1：拒收 → 全停（**不**改 Retired，无上一版本可退）
        let fx = make_fixture(None);
        let policy = FailurePolicy::new(fx.conn.clone(), fx.rules.clone());

        let decision = policy
            .on_verifier_reject(&fx.rule_id, Version(1), None, "结构异常")
            .expect("on_verifier_reject");

        assert_eq!(decision, FallbackDecision::HaltAndAlert);

        // rules.status(v1) 仍为 Published（不改成 Retired，避免擦掉历史记录）
        let conn = fx.conn.lock().unwrap();
        assert_eq!(
            read_status(&conn, &fx.rule_id, Version(1)).as_deref(),
            Some("Published"),
        );

        // 审计照常写一行
        assert_eq!(count_audit(&conn, &fx.rule_id), 1);
        let (action, adopted, _version, reason) = last_audit(&conn, &fx.rule_id);
        assert_eq!(action, "alert");
        assert_eq!(adopted, 0);
        assert!(reason.contains("verifier 拒收"));
        assert!(reason.contains("结构异常"));
    }

    // ---------------- on_helper_timeout ----------------

    #[test]
    fn on_helper_timeout_falls_back_to_previous_version_and_writes_audit() {
        // 既有 v1 又有 v2：v2 跑 helper 超时 → 回退 v1
        let fx = make_fixture(Some(vec![0u8; 16])); // v2 占位 16 字节
        let policy = FailurePolicy::new(fx.conn.clone(), fx.rules.clone());

        let req_id = RequestId::new();
        let decision = policy
            .on_helper_timeout(
                &fx.rule_id,
                Version(2),
                1, // H_GET_ITEM_PRICE
                Some(req_id),
                200, // HELPER_TIMEOUT_MS
            )
            .expect("on_helper_timeout");

        match decision {
            FallbackDecision::RollbackTo(v) => assert_eq!(v, Version(1)),
            other => panic!("期望 RollbackTo(v1)，实得 {other:?}"),
        }

        let conn = fx.conn.lock().unwrap();
        // v2 → Retired
        assert_eq!(
            read_status(&conn, &fx.rule_id, Version(2)).as_deref(),
            Some(STATUS_RETIRED),
        );

        // 审计行：action=alert, opc=helper key, reason 含超时时长
        assert_eq!(count_audit(&conn, &fx.rule_id), 1);
        let (action, adopted, version, reason) = last_audit(&conn, &fx.rule_id);
        assert_eq!(action, "alert");
        assert_eq!(adopted, 0);
        assert_eq!(version, 2);
        assert!(reason.contains("helper 超时"));
        assert!(reason.contains("key=1"));
        assert!(reason.contains("200ms"));

        // request_id 已写入 audit 行（不必断言 trace_id 等）
        let req_id_str: String = conn
            .query_row(
                "SELECT request_id FROM audit_traces WHERE rule_id = ?1",
                rusqlite::params![fx.rule_id.to_string()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(req_id_str, req_id.to_string());
    }

    #[test]
    fn on_helper_timeout_halts_when_no_previous_version() {
        let fx = make_fixture(None);
        let policy = FailurePolicy::new(fx.conn.clone(), fx.rules.clone());

        let decision = policy
            .on_helper_timeout(&fx.rule_id, Version(1), 2, None, 50)
            .expect("on_helper_timeout");

        assert_eq!(decision, FallbackDecision::HaltAndAlert);
        let conn = fx.conn.lock().unwrap();
        assert_eq!(count_audit(&conn, &fx.rule_id), 1);
    }

    // ---------------- on_field_violation ----------------

    #[test]
    fn on_field_violation_rejects_without_changing_status() {
        // 字段越界：**不**改 rules.status（让"补白名单后重试"路径不被堵死）
        let fx = make_fixture(Some(vec![0u8; 16]));
        let policy = FailurePolicy::new(fx.conn.clone(), fx.rules.clone());

        let decision = policy
            .on_field_violation(&fx.rule_id, Version(2), 99, &[2, 3, 4], Some(0x20))
            .expect("on_field_violation");

        match decision {
            FallbackDecision::RejectAndSuggest { suggestion } => {
                assert!(suggestion.contains("99"));
                assert!(suggestion.contains("请将该字段加入白名单后重试"));
                assert!(suggestion.contains("[2, 3, 4]"));
            }
            other => panic!("期望 RejectAndSuggest，实得 {other:?}"),
        }

        let conn = fx.conn.lock().unwrap();
        // v2 状态保持 Published（**不**改 Retired）
        assert_eq!(
            read_status(&conn, &fx.rule_id, Version(2)).as_deref(),
            Some("Published"),
        );
        // 审计照常写
        assert_eq!(count_audit(&conn, &fx.rule_id), 1);
        let (action, adopted, version, reason) = last_audit(&conn, &fx.rule_id);
        assert_eq!(action, "alert");
        assert_eq!(adopted, 0);
        assert_eq!(version, 2);
        assert!(reason.contains("字段白名单越界"));
        assert!(reason.contains("99"));
    }

    // ---------------- on_helper_not_registered ----------------

    #[test]
    fn on_helper_not_registered_rejects_with_suggestion() {
        let fx = make_fixture(Some(vec![0u8; 16]));
        let policy = FailurePolicy::new(fx.conn.clone(), fx.rules.clone());

        let decision = policy
            .on_helper_not_registered(&fx.rule_id, Version(2), 42)
            .expect("on_helper_not_registered");

        match decision {
            FallbackDecision::RejectAndSuggest { suggestion } => {
                assert!(suggestion.contains("42"));
                assert!(suggestion.contains("未注册"));
                assert!(suggestion.contains("register_default"));
            }
            other => panic!("期望 RejectAndSuggest，实得 {other:?}"),
        }

        let conn = fx.conn.lock().unwrap();
        assert_eq!(
            read_status(&conn, &fx.rule_id, Version(2)).as_deref(),
            Some("Published"),
        );
        let (_action, _adopted, _version, reason) = last_audit(&conn, &fx.rule_id);
        assert!(reason.contains("helper 未注册"));
        assert!(reason.contains("key=42"));
    }

    // ---------------- on_interpreter_abort ----------------

    #[test]
    fn on_interpreter_abort_falls_back_to_previous_version() {
        let fx = make_fixture(Some(vec![0u8; 16]));
        let policy = FailurePolicy::new(fx.conn.clone(), fx.rules.clone());

        let req_id = RequestId::new();
        let decision = policy
            .on_interpreter_abort(
                &fx.rule_id,
                Version(2),
                Some(req_id),
                "步数耗尽 (executed 1_000_001 steps)",
            )
            .expect("on_interpreter_abort");

        match decision {
            FallbackDecision::RollbackTo(v) => assert_eq!(v, Version(1)),
            other => panic!("期望 RollbackTo(v1)，实得 {other:?}"),
        }

        let conn = fx.conn.lock().unwrap();
        assert_eq!(
            read_status(&conn, &fx.rule_id, Version(2)).as_deref(),
            Some(STATUS_RETIRED),
        );
        let (_action, _adopted, _version, reason) = last_audit(&conn, &fx.rule_id);
        assert!(reason.contains("解释器中止"));
        assert!(reason.contains("步数耗尽"));
    }

    // ---------------- 时间戳格式化 ----------------

    #[test]
    fn iso8601_format_matches_known_unix_seconds() {
        // 0 → 1970-01-01T00:00:00Z
        assert_eq!(format_unix_seconds_as_iso8601(0), "1970-01-01T00:00:00Z");
        // 2026-08-14T00:00:00Z = 1_786_665_600 秒
        // 计算：1970-01-01 → 2026-01-01 = 56 年 = 56*365 + 14 个闰年(1972..2024)
        //     = 20440 + 14 = 20454 天 = 1_767_225_600 秒
        //     + 31+28+31+30+31+30+31+13 = 225 天 = 19_440_000 秒
        //     = 1_786_665_600 秒
        assert_eq!(
            format_unix_seconds_as_iso8601(1_786_665_600),
            "2026-08-14T00:00:00Z"
        );
        // 跨日：2026-08-14T23:59:59Z = 1_786_665_600 + 86399
        assert_eq!(
            format_unix_seconds_as_iso8601(1_786_665_600 + 86_399),
            "2026-08-14T23:59:59Z"
        );
    }

    #[test]
    fn iso8601_handles_day_rollover_to_next_month() {
        // 2026-09-01T00:00:00Z = 2026-08-14T00:00:00Z + 18 天 = 1_786_665_600 + 18*86_400
        let secs = 1_786_665_600 + 18 * 86_400;
        assert_eq!(secs, 1_788_220_800);
        let s = format_unix_seconds_as_iso8601(secs);
        assert_eq!(s, "2026-09-01T00:00:00Z");
    }

    #[test]
    fn iso8601_handles_leap_year_boundary() {
        // 2028 是闰年；2028-02-29 之后是 2028-03-01
        // 2028-01-01T00:00:00Z：1970-01-01 → 2028-01-01 = 58 年
        //   58*365 + 14 个闰年(1972..2024) = 21170 + 14 = 21184 天
        //   = 1_830_297_600 秒
        assert_eq!(
            format_unix_seconds_as_iso8601(1_830_297_600),
            "2028-01-01T00:00:00Z"
        );
        // 2028-03-01T00:00:00Z：+ 31 (Jan) + 29 (Feb 闰年) = 60 天
        //   = 1_830_297_600 + 60*86_400 = 1_835_481_600
        assert_eq!(
            format_unix_seconds_as_iso8601(1_835_481_600),
            "2028-03-01T00:00:00Z"
        );
    }

    #[test]
    fn now_iso8601_returns_well_formed_string() {
        let s = now_iso8601();
        // 形如 YYYY-MM-DDTHH:MM:SSZ，长度 20
        assert_eq!(s.len(), 20, "ISO-8601 长度应为 20：{s}");
        assert!(s.starts_with("20"));
        assert!(s.ends_with("Z"));
        assert_eq!(s.as_bytes()[4], b'-');
        assert_eq!(s.as_bytes()[7], b'-');
        assert_eq!(s.as_bytes()[10], b'T');
        assert_eq!(s.as_bytes()[13], b':');
        assert_eq!(s.as_bytes()[16], b':');
    }

    // ---------------- FailurePolicy 端到端：先 verifier 后 field_violation ----------------

    #[test]
    fn mixed_failures_produce_distinct_audit_rows() {
        // 两次不同类型的失败：v2 verifier 拒收 → 回退 v1；再触发一次 field_violation → 单点拒
        let fx = make_fixture(Some(vec![0u8; 16]));
        let policy = FailurePolicy::new(fx.conn.clone(), fx.rules.clone());

        policy
            .on_verifier_reject(&fx.rule_id, Version(2), Some(0), "未 EXIT")
            .expect("on_verifier_reject");

        // v2 已被 Retired；再触发 field_violation（仍走 RejectAndSuggest，**不**再改 status）
        let d2 = policy
            .on_field_violation(&fx.rule_id, Version(2), 99, &[2, 3, 4], Some(0x20))
            .expect("on_field_violation");
        assert!(matches!(d2, FallbackDecision::RejectAndSuggest { .. }));

        let conn = fx.conn.lock().unwrap();
        assert_eq!(count_audit(&conn, &fx.rule_id), 2);

        // v2 状态仍为 Retired（被第一次 verifier 拒收改的；第二次不动）
        assert_eq!(
            read_status(&conn, &fx.rule_id, Version(2)).as_deref(),
            Some(STATUS_RETIRED),
        );
    }
}