//! HIS 预交金 / 结算对接层。
//!
//! ## 源产品对照（github_ref/rbpf/src/lib.rs::register_helper）
//!
//! 源产品把 helper 视为"宿主注入的窄函数接口"（`fn(u64,..) -> u64`），沙箱通过 helper 调用宿主能力；
//! 本实现把这一层抽象进一步结构化：**trait + `Arc<dyn>`**——业务侧只看到 trait 方法，
//! 真实 HIS 结算服务 / 测试替身（mock）通过 `Arc<dyn SettlementService>` 注入。
//!
//! ## 设计原则
//!
//! - **trait 接口稳定**：返回 [`MoneyCents`]（带量纲强类型），避免调用方把"分"和"元"混用。
//! - **`visit_id` 必填**：预交金按就诊（住院号 / 门诊号）维度隔离，沙箱规则不可绕过该维度。
//! - **错误语义统一**：所有异常收口到 [`AdapterError`]，由沙箱上层（task 22 failure policy）
//!   决定是回退还是报警。
//! - **mock 内置固定示例值**：脱敏样例数据仅用作规则沙箱演练，不连接任何真实 HIS。
//!   真实接入由 trait 实现替换（HTTP / DB 客户端）。
//!
//! ## 与 [`crate::adapters::price_service`] 的对照
//!
//! | 维度 | `PriceService` | `InsuranceCatalog` | `SettlementService` |
//! |------|----------------|---------------------|----------------------|
//! | 主查询键 | `item_code` + `price_version` | `item_code` | `visit_id` |
//! | 返回类型 | `MoneyCents` | `Percent` / `InsuranceCategory` | `MoneyCents` |
//! | 业务语义 | 价表查询 | 医保报销比例 | 预交金余额 |
//!
//! ## 后续接入
//!
//! - task 12：在 `src/adapters/settlement.rs` 扩展 `apply_charge_rule` / `apply_settle_rules`
//!   接入沙箱（沙箱只产建议值，由 HIS 主流程采纳）。
//! - task 20：在 `src/helpers/settlement.rs` 装配 `h_calc_prepayment`（fn 指针 + factory）。
//! - task 22：把 `AdapterError::NotFound` / `ServiceUnavailable` 映射到 failure policy。

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::price_service::MoneyCents;
use super::AdapterError;
use crate::engine::context::{ContextKind, RuleContextView, RuleForCharge, RuleForSettle};
use crate::engine::interpreter::{execute_for_view_traced, ExecOutcome, DEFAULT_MAX_STEPS};
use crate::engine::stack::stack_validate;
use crate::engine::verifier::{verify_with_allowlist, FieldAllowlist};
use crate::helpers::Helper;
use crate::ids::{RuleId, Version};

/// 单条预交金记录（一次缴款 / 一次扣款 / 一次退款的明细）。
///
/// 真实 HIS 一般会保留历史流水；测试替身只需保存"当前余额"，
/// 业务侧可由 `SettlementService::current_balance` 直接读。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepaymentEntry {
    /// 缴款 / 扣款 / 退款分录 ID（脱敏样例使用 `EX-001` 之类占位）。
    pub entry_id: String,
    /// 变化金额（单位：分）。**正数 = 缴款 / 退还，负数 = 扣款 / 抵用**。
    pub amount_cents: i64,
    /// 业务类型：`deposit`（缴款）/ `consume`（扣款）/ `refund`（退款）。
    pub kind: PrepaymentKind,
    /// ISO 日期（YYYY-MM-DD）。
    pub occurred_on: String,
}

/// 预交金业务类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PrepaymentKind {
    /// 缴款。
    #[serde(rename = "deposit")]
    Deposit,
    /// 扣款（消费抵用）。
    #[serde(rename = "consume")]
    Consume,
    /// 退款。
    #[serde(rename = "refund")]
    Refund,
}

impl fmt::Display for PrepaymentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deposit => f.write_str("缴款"),
            Self::Consume => f.write_str("扣款"),
            Self::Refund => f.write_str("退款"),
        }
    }
}

/// 单个就诊的预交金账户快照（一次 snapshot 反序列化的整体）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrepaymentAccount {
    /// 内部 patient_category / visit_type（来自 fixture）。
    pub visit_type: String,
    /// 该就诊当前余额（单位：分）。计算口径：所有 `Deposit` + `Refund` - `Consume`。
    pub current_balance_cents: i64,
    /// 历史分录（仅 mock 用于演示求和规则；生产实现可只保留余额）。
    #[serde(default)]
    pub entries: Vec<PrepaymentEntry>,
}

impl PrepaymentAccount {
    /// 校验金额合法（余额 ≥ 0，避免"扣款多于余额"误上线）。
    pub fn validate(&self) -> Result<(), AdapterError> {
        if self.current_balance_cents < 0 {
            return Err(AdapterError::Internal {
                detail: format!(
                    "visit_type={} 余额为负（{} 分）",
                    self.visit_type, self.current_balance_cents
                ),
            });
        }
        Ok(())
    }
}

/// HIS 结算 / 预交金服务契约。
///
/// **沙箱不直连 HIS 结算主表**——所有查预交金都走 `Arc<dyn SettlementService>`。
/// 真实生产实现可能用 HTTP 调 HIS 结算服务，也可能直连 Oracle / PG；
/// 测试场景下用 [`MockSettlementService`] 即可。
pub trait SettlementService: Send + Sync {
    /// 按 `visit_id` 取该就诊的预交金余额（单位：分）。
    ///
    /// # 错误
    ///
    /// - `AdapterError::NotFound`：HIS 里没有此 `visit_id`（典型：未建账户的门诊就诊）。
    /// - `AdapterError::InvalidArgument`：`visit_id == 0` 等参数非法。
    /// - `AdapterError::ServiceUnavailable`：底层服务（HTTP / DB）不可达。
    /// - `AdapterError::Internal`：fixture / DB 反序列化失败，或余额数据本身异常（负值）。
    fn calc_prepayment(&self, visit_id: u64) -> Result<MoneyCents, AdapterError>;

    /// 该就诊是否已建账户（部分门诊就诊不建预交金账户，沙箱须识别这种情形）。
    fn has_account(&self, visit_id: u64) -> bool {
        self.calc_prepayment(visit_id).is_ok()
    }
}

// ---- MockSettlementService ----

/// 内部共享状态：一次性加载 fixture，`Arc` 共享给所有调用方。
#[derive(Debug)]
struct MockSettlementInner {
    accounts: HashMap<u64, PrepaymentAccount>,
}

/// 测试替身：从 JSON fixture 加载就诊预交金账户快照，跨规则实例共享同一份 `Arc<MockSettlementInner>`。
///
/// 用法：
/// ```
/// use his_pricing_rule_sandbox::adapters::settlement::MockSettlementService;
/// use std::path::Path;
/// let svc = MockSettlementService::from_fixture(Path::new("tests/fixtures/sample_settlement.json"))
///     .expect("加载 fixture");
/// assert!(svc.calc_prepayment(70001).is_ok());
/// ```
#[derive(Clone)]
pub struct MockSettlementService {
    inner: Arc<MockSettlementInner>,
}

/// fixture 顶层结构（来自 `tests/fixtures/sample_settlement.json`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementSnapshot {
    /// 快照版本号（与 fixture `version` 字段对应，便于生产实现对齐）。
    pub version: String,
    /// 就诊 ID → 预交金账户。
    pub accounts: HashMap<u64, PrepaymentAccount>,
}

impl MockSettlementService {
    /// 从文件加载 fixture。fixture 格式见 `tests/fixtures/sample_settlement.json`。
    pub fn from_fixture(path: &std::path::Path) -> Result<Self, AdapterError> {
        let bytes = std::fs::read(path).map_err(|e| AdapterError::ServiceUnavailable {
            resource: "settlement_file",
            detail: format!("读取失败：{e}"),
        })?;
        let snapshot: SettlementSnapshot =
            serde_json::from_slice(&bytes).map_err(|e| AdapterError::Internal {
                detail: format!("fixture 反序列化失败：{e}"),
            })?;
        Self::from_snapshot(snapshot)
    }

    /// 从内存快照直接构造。便于测试不依赖文件。
    pub fn from_snapshot(snapshot: SettlementSnapshot) -> Result<Self, AdapterError> {
        if snapshot.accounts.is_empty() {
            return Err(AdapterError::Internal {
                detail: "fixture 含 0 个账户".into(),
            });
        }
        // 校验每个账户的余额 ≥ 0；防止"fixture 本身坏了"被静默吞掉。
        for (vid, acct) in snapshot.accounts.iter() {
            acct.validate().map_err(|e| AdapterError::Internal {
                detail: format!("visit_id={vid} 校验失败：{e}"),
            })?;
        }
        Ok(Self {
            inner: Arc::new(MockSettlementInner {
                accounts: snapshot.accounts,
            }),
        })
    }

    /// 从 `HashMap<u64, MoneyCents>` 构造（仅含余额，不含历史明细）。
    /// 便于测试场景下直接构造"按 visit_id 给固定金额"的 mock。
    pub fn from_balance_map(balances: HashMap<u64, i64>) -> Result<Self, AdapterError> {
        let accounts = balances
            .into_iter()
            .map(|(vid, cents)| {
                let acct = PrepaymentAccount {
                    visit_type: "outpatient".into(),
                    current_balance_cents: cents,
                    entries: vec![],
                };
                acct.validate()?;
                Ok::<(u64, PrepaymentAccount), AdapterError>((vid, acct))
            })
            .collect::<Result<HashMap<_, _>, _>>()?;
        Ok(Self {
            inner: Arc::new(MockSettlementInner { accounts }),
        })
    }

    /// 当前快照中账户数（便于测试断言）。
    pub fn len(&self) -> usize {
        self.inner.accounts.len()
    }

    /// 是否空快照。
    pub fn is_empty(&self) -> bool {
        self.inner.accounts.is_empty()
    }
}

impl fmt::Debug for MockSettlementService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockSettlementService")
            .field("accounts", &self.inner.accounts.len())
            .finish()
    }
}

impl SettlementService for MockSettlementService {
    fn calc_prepayment(&self, visit_id: u64) -> Result<MoneyCents, AdapterError> {
        if visit_id == 0 {
            return Err(AdapterError::InvalidArgument {
                detail: "visit_id=0 不合法".into(),
            });
        }
        let acct = self
            .inner
            .accounts
            .get(&visit_id)
            .ok_or_else(|| AdapterError::NotFound {
                resource: "settlement_account",
                key: visit_id.to_string(),
            })?;
        Ok(MoneyCents(acct.current_balance_cents))
    }
}

// ============================================================================
// task 12 · 收费确认 / 日结对账接入（apply_charge_rule / apply_settle_rules）
// ============================================================================
//
// 产品主路径：**HIS 收费确认 / 日结对账 → 沙箱执行 → 结构化建议值 → HIS 主流程采纳**。
//
// 与源产品对照（github_ref/rbpf/src/lib.rs）：源产品的 `EbpfVmMbuff::execute_program`
// 直接把 `u64` 返回给宿主，宿主怎么用是宿主的事；本层把这一步补成**医院业务闭环**：
// 建议值须与 HIS 现有计费口径对比后判定 `应收 / 应退 / 异常`，且**默认 `adopted=false`**——
// 沙箱永远只产建议值，HIS 主流程显式采纳（或人工覆盖）后才是"已生效事实"。

/// 沙箱结论的业务动作（与 `spec.md` 输出闭环的 `action` 字段一一对应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecisionAction {
    /// 应收（沙箱建议金额高于 HIS 现有计费）。
    Charge,
    /// 应退（沙箱建议金额低于 HIS 现有计费）。
    Refund,
    /// 异常：校验拒收 / 执行中止 / 对接层不可用 —— **不产出可自动采纳的金额**。
    Alert,
}

impl DecisionAction {
    /// 审计包用的稳定字符串。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Charge => "charge",
            Self::Refund => "refund",
            Self::Alert => "alert",
        }
    }

    /// 院内口语（进 CLI / 报表）。
    pub fn display_name_zh(&self) -> &'static str {
        match self {
            Self::Charge => "应收",
            Self::Refund => "应退",
            Self::Alert => "异常待人工",
        }
    }
}

/// 执行结果三态（`spec.md` closure_dimensions：建议值 / 已采纳值 / 已被人工覆盖）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdoptionState {
    /// 沙箱建议值，尚未被 HIS 主流程采纳。
    Suggested,
    /// HIS 主流程已采纳沙箱建议值。
    Adopted,
    /// 人工覆盖了沙箱建议值（走人工确认通道）。
    Overridden,
}

/// 单笔收费确认请求（`RuleForCharge` 的业务侧入参）。
///
/// **注意**：`prepayment` 不在本结构里——预交金一律由沙箱通过
/// [`SettlementService`] 取权威值，调用方不得自报，避免"上游报一个余额把规则算歪"。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChargeRequest {
    /// 就诊 ID（住院号 / 门诊号）。
    pub visit_id: u64,
    /// 收费项目编码。
    pub item_code: u64,
    /// 价表版本号。
    pub price_version: u32,
    /// 医保目录类目编码。
    pub insurance_category: u32,
    /// HIS 现有计费金额（分）。首次收费为 0；跨日退费 / 调价重算时为已计费金额。
    #[serde(default)]
    pub baseline_cents: i64,
}

impl ChargeRequest {
    /// 便捷构造（`baseline_cents = 0`，即首次收费）。
    pub fn new(visit_id: u64, item_code: u64, price_version: u32, insurance_category: u32) -> Self {
        Self {
            visit_id,
            item_code,
            price_version,
            insurance_category,
            baseline_cents: 0,
        }
    }

    /// 指定 HIS 现有计费金额（分）。
    pub fn with_baseline(mut self, baseline_cents: i64) -> Self {
        self.baseline_cents = baseline_cents;
        self
    }

    /// 参数校验：`visit_id` / `item_code` 为 0 属调用方 bug，立即拒绝而非静默按 0 执行。
    pub fn validate(&self) -> Result<(), ApplyError> {
        if self.visit_id == 0 {
            return Err(ApplyError::InvalidRequest {
                detail: "visit_id=0（收费确认必须绑定具体就诊）".into(),
            });
        }
        if self.item_code == 0 {
            return Err(ApplyError::InvalidRequest {
                detail: "item_code=0（收费确认必须绑定具体收费项目）".into(),
            });
        }
        if self.baseline_cents < 0 {
            return Err(ApplyError::InvalidRequest {
                detail: format!("baseline_cents={} 为负（HIS 现有计费金额不应为负）", self.baseline_cents),
            });
        }
        Ok(())
    }
}

/// 一次沙箱执行的结构化结论（`spec.md` 输出闭环）。
///
/// JSON 形状：`{ rule_id, version, action, amount_cents, trace, audit_ref, adopted, ... }`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChargeDecision {
    /// 规则 ID。
    pub rule_id: RuleId,
    /// 规则版本。
    pub version: Version,
    /// 执行上下文类型（charge = 单笔收费；settle = 日结批处理）。
    pub context_kind: ContextKind,
    /// 就诊 ID。
    pub visit_id: u64,
    /// 收费项目编码。
    pub item_code: u64,
    /// 业务动作。
    pub action: DecisionAction,
    /// 本条结论的金额（分，非负）：`action=charge` 时为应收，`refund` 时为应退，`alert` 时为 0。
    pub amount_cents: MoneyCents,
    /// 规则算出的项目金额（分）——用于与 `baseline_cents` 对账。
    pub suggested_cents: MoneyCents,
    /// HIS 现有计费金额（分）。
    pub baseline_cents: MoneyCents,
    /// 人类可读执行路径（进审计包，供物价员 / 飞检复核）。
    pub trace: Vec<String>,
    /// 审计记录引用（由审计存储回填）。
    pub audit_ref: Option<String>,
    /// 字节码 hash（与审计包中的规则版本对齐）。
    pub bytecode_hash: String,
    /// 本次执行的 helper 调用次数。
    pub helper_calls: usize,
    /// 本次执行的指令步数。
    pub steps: usize,
    /// 建议值来源标签（固定 `sandbox`，便于 HIS 侧区分沙箱建议与人工录入）。
    pub suggested_by: String,
    /// 采纳状态。
    pub adoption: AdoptionState,
    /// 是否已被采纳。**沙箱产出时恒为 `false`**。
    pub adopted: bool,
    /// 采纳人 / 覆盖人。
    pub adopted_by: Option<String>,
    /// 是否必须走人工确认通道（越界金额 / 异常结论）。
    pub requires_manual_confirmation: bool,
    /// 建议回退的规则版本（异常时指向上一可用版本；无可用版本则为 `None` = 全停待人工）。
    pub fallback_version: Option<Version>,
    /// 异常原因（`action=alert` 时必填）。
    pub reject_reason: Option<String>,
}

impl ChargeDecision {
    /// HIS 主流程采纳沙箱建议值。
    ///
    /// 拒绝条件：已采纳、异常结论（`alert`）、或越界需人工确认——这三类必须走
    /// [`ChargeDecision::override_with`] 人工通道，**不允许**自动写回 HIS。
    pub fn adopt(&mut self, operator: &str) -> Result<(), ApplyError> {
        if operator.trim().is_empty() {
            return Err(ApplyError::InvalidRequest {
                detail: "采纳人不能为空（审计需要落到人）".into(),
            });
        }
        if self.adopted {
            return Err(ApplyError::AlreadyAdopted {
                by: self.adopted_by.clone().unwrap_or_else(|| "未知".into()),
            });
        }
        if self.action == DecisionAction::Alert || self.requires_manual_confirmation {
            return Err(ApplyError::ManualConfirmationRequired {
                detail: self
                    .reject_reason
                    .clone()
                    .unwrap_or_else(|| "金额超出沙箱允许自动采纳的范围".into()),
            });
        }
        self.adopted = true;
        self.adoption = AdoptionState::Adopted;
        self.adopted_by = Some(operator.to_string());
        self.trace
            .push(format!("HIS 主流程已采纳（操作员：{operator}）"));
        Ok(())
    }

    /// 人工覆盖：越界金额 / 异常结论的唯一落地通道。
    ///
    /// 覆盖不改 `action`——`action` 记录的是**沙箱当时的判定**；HIS 侧消费时以
    /// `adoption` + `amount_cents` 为准，`alert` + `overridden` 即"人工判定金额"。
    pub fn override_with(
        &mut self,
        operator: &str,
        amount_cents: MoneyCents,
        reason: &str,
    ) -> Result<(), ApplyError> {
        if operator.trim().is_empty() || reason.trim().is_empty() {
            return Err(ApplyError::InvalidRequest {
                detail: "人工覆盖必须同时提供操作员与理由".into(),
            });
        }
        if amount_cents.value() < 0 {
            return Err(ApplyError::InvalidRequest {
                detail: format!("人工覆盖金额 {} 分为负", amount_cents.value()),
            });
        }
        self.trace.push(format!(
            "人工覆盖：{} 分 → {} 分（操作员：{operator}；理由：{reason}）",
            self.amount_cents.value(),
            amount_cents.value()
        ));
        self.amount_cents = amount_cents;
        self.adoption = AdoptionState::Overridden;
        self.adopted = true;
        self.adopted_by = Some(operator.to_string());
        self.requires_manual_confirmation = false;
        Ok(())
    }

    /// 是否可被 HIS 主流程直接采纳（非异常、未越界、未采纳）。
    pub fn is_auto_adoptable(&self) -> bool {
        !self.adopted && self.action != DecisionAction::Alert && !self.requires_manual_confirmation
    }

    /// 回填审计记录引用。
    pub fn with_audit_ref(mut self, audit_ref: impl Into<String>) -> Self {
        self.audit_ref = Some(audit_ref.into());
        self
    }
}

/// 单笔金额护栏：超过上限的结论一律转人工确认通道，不产出可自动采纳的建议值。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyGuard {
    /// 单笔应收上限（分）。
    pub max_charge_cents: i64,
    /// 单笔应退上限（分）。
    pub max_refund_cents: i64,
}

impl Default for ApplyGuard {
    /// 默认单笔 2 万元（2_000_000 分）。院内可按科室 / 项目类别调紧。
    fn default() -> Self {
        Self {
            max_charge_cents: 2_000_000,
            max_refund_cents: 2_000_000,
        }
    }
}

/// 规则字节码来源。首版由内存实现（[`InMemoryRuleSource`]）承载；
/// SQLite `rules` 表落地后由 store 层实现同一 trait。
pub trait RuleProgramSource: Send + Sync {
    /// 取指定版本的规则字节码。
    fn fetch(&self, rule_id: &RuleId, version: Version) -> Result<Vec<u8>, AdapterError>;

    /// 取该规则**早于** `version` 的最近一个版本（失败回退目标）。
    fn previous_version(&self, rule_id: &RuleId, version: Version) -> Option<Version> {
        let _ = (rule_id, version);
        None
    }
}

/// 内存规则源：装载期 / 测试期使用。
#[derive(Debug, Default, Clone)]
pub struct InMemoryRuleSource {
    programs: HashMap<(uuid::Uuid, u32), Vec<u8>>,
}

impl InMemoryRuleSource {
    pub fn new() -> Self {
        Self::default()
    }

    /// 写入一条规则字节码。
    pub fn insert(&mut self, rule_id: &RuleId, version: Version, prog: Vec<u8>) -> &mut Self {
        self.programs
            .insert((rule_id.as_uuid(), version.value()), prog);
        self
    }

    /// 链式写入。
    pub fn with_rule(mut self, rule_id: &RuleId, version: Version, prog: Vec<u8>) -> Self {
        self.insert(rule_id, version, prog);
        self
    }

    /// 已装载的规则版本数。
    pub fn len(&self) -> usize {
        self.programs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.programs.is_empty()
    }
}

impl RuleProgramSource for InMemoryRuleSource {
    fn fetch(&self, rule_id: &RuleId, version: Version) -> Result<Vec<u8>, AdapterError> {
        self.programs
            .get(&(rule_id.as_uuid(), version.value()))
            .cloned()
            .ok_or_else(|| AdapterError::NotFound {
                resource: "rule_program",
                key: format!("{rule_id}@v{}", version.value()),
            })
    }

    fn previous_version(&self, rule_id: &RuleId, version: Version) -> Option<Version> {
        self.programs
            .keys()
            .filter(|(id, v)| *id == rule_id.as_uuid() && *v < version.value())
            .map(|(_, v)| *v)
            .max()
            .map(Version)
    }
}

/// 日结批次中的一条待对账项目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettleBatchItem {
    /// 收费项目编码。
    pub item_code: u64,
    /// 该条对应的就诊 ID（一个日结批次可跨多个就诊）。
    pub visit_id: u64,
    /// HIS 现有计费金额（分）。
    #[serde(default)]
    pub baseline_cents: i64,
}

/// 日结批次快照（由 HIS 日结账页提供）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettleBatch {
    /// 日结批 ID。
    pub settle_batch_id: u64,
    /// 价表版本号。
    pub price_version: u32,
    /// 医保目录类目编码。
    pub insurance_category: u32,
    /// 批内项目集合。
    pub items: Vec<SettleBatchItem>,
}

/// 日结批次数据源（正式对接层：HIS 日结账页接口）。
pub trait SettleBatchSource: Send + Sync {
    /// 按日结批 ID 取批次快照。
    fn fetch_batch(&self, adm_id: u64) -> Result<SettleBatch, AdapterError>;
}

/// 测试替身：内存日结批次。
#[derive(Debug, Default, Clone)]
pub struct MockSettleBatchSource {
    batches: HashMap<u64, SettleBatch>,
}

impl MockSettleBatchSource {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, batch: SettleBatch) -> &mut Self {
        self.batches.insert(batch.settle_batch_id, batch);
        self
    }

    pub fn with_batch(mut self, batch: SettleBatch) -> Self {
        self.insert(batch);
        self
    }
}

impl SettleBatchSource for MockSettleBatchSource {
    fn fetch_batch(&self, adm_id: u64) -> Result<SettleBatch, AdapterError> {
        self.batches
            .get(&adm_id)
            .cloned()
            .ok_or_else(|| AdapterError::NotFound {
                resource: "settle_batch",
                key: adm_id.to_string(),
            })
    }
}

/// 日结逐条视图：把批级 [`RuleForSettle`] 收敛到"当前正在对账的这一条"。
///
/// 与批级视图的差别（两点，均为业务必需）：
/// - 暴露字段 1（`visit_id`）与字段 2（`item_code`）：同一条规则字节码因此可同时服务
///   单笔收费与日结对账，不必为日结另写一套规则。
/// - 覆盖 [`RuleContextView::helper_abi`]：批级视图把"批号"放进 visit 槽，
///   而逐条对账已知具体就诊，预交金 helper 必须按**就诊**维度取值。
pub struct SettleItemView<'a> {
    batch: &'a RuleForSettle,
    idx: usize,
    visit_id: u64,
    prepayment: u64,
}

impl<'a> SettleItemView<'a> {
    pub fn new(batch: &'a RuleForSettle, idx: usize, visit_id: u64, prepayment: u64) -> Self {
        Self {
            batch,
            idx,
            visit_id,
            prepayment,
        }
    }
}

impl RuleContextView for SettleItemView<'_> {
    fn kind(&self) -> ContextKind {
        ContextKind::Settle
    }

    fn field_by_id(&self, field_id: u32) -> Option<u64> {
        match field_id {
            1 => Some(self.visit_id),
            2 => self.batch.current_item(self.idx),
            5 => Some(self.prepayment),
            other => RuleForSettle::field_by_id(self.batch, other),
        }
    }

    fn allowed_helper_keys(&self) -> Vec<u32> {
        // 日结场景：开放（任何已注册 helper key 均可调）
        vec![]
    }

    fn helper_abi(&self) -> (u64, u64, u64, u64) {
        (
            self.batch.price_version as u64,
            self.batch.insurance_category as u64,
            self.visit_id,
            self.prepayment,
        )
    }
}

/// 收费确认 / 日结对账接入层错误。
///
/// **注意边界**：verifier 拒收、helper 不可达、执行中止**不是**本错误——它们会被折成
/// `action=alert` 的 [`ChargeDecision`]（带 `reject_reason` + `fallback_version`），
/// 以便照常写审计、照常报警，而不是让调用方拿到一个 `Err` 就把这次执行丢掉。
/// 本错误只用于"连结论都产不出来"的情形（规则不存在、入参非法、批次缺失）。
#[derive(Debug, Error)]
pub enum ApplyError {
    #[error("规则不存在：{rule_id}@v{version}")]
    RuleNotFound { rule_id: String, version: u32 },

    #[error("请求参数非法：{detail}")]
    InvalidRequest { detail: String },

    #[error("日结批次不存在：adm_id={adm_id}")]
    BatchNotFound { adm_id: u64 },

    #[error("未配置日结批次数据源（SettleBatchSource）")]
    BatchSourceMissing,

    #[error("须人工确认后方可落地：{detail}")]
    ManualConfirmationRequired { detail: String },

    #[error("该结论已由 {by} 采纳，不可重复采纳")]
    AlreadyAdopted { by: String },

    #[error("对接层异常：{0}")]
    Adapter(#[from] AdapterError),
}

/// 结论构造用的公共入参（避免 8 参函数）。
struct DecisionSeed<'a> {
    rule_id: &'a RuleId,
    version: Version,
    kind: ContextKind,
    visit_id: u64,
    item_code: u64,
    baseline_cents: i64,
    bytecode_hash: String,
    trace: Vec<String>,
}

/// 字节码指纹（FNV-1a 64）。用于审计包定位"当时跑的是哪份字节码"。
fn bytecode_hash_hex(prog: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in prog {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// 收费确认 / 日结对账接入服务。
///
/// 组装沙箱执行所需的全部要素：规则源、字段白名单、helper 注册表、预交金权威源、
/// 日结批次源、金额护栏。**产出恒为建议值**（`adopted=false`）。
pub struct ChargeApplyService {
    rules: Arc<dyn RuleProgramSource>,
    settlement: Arc<dyn SettlementService>,
    batches: Option<Arc<dyn SettleBatchSource>>,
    helpers: HashMap<u32, Helper>,
    allowlist: FieldAllowlist,
    guard: ApplyGuard,
    max_steps: usize,
}

impl ChargeApplyService {
    /// 最小构造：规则源 + 预交金权威源。helper / 白名单 / 批次源按需链式装配。
    pub fn new(rules: Arc<dyn RuleProgramSource>, settlement: Arc<dyn SettlementService>) -> Self {
        Self {
            rules,
            settlement,
            batches: None,
            helpers: HashMap::new(),
            allowlist: FieldAllowlist::new(),
            guard: ApplyGuard::default(),
            max_steps: DEFAULT_MAX_STEPS,
        }
    }

    pub fn with_helpers(mut self, helpers: HashMap<u32, Helper>) -> Self {
        self.helpers = helpers;
        self
    }

    pub fn with_helper(mut self, key: u32, function: Helper) -> Self {
        self.helpers.insert(key, function);
        self
    }

    pub fn with_allowlist(mut self, allowlist: FieldAllowlist) -> Self {
        self.allowlist = allowlist;
        self
    }

    pub fn with_batch_source(mut self, batches: Arc<dyn SettleBatchSource>) -> Self {
        self.batches = Some(batches);
        self
    }

    pub fn with_guard(mut self, guard: ApplyGuard) -> Self {
        self.guard = guard;
        self
    }

    pub fn with_max_steps(mut self, max_steps: usize) -> Self {
        self.max_steps = max_steps;
        self
    }

    /// **单笔收费确认**：装载规则 → 取预交金权威值 → 装载期校验 → 沙箱执行 → 产出建议值。
    ///
    /// 返回 `Ok(decision)` 并**不**代表"规则跑通了"——异常会以 `action=alert` 的结论返回
    /// （见 [`ApplyError`] 的边界说明）。调用方须先看 `action` / `requires_manual_confirmation`。
    pub fn apply_charge_rule(
        &self,
        ctx: &ChargeRequest,
        rule_id: &RuleId,
        version: Version,
    ) -> Result<ChargeDecision, ApplyError> {
        ctx.validate()?;
        let prog = self.load_program(rule_id, version)?;
        let bytecode_hash = bytecode_hash_hex(&prog);
        let mut trace = vec![format!(
            "装载规则 {rule_id}@v{} — {} 字节 / {} 条指令（hash={bytecode_hash}）",
            version.value(),
            prog.len(),
            prog.len() / 8
        )];

        let prepayment = match self.resolve_prepayment(ctx.visit_id, &mut trace) {
            Ok(v) => v,
            Err(reason) => {
                let seed = self.seed(rule_id, version, ContextKind::Charge, ctx.visit_id, ctx.item_code, ctx.baseline_cents, bytecode_hash, trace);
                return Ok(self.alert(seed, reason));
            }
        };

        if let Err(reason) = self.preflight(&prog, &mut trace) {
            let seed = self.seed(rule_id, version, ContextKind::Charge, ctx.visit_id, ctx.item_code, ctx.baseline_cents, bytecode_hash, trace);
            return Ok(self.alert(seed, reason));
        }

        let view = RuleForCharge::new(
            ctx.visit_id,
            ctx.item_code,
            ctx.price_version,
            ctx.insurance_category,
            prepayment as i64,
            version,
        );
        let seed = self.seed(rule_id, version, ContextKind::Charge, ctx.visit_id, ctx.item_code, ctx.baseline_cents, bytecode_hash, trace);
        match execute_for_view_traced(&prog, &view, &self.helpers, &self.allowlist, self.max_steps)
        {
            Ok(outcome) => Ok(self.decide(seed, outcome)),
            Err(e) => Ok(self.alert(seed, format!("沙箱执行中止：{e}"))),
        }
    }

    /// **日结对账批量执行**：一个日结批 ID → 每条项目一个建议值。
    ///
    /// 装载期校验（verifier + 栈深）对整批只做一次——同一份字节码对整批有效；
    /// 校验不过时**整批**产出 `alert` 结论（每条各一条，便于逐条写审计），而不是抛错丢批。
    pub fn apply_settle_rules(
        &self,
        adm_id: u64,
        rule_id: &RuleId,
        version: Version,
    ) -> Result<Vec<ChargeDecision>, ApplyError> {
        let source = self
            .batches
            .as_ref()
            .ok_or(ApplyError::BatchSourceMissing)?;
        let batch = source.fetch_batch(adm_id).map_err(|e| match e {
            AdapterError::NotFound { .. } => ApplyError::BatchNotFound { adm_id },
            other => ApplyError::Adapter(other),
        })?;
        if batch.items.is_empty() {
            return Err(ApplyError::InvalidRequest {
                detail: format!("日结批次 {adm_id} 内无待对账项目"),
            });
        }

        let prog = self.load_program(rule_id, version)?;
        let bytecode_hash = bytecode_hash_hex(&prog);
        let preflight_reject = {
            let mut sink = Vec::new();
            self.preflight(&prog, &mut sink).err()
        };

        let settle = RuleForSettle::new(
            batch.settle_batch_id,
            batch.items.iter().map(|i| i.item_code).collect(),
            batch.price_version,
            batch.insurance_category,
            version,
        );

        let total = batch.items.len();
        let mut prepayment_cache: HashMap<u64, Result<u64, String>> = HashMap::new();
        let mut decisions = Vec::with_capacity(total);

        for (idx, item) in batch.items.iter().enumerate() {
            let mut trace = vec![format!(
                "日结批 {} 第 {}/{} 条 — 项目 {} / 就诊 {}（规则 {rule_id}@v{}，hash={bytecode_hash}）",
                batch.settle_batch_id,
                idx + 1,
                total,
                item.item_code,
                item.visit_id,
                version.value()
            )];

            if let Some(reason) = &preflight_reject {
                let seed = self.seed(rule_id, version, ContextKind::Settle, item.visit_id, item.item_code, item.baseline_cents, bytecode_hash.clone(), trace);
                decisions.push(self.alert(seed, reason.clone()));
                continue;
            }

            // 同一就诊在批内可能出现多条，预交金只取一次权威值。
            let cached = prepayment_cache
                .entry(item.visit_id)
                .or_insert_with(|| {
                    let mut sink = Vec::new();
                    self.resolve_prepayment(item.visit_id, &mut sink)
                })
                .clone();
            let prepayment = match cached {
                Ok(v) => {
                    trace.push(format!("预交金权威取值：{v} 分（来源：HIS 结算服务）"));
                    v
                }
                Err(reason) => {
                    let seed = self.seed(rule_id, version, ContextKind::Settle, item.visit_id, item.item_code, item.baseline_cents, bytecode_hash.clone(), trace);
                    decisions.push(self.alert(seed, reason));
                    continue;
                }
            };

            let view = SettleItemView::new(&settle, idx, item.visit_id, prepayment);
            let seed = self.seed(rule_id, version, ContextKind::Settle, item.visit_id, item.item_code, item.baseline_cents, bytecode_hash.clone(), trace);
            match execute_for_view_traced(
                &prog,
                &view,
                &self.helpers,
                &self.allowlist,
                self.max_steps,
            ) {
                Ok(outcome) => decisions.push(self.decide(seed, outcome)),
                Err(e) => decisions.push(self.alert(seed, format!("沙箱执行中止：{e}"))),
            }
        }

        Ok(decisions)
    }

    // ---- 内部实现 ----

    #[allow(clippy::too_many_arguments)]
    fn seed<'a>(
        &self,
        rule_id: &'a RuleId,
        version: Version,
        kind: ContextKind,
        visit_id: u64,
        item_code: u64,
        baseline_cents: i64,
        bytecode_hash: String,
        trace: Vec<String>,
    ) -> DecisionSeed<'a> {
        DecisionSeed {
            rule_id,
            version,
            kind,
            visit_id,
            item_code,
            baseline_cents,
            bytecode_hash,
            trace,
        }
    }

    fn load_program(&self, rule_id: &RuleId, version: Version) -> Result<Vec<u8>, ApplyError> {
        self.rules.fetch(rule_id, version).map_err(|e| match e {
            AdapterError::NotFound { .. } => ApplyError::RuleNotFound {
                rule_id: rule_id.to_string(),
                version: version.value(),
            },
            other => ApplyError::Adapter(other),
        })
    }

    /// 预交金权威取值。未建账户按 0 参与计算（门诊常见），服务不可达则**不**按 0 静默推进。
    fn resolve_prepayment(&self, visit_id: u64, trace: &mut Vec<String>) -> Result<u64, String> {
        match self.settlement.calc_prepayment(visit_id) {
            Ok(v) => {
                trace.push(format!(
                    "预交金权威取值：{} 分（来源：HIS 结算服务）",
                    v.value()
                ));
                Ok(v.value().max(0) as u64)
            }
            Err(AdapterError::NotFound { .. }) => {
                trace.push(format!("就诊 {visit_id} 未建预交金账户，按 0 分参与计算"));
                Ok(0)
            }
            Err(e) => Err(format!("预交金取值失败，拒绝按 0 推进：{e}")),
        }
    }

    /// 执行前兜底校验：字段白名单 / 结构 / 立即数（verifier）+ 栈深与步数（stack）。
    fn preflight(&self, prog: &[u8], trace: &mut Vec<String>) -> Result<(), String> {
        verify_with_allowlist(prog, &self.allowlist).map_err(|e| format!("装载期校验拒收：{e}"))?;
        let usage = stack_validate(prog).map_err(|e| format!("栈深校验拒收：{e}"))?;
        trace.push(format!(
            "装载期校验通过（字段白名单 {:?}；最大调用深度 {}）",
            self.allowlist.allowed_ids(),
            usage.max_call_depth
        ));
        Ok(())
    }

    fn decide(&self, seed: DecisionSeed<'_>, outcome: ExecOutcome) -> ChargeDecision {
        let mut trace = seed.trace;
        let suggested = i64::try_from(outcome.amount_cents).unwrap_or(i64::MAX);
        trace.push(format!(
            "沙箱执行完成：{} 步 / {} 次 helper 调用 → 规则算出项目金额 {} 分",
            outcome.steps, outcome.helper_calls, suggested
        ));

        let delta = suggested.saturating_sub(seed.baseline_cents);
        let (action, amount) = if delta > 0 {
            (DecisionAction::Charge, delta)
        } else if delta < 0 {
            (DecisionAction::Refund, -delta)
        } else {
            (DecisionAction::Charge, 0)
        };

        if amount == 0 {
            trace.push(format!(
                "对比 HIS 现有计费 {} 分：一致，无需变更",
                seed.baseline_cents
            ));
        } else {
            trace.push(format!(
                "对比 HIS 现有计费 {} 分 → {} {} 分",
                seed.baseline_cents,
                action.display_name_zh(),
                amount
            ));
        }

        let limit = match action {
            DecisionAction::Refund => self.guard.max_refund_cents,
            _ => self.guard.max_charge_cents,
        };
        let requires_manual = amount > limit;
        if requires_manual {
            trace.push(format!(
                "{} {} 分超出单笔上限 {} 分 → 转人工确认通道，不产出可直接采纳的建议值",
                action.display_name_zh(),
                amount,
                limit
            ));
        } else {
            trace.push("结论为建议值，HIS 主流程确认后方可采纳（adopted=false）".to_string());
        }

        ChargeDecision {
            rule_id: *seed.rule_id,
            version: seed.version,
            context_kind: seed.kind,
            visit_id: seed.visit_id,
            item_code: seed.item_code,
            action,
            amount_cents: MoneyCents(amount),
            suggested_cents: MoneyCents(suggested),
            baseline_cents: MoneyCents(seed.baseline_cents),
            trace,
            audit_ref: None,
            bytecode_hash: seed.bytecode_hash,
            helper_calls: outcome.helper_calls,
            steps: outcome.steps,
            suggested_by: "sandbox".to_string(),
            adoption: AdoptionState::Suggested,
            adopted: false,
            adopted_by: None,
            requires_manual_confirmation: requires_manual,
            fallback_version: None,
            reject_reason: None,
        }
    }

    fn alert(&self, seed: DecisionSeed<'_>, reason: String) -> ChargeDecision {
        let mut trace = seed.trace;
        let fallback = self.rules.previous_version(seed.rule_id, seed.version);
        trace.push(format!("异常：{reason}"));
        match fallback {
            Some(v) => trace.push(format!(
                "建议回退到上一版本 v{}，本次不产出建议值（adopted=false）",
                v.value()
            )),
            None => trace.push(
                "无可回退的历史版本 → 全停并报警，等待人工确认（adopted=false）".to_string(),
            ),
        }

        ChargeDecision {
            rule_id: *seed.rule_id,
            version: seed.version,
            context_kind: seed.kind,
            visit_id: seed.visit_id,
            item_code: seed.item_code,
            action: DecisionAction::Alert,
            amount_cents: MoneyCents::ZERO,
            suggested_cents: MoneyCents::ZERO,
            baseline_cents: MoneyCents(seed.baseline_cents),
            trace,
            audit_ref: None,
            bytecode_hash: seed.bytecode_hash,
            helper_calls: 0,
            steps: 0,
            suggested_by: "sandbox".to_string(),
            adoption: AdoptionState::Suggested,
            adopted: false,
            adopted_by: None,
            requires_manual_confirmation: true,
            fallback_version: fallback,
            reject_reason: Some(reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot() -> SettlementSnapshot {
        let mut accounts = HashMap::new();
        accounts.insert(
            70001,
            PrepaymentAccount {
                visit_type: "outpatient".into(),
                current_balance_cents: 50000, // 500.00 元
                entries: vec![PrepaymentEntry {
                    entry_id: "EX-001".into(),
                    amount_cents: 50000,
                    kind: PrepaymentKind::Deposit,
                    occurred_on: "2026-08-01".into(),
                }],
            },
        );
        accounts.insert(
            70002,
            PrepaymentAccount {
                visit_type: "inpatient".into(),
                current_balance_cents: 200000, // 2000.00 元
                entries: vec![
                    PrepaymentEntry {
                        entry_id: "EX-002".into(),
                        amount_cents: 300000,
                        kind: PrepaymentKind::Deposit,
                        occurred_on: "2026-08-05".into(),
                    },
                    PrepaymentEntry {
                        entry_id: "EX-003".into(),
                        amount_cents: -100000,
                        kind: PrepaymentKind::Consume,
                        occurred_on: "2026-08-08".into(),
                    },
                ],
            },
        );
        accounts.insert(
            70003,
            PrepaymentAccount {
                visit_type: "outpatient".into(),
                current_balance_cents: 0,
                entries: vec![],
            },
        );
        SettlementSnapshot {
            version: "2026-Q3".into(),
            accounts,
        }
    }

    // ================= PrepaymentKind / PrepaymentEntry =================

    #[test]
    fn prepayment_kind_display_is_chinese() {
        assert_eq!(PrepaymentKind::Deposit.to_string(), "缴款");
        assert_eq!(PrepaymentKind::Consume.to_string(), "扣款");
        assert_eq!(PrepaymentKind::Refund.to_string(), "退款");
    }

    #[test]
    fn prepayment_entry_serde_round_trips() {
        let entry = PrepaymentEntry {
            entry_id: "EX-001".into(),
            amount_cents: 12345,
            kind: PrepaymentKind::Deposit,
            occurred_on: "2026-08-01".into(),
        };
        let json = serde_json::to_string(&entry).unwrap();
        let back: PrepaymentEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(back, entry);
    }

    // ================= PrepaymentAccount 校验 =================

    #[test]
    fn prepayment_account_rejects_negative_balance() {
        let acct = PrepaymentAccount {
            visit_type: "outpatient".into(),
            current_balance_cents: -1,
            entries: vec![],
        };
        let err = acct.validate().unwrap_err();
        assert!(matches!(err, AdapterError::Internal { .. }));
    }

    #[test]
    fn prepayment_account_accepts_zero_balance() {
        // 0 元账户合法（门诊就诊未缴款但已建账户的常见情形）
        let acct = PrepaymentAccount {
            visit_type: "outpatient".into(),
            current_balance_cents: 0,
            entries: vec![],
        };
        assert!(acct.validate().is_ok());
    }

    // ================= MockSettlementService 行为 =================

    #[test]
    fn mock_returns_expected_balance_for_known_visit() {
        let svc = MockSettlementService::from_snapshot(sample_snapshot()).unwrap();
        let bal = svc.calc_prepayment(70001).unwrap();
        assert_eq!(bal.value(), 50000);
        let bal2 = svc.calc_prepayment(70002).unwrap();
        assert_eq!(bal2.value(), 200000);
    }

    #[test]
    fn mock_returns_zero_for_zero_balance_visit() {
        let svc = MockSettlementService::from_snapshot(sample_snapshot()).unwrap();
        let bal = svc.calc_prepayment(70003).unwrap();
        assert_eq!(bal.value(), 0);
    }

    #[test]
    fn mock_returns_not_found_for_unknown_visit() {
        let svc = MockSettlementService::from_snapshot(sample_snapshot()).unwrap();
        let err = svc.calc_prepayment(79999).unwrap_err();
        match err {
            AdapterError::NotFound { resource, key } => {
                assert_eq!(resource, "settlement_account");
                assert_eq!(key, "79999");
            }
            other => panic!("期望 NotFound，实得 {other:?}"),
        }
    }

    #[test]
    fn mock_rejects_zero_visit_id() {
        let svc = MockSettlementService::from_snapshot(sample_snapshot()).unwrap();
        let err = svc.calc_prepayment(0).unwrap_err();
        assert!(matches!(err, AdapterError::InvalidArgument { .. }));
    }

    #[test]
    fn mock_rejects_empty_snapshot() {
        let snap = SettlementSnapshot {
            version: "empty".into(),
            accounts: HashMap::new(),
        };
        let err = MockSettlementService::from_snapshot(snap).unwrap_err();
        assert!(matches!(err, AdapterError::Internal { .. }));
    }

    #[test]
    fn mock_rejects_negative_balance_in_snapshot() {
        let mut accounts = HashMap::new();
        accounts.insert(
            70001,
            PrepaymentAccount {
                visit_type: "outpatient".into(),
                current_balance_cents: -100,
                entries: vec![],
            },
        );
        let snap = SettlementSnapshot {
            version: "broken".into(),
            accounts,
        };
        let err = MockSettlementService::from_snapshot(snap).unwrap_err();
        assert!(matches!(err, AdapterError::Internal { .. }));
    }

    #[test]
    fn mock_has_account_returns_true_for_known_visit() {
        let svc = MockSettlementService::from_snapshot(sample_snapshot()).unwrap();
        assert!(svc.has_account(70001));
        assert!(svc.has_account(70003));
    }

    #[test]
    fn mock_has_account_returns_false_for_unknown_or_zero() {
        let svc = MockSettlementService::from_snapshot(sample_snapshot()).unwrap();
        assert!(!svc.has_account(79999));
        // has_account 默认实现也走 calc_prepayment → visit_id=0 仍报错（InvalidArgument）
        // 但 is_err() 的语义下应当判为"无账户"
        assert!(!svc.has_account(0));
    }

    #[test]
    fn mock_from_balance_map_constructs_minimal_snapshot() {
        let mut balances = HashMap::new();
        balances.insert(70001, 12345);
        balances.insert(70002, 67890);
        let svc = MockSettlementService::from_balance_map(balances).unwrap();
        assert_eq!(svc.len(), 2);
        assert_eq!(svc.calc_prepayment(70001).unwrap().value(), 12345);
        assert_eq!(svc.calc_prepayment(70002).unwrap().value(), 67890);
    }

    #[test]
    fn mock_from_balance_map_rejects_negative_balance() {
        let mut balances = HashMap::new();
        balances.insert(70001, -50);
        let err = MockSettlementService::from_balance_map(balances).unwrap_err();
        assert!(matches!(err, AdapterError::Internal { .. }));
    }

    #[test]
    fn mock_arc_shared_across_clones() {
        let svc = MockSettlementService::from_snapshot(sample_snapshot()).unwrap();
        let svc2 = svc.clone();
        assert_eq!(svc.len(), svc2.len());
        assert_eq!(
            svc.calc_prepayment(70001).unwrap(),
            svc2.calc_prepayment(70001).unwrap()
        );
    }

    #[test]
    fn fixture_loads_real_sample_settlement_account() {
        // 真实 fixture：tests/fixtures/sample_settlement.json
        // 本任务（task 11）首次落地此 fixture；若不存在则跳过（生产用例后续可扩展）。
        let path = std::path::Path::new("../tests/fixtures/sample_settlement.json");
        let svc = if path.exists() {
            MockSettlementService::from_fixture(path).expect("fixture load ok")
        } else {
            let alt = std::path::Path::new("tests/fixtures/sample_settlement.json");
            if alt.exists() {
                MockSettlementService::from_fixture(alt).expect("fixture load ok")
            } else {
                eprintln!("SKIP: tests/fixtures/sample_settlement.json not found");
                return;
            }
        };
        assert!(!svc.is_empty());
        // fixture 中至少应有 3 个测试账户（含已建账户 + 零余额账户）
        assert!(svc.len() >= 3);
    }
}
#[cfg(test)]
mod apply_tests {
    use super::*;
    use crate::bytecode::{Insn, OP_EXIT, OP_LOAD_PRICE, OP_MUL_PERCENT};
    use crate::helpers::H_GET_ITEM_PRICE;

    // ---- 测试用 helper（fn 指针；真实 Arc<dyn PriceService> 注入见 task 20）----

    /// 价表替身：项目编码 × 10 = 分。item_code=1200 → 12000 分（120.00 元）。
    fn stub_price(field_value: u64, _pv: u64, _ic: u64, _vid: u64, _prep: u64) -> u64 {
        field_value.saturating_mul(10)
    }

    fn helpers() -> HashMap<u32, Helper> {
        let mut m: HashMap<u32, Helper> = HashMap::new();
        m.insert(H_GET_ITEM_PRICE, stub_price as Helper);
        m
    }

    fn allowlist() -> FieldAllowlist {
        FieldAllowlist::from_iter([1u32, 2, 3, 4, 5])
    }

    /// 合法规则：取价（按 item_code）→ 按 80% 计算 → EXIT 返回 r0。
    fn charge_program() -> Vec<u8> {
        [
            Insn::new(OP_LOAD_PRICE, 0, 0, 0, 2),
            Insn::new(OP_MUL_PERCENT, 0, 0, 0, 80),
            Insn::new(OP_EXIT, 0, 0, 0, 0),
        ]
        .iter()
        .flat_map(|i| i.to_bytes().to_vec())
        .collect()
    }

    /// 非法规则：未以 EXIT 结尾（verifier 必须拒收）。
    fn missing_exit_program() -> Vec<u8> {
        [
            Insn::new(OP_LOAD_PRICE, 0, 0, 0, 2),
            Insn::new(OP_MUL_PERCENT, 0, 0, 0, 80),
        ]
        .iter()
        .flat_map(|i| i.to_bytes().to_vec())
        .collect()
    }

    fn settlement_svc() -> Arc<dyn SettlementService> {
        let mut balances = HashMap::new();
        balances.insert(70001, 50_000i64);
        balances.insert(70002, 200_000i64);
        balances.insert(70003, 0i64);
        Arc::new(MockSettlementService::from_balance_map(balances).unwrap())
    }

    /// 预交金服务不可达替身（用于验证"不按 0 静默推进"）。
    struct UnavailableSettlement;
    impl SettlementService for UnavailableSettlement {
        fn calc_prepayment(&self, _visit_id: u64) -> Result<MoneyCents, AdapterError> {
            Err(AdapterError::ServiceUnavailable {
                resource: "settlement_service",
                detail: "HIS 结算服务连接超时".into(),
            })
        }
    }

    /// 构造服务：规则 v1 = 合法规则；可追加 v2。
    fn service_with(rule_id: &RuleId, extra: Option<(Version, Vec<u8>)>) -> ChargeApplyService {
        let mut src = InMemoryRuleSource::new().with_rule(rule_id, Version(1), charge_program());
        if let Some((v, prog)) = extra {
            src.insert(rule_id, v, prog);
        }
        ChargeApplyService::new(Arc::new(src), settlement_svc())
            .with_helpers(helpers())
            .with_allowlist(allowlist())
    }

    // ================= 单笔收费：建议值 =================

    #[test]
    fn charge_rule_produces_suggested_value_not_adopted() {
        let rule_id = RuleId::new();
        let svc = service_with(&rule_id, None);
        let req = ChargeRequest::new(70001, 1200, 7, 1);

        let d = svc.apply_charge_rule(&req, &rule_id, Version(1)).unwrap();

        // 12000 分 × 80% = 9600 分；HIS 尚未计费（baseline=0）→ 应收 9600
        assert_eq!(d.action, DecisionAction::Charge);
        assert_eq!(d.amount_cents.value(), 9_600);
        assert_eq!(d.suggested_cents.value(), 9_600);
        assert_eq!(d.context_kind, ContextKind::Charge);
        // 沙箱只产建议值
        assert!(!d.adopted);
        assert_eq!(d.adoption, AdoptionState::Suggested);
        assert_eq!(d.suggested_by, "sandbox");
        assert!(d.is_auto_adoptable());
        assert!(d.reject_reason.is_none());
        // 执行元数据进审计包
        assert_eq!(d.helper_calls, 1);
        assert_eq!(d.steps, 3);
        assert_eq!(d.bytecode_hash.len(), 16);
        // 预交金走权威源，且执行路径可读
        assert!(d.trace.iter().any(|l| l.contains("预交金权威取值：50000 分")));
        assert!(d.trace.iter().any(|l| l.contains("装载期校验通过")));
        assert!(d.trace.iter().any(|l| l.contains("adopted=false")));
    }

    #[test]
    fn charge_rule_below_baseline_produces_refund() {
        let rule_id = RuleId::new();
        let svc = service_with(&rule_id, None);
        // HIS 已按调价前口径收了 150.00 元
        let req = ChargeRequest::new(70001, 1200, 7, 1).with_baseline(15_000);

        let d = svc.apply_charge_rule(&req, &rule_id, Version(1)).unwrap();

        assert_eq!(d.action, DecisionAction::Refund);
        assert_eq!(d.amount_cents.value(), 5_400);
        assert_eq!(d.baseline_cents.value(), 15_000);
        assert!(d.trace.iter().any(|l| l.contains("应退 5400 分")));
    }

    #[test]
    fn charge_rule_equal_to_baseline_yields_zero_amount() {
        let rule_id = RuleId::new();
        let svc = service_with(&rule_id, None);
        let req = ChargeRequest::new(70001, 1200, 7, 1).with_baseline(9_600);

        let d = svc.apply_charge_rule(&req, &rule_id, Version(1)).unwrap();

        assert_eq!(d.amount_cents.value(), 0);
        assert!(d.trace.iter().any(|l| l.contains("一致，无需变更")));
    }

    // ================= 采纳标签位 =================

    #[test]
    fn adopt_sets_tag_and_rejects_second_adoption() {
        let rule_id = RuleId::new();
        let svc = service_with(&rule_id, None);
        let mut d = svc
            .apply_charge_rule(&ChargeRequest::new(70001, 1200, 7, 1), &rule_id, Version(1))
            .unwrap();

        assert!(!d.adopted);
        d.adopt("财务-张三").unwrap();
        assert!(d.adopted);
        assert_eq!(d.adoption, AdoptionState::Adopted);
        assert_eq!(d.adopted_by.as_deref(), Some("财务-张三"));
        assert!(!d.is_auto_adoptable());
        assert!(d.trace.iter().any(|l| l.contains("已采纳")));

        // 重复采纳被拒
        let err = d.adopt("财务-李四").unwrap_err();
        assert!(matches!(err, ApplyError::AlreadyAdopted { .. }));
        // 空操作员被拒
        let mut d2 = svc
            .apply_charge_rule(&ChargeRequest::new(70002, 1200, 7, 1), &rule_id, Version(1))
            .unwrap();
        assert!(matches!(
            d2.adopt("  ").unwrap_err(),
            ApplyError::InvalidRequest { .. }
        ));
    }

    #[test]
    fn guard_breach_requires_manual_confirmation_then_override() {
        let rule_id = RuleId::new();
        let svc = service_with(&rule_id, None).with_guard(ApplyGuard {
            max_charge_cents: 5_000,
            max_refund_cents: 5_000,
        });
        let mut d = svc
            .apply_charge_rule(&ChargeRequest::new(70001, 1200, 7, 1), &rule_id, Version(1))
            .unwrap();

        // 9600 分 > 5000 分护栏 → 不可自动采纳
        assert!(d.requires_manual_confirmation);
        assert!(!d.is_auto_adoptable());
        assert!(matches!(
            d.adopt("财务-张三").unwrap_err(),
            ApplyError::ManualConfirmationRequired { .. }
        ));

        // 人工确认通道：覆盖金额后才算落地
        d.override_with("医保办-王五", MoneyCents(5_000), "科室已按限价审批")
            .unwrap();
        assert_eq!(d.adoption, AdoptionState::Overridden);
        assert!(d.adopted);
        assert_eq!(d.amount_cents.value(), 5_000);
        assert!(!d.requires_manual_confirmation);
        assert!(d.trace.iter().any(|l| l.contains("人工覆盖")));

        // 覆盖必须带理由
        let mut d2 = svc
            .apply_charge_rule(&ChargeRequest::new(70002, 1200, 7, 1), &rule_id, Version(1))
            .unwrap();
        assert!(matches!(
            d2.override_with("医保办-王五", MoneyCents(1), "").unwrap_err(),
            ApplyError::InvalidRequest { .. }
        ));
    }

    // ================= 异常：折成 alert 结论而不是丢掉本次执行 =================

    #[test]
    fn verifier_reject_yields_alert_with_fallback_version() {
        let rule_id = RuleId::new();
        // v1 合法、v2 未以 EXIT 结尾
        let svc = service_with(&rule_id, Some((Version(2), missing_exit_program())));

        let mut d = svc
            .apply_charge_rule(&ChargeRequest::new(70001, 1200, 7, 1), &rule_id, Version(2))
            .unwrap();

        assert_eq!(d.action, DecisionAction::Alert);
        assert_eq!(d.amount_cents.value(), 0);
        assert!(!d.adopted);
        assert!(d.requires_manual_confirmation);
        assert_eq!(d.fallback_version, Some(Version(1)));
        assert!(d.reject_reason.as_deref().unwrap().contains("装载期校验拒收"));
        assert!(d.trace.iter().any(|l| l.contains("建议回退到上一版本 v1")));
        // 异常结论不可自动采纳
        assert!(matches!(
            d.adopt("财务-张三").unwrap_err(),
            ApplyError::ManualConfirmationRequired { .. }
        ));
    }

    #[test]
    fn field_outside_allowlist_yields_alert_without_fallback() {
        let rule_id = RuleId::new();
        // 白名单不含字段 2（item_code）→ 装载期即拒收
        let src = InMemoryRuleSource::new().with_rule(&rule_id, Version(1), charge_program());
        let svc = ChargeApplyService::new(Arc::new(src), settlement_svc())
            .with_helpers(helpers())
            .with_allowlist(FieldAllowlist::from_iter([3u32, 4]));

        let d = svc
            .apply_charge_rule(&ChargeRequest::new(70001, 1200, 7, 1), &rule_id, Version(1))
            .unwrap();

        assert_eq!(d.action, DecisionAction::Alert);
        assert!(d.fallback_version.is_none());
        assert!(d.trace.iter().any(|l| l.contains("全停并报警")));
    }

    #[test]
    fn prepayment_service_unavailable_yields_alert_not_zero() {
        let rule_id = RuleId::new();
        let src = InMemoryRuleSource::new().with_rule(&rule_id, Version(1), charge_program());
        let svc = ChargeApplyService::new(Arc::new(src), Arc::new(UnavailableSettlement))
            .with_helpers(helpers())
            .with_allowlist(allowlist());

        let d = svc
            .apply_charge_rule(&ChargeRequest::new(70001, 1200, 7, 1), &rule_id, Version(1))
            .unwrap();

        assert_eq!(d.action, DecisionAction::Alert);
        assert!(d
            .reject_reason
            .as_deref()
            .unwrap()
            .contains("拒绝按 0 推进"));
    }

    #[test]
    fn missing_prepayment_account_falls_back_to_zero_with_trace() {
        let rule_id = RuleId::new();
        let svc = service_with(&rule_id, None);
        // 79999 未建预交金账户（门诊常见）→ 按 0 参与计算，但须留痕
        let d = svc
            .apply_charge_rule(&ChargeRequest::new(79_999, 1200, 7, 1), &rule_id, Version(1))
            .unwrap();

        assert_eq!(d.action, DecisionAction::Charge);
        assert!(d
            .trace
            .iter()
            .any(|l| l.contains("未建预交金账户，按 0 分参与计算")));
    }

    #[test]
    fn unknown_rule_and_invalid_request_are_hard_errors() {
        let rule_id = RuleId::new();
        let svc = service_with(&rule_id, None);
        let req = ChargeRequest::new(70001, 1200, 7, 1);

        assert!(matches!(
            svc.apply_charge_rule(&req, &rule_id, Version(9)).unwrap_err(),
            ApplyError::RuleNotFound { .. }
        ));
        assert!(matches!(
            svc.apply_charge_rule(&ChargeRequest::new(0, 1200, 7, 1), &rule_id, Version(1))
                .unwrap_err(),
            ApplyError::InvalidRequest { .. }
        ));
        assert!(matches!(
            svc.apply_charge_rule(&ChargeRequest::new(70001, 0, 7, 1), &rule_id, Version(1))
                .unwrap_err(),
            ApplyError::InvalidRequest { .. }
        ));
        assert!(matches!(
            svc.apply_charge_rule(
                &ChargeRequest::new(70001, 1200, 7, 1).with_baseline(-1),
                &rule_id,
                Version(1)
            )
            .unwrap_err(),
            ApplyError::InvalidRequest { .. }
        ));
    }

    // ================= 日结批量 =================

    /// 构造真实规模的日结批次：240 条项目，跨 3 个就诊，其中 1/5 已多收（应退）。
    fn big_batch(adm_id: u64) -> SettleBatch {
        let items = (0..240u64)
            .map(|i| {
                let item_code = 1_000 + i;
                let suggested = item_code * 10 * 80 / 100;
                SettleBatchItem {
                    item_code,
                    visit_id: 70_001 + (i % 3),
                    baseline_cents: if i % 5 == 0 {
                        suggested as i64 + 500
                    } else {
                        0
                    },
                }
            })
            .collect();
        SettleBatch {
            settle_batch_id: adm_id,
            price_version: 7,
            insurance_category: 1,
            items,
        }
    }

    fn batch_service(rule_id: &RuleId, adm_id: u64) -> ChargeApplyService {
        let src = InMemoryRuleSource::new().with_rule(rule_id, Version(1), charge_program());
        ChargeApplyService::new(Arc::new(src), settlement_svc())
            .with_helpers(helpers())
            .with_allowlist(allowlist())
            .with_batch_source(Arc::new(MockSettleBatchSource::new().with_batch(big_batch(adm_id))))
    }

    #[test]
    fn settle_batch_produces_one_decision_per_item() {
        let rule_id = RuleId::new();
        let adm_id = 20_260_814;
        let svc = batch_service(&rule_id, adm_id);

        let decisions = svc.apply_settle_rules(adm_id, &rule_id, Version(1)).unwrap();

        assert_eq!(decisions.len(), 240);
        // 逐条游标生效：每条按自己的 item_code 取价，金额互不相同
        assert_eq!(decisions[0].item_code, 1_000);
        assert_eq!(decisions[1].item_code, 1_001);
        assert_eq!(decisions[1].suggested_cents.value(), 1_001 * 10 * 80 / 100);
        assert_eq!(decisions[239].suggested_cents.value(), 1_239 * 10 * 80 / 100);
        // 就诊绑定逐条落到结论上
        assert_eq!(decisions[0].visit_id, 70_001);
        assert_eq!(decisions[1].visit_id, 70_002);
        // 每 5 条一条应退（i % 5 == 0，共 48 条），其余应收
        let refunds = decisions
            .iter()
            .filter(|d| d.action == DecisionAction::Refund)
            .count();
        assert_eq!(refunds, 48);
        assert!(decisions.iter().all(|d| d.context_kind == ContextKind::Settle));
        assert!(decisions.iter().all(|d| !d.adopted));
        assert!(decisions.iter().all(|d| d.action != DecisionAction::Alert));
        // 应退金额恒为多收的 500 分
        assert!(decisions
            .iter()
            .filter(|d| d.action == DecisionAction::Refund)
            .all(|d| d.amount_cents.value() == 500));
    }

    #[test]
    fn settle_batch_preflight_reject_marks_every_item_as_alert() {
        let rule_id = RuleId::new();
        let adm_id = 20_260_815;
        let src = InMemoryRuleSource::new()
            .with_rule(&rule_id, Version(1), charge_program())
            .with_rule(&rule_id, Version(2), missing_exit_program());
        let svc = ChargeApplyService::new(Arc::new(src), settlement_svc())
            .with_helpers(helpers())
            .with_allowlist(allowlist())
            .with_batch_source(Arc::new(
                MockSettleBatchSource::new().with_batch(big_batch(adm_id)),
            ));

        let decisions = svc.apply_settle_rules(adm_id, &rule_id, Version(2)).unwrap();

        assert_eq!(decisions.len(), 240);
        assert!(decisions
            .iter()
            .all(|d| d.action == DecisionAction::Alert && !d.adopted));
        assert!(decisions
            .iter()
            .all(|d| d.fallback_version == Some(Version(1))));
    }

    #[test]
    fn settle_batch_source_and_batch_lookup_errors() {
        let rule_id = RuleId::new();
        let src = InMemoryRuleSource::new().with_rule(&rule_id, Version(1), charge_program());
        let no_batch = ChargeApplyService::new(Arc::new(src.clone()), settlement_svc())
            .with_helpers(helpers())
            .with_allowlist(allowlist());
        assert!(matches!(
            no_batch.apply_settle_rules(1, &rule_id, Version(1)).unwrap_err(),
            ApplyError::BatchSourceMissing
        ));

        let svc = ChargeApplyService::new(Arc::new(src), settlement_svc())
            .with_helpers(helpers())
            .with_allowlist(allowlist())
            .with_batch_source(Arc::new(
                MockSettleBatchSource::new().with_batch(big_batch(20_260_814)),
            ));
        assert!(matches!(
            svc.apply_settle_rules(999, &rule_id, Version(1)).unwrap_err(),
            ApplyError::BatchNotFound { adm_id: 999 }
        ));
    }

    #[test]
    fn settle_item_view_exposes_visit_item_and_batch_fields() {
        let batch = RuleForSettle::new(9001, vec![1200, 1300, 1400], 7, 1, Version(1));
        let view = SettleItemView::new(&batch, 1, 70_002, 50_000);

        assert_eq!(view.kind(), ContextKind::Settle);
        assert_eq!(view.field_by_id(1), Some(70_002)); // visit_id
        assert_eq!(view.field_by_id(2), Some(1_300)); // 当前游标项目
        assert_eq!(view.field_by_id(3), Some(7)); // price_version
        assert_eq!(view.field_by_id(5), Some(50_000)); // prepayment
        assert_eq!(view.field_by_id(11), Some(9_001)); // 批号
        assert_eq!(view.field_by_id(12), Some(3)); // 批内条数
        assert_eq!(view.field_by_id(99), None);
        // helper ABI 的 visit 槽走真实就诊号（而非批号）
        let (pv, ic, visit, prep) = view.helper_abi();
        assert_eq!((pv, ic, visit, prep), (7, 1, 70_002, 50_000));
    }

    // ================= 输出闭环：JSON 形状 =================

    #[test]
    fn decision_serializes_to_spec_json_shape() {
        let rule_id = RuleId::new();
        let svc = service_with(&rule_id, None);
        let d = svc
            .apply_charge_rule(&ChargeRequest::new(70001, 1200, 7, 1), &rule_id, Version(1))
            .unwrap()
            .with_audit_ref("audit-000123");

        let v = serde_json::to_value(&d).unwrap();
        assert_eq!(v["action"], "charge");
        assert_eq!(v["amount_cents"], 9_600);
        assert_eq!(v["adopted"], false);
        assert_eq!(v["adoption"], "suggested");
        assert_eq!(v["context_kind"], "charge");
        assert_eq!(v["audit_ref"], "audit-000123");
        assert_eq!(v["version"], 1);
        assert!(v["trace"].as_array().unwrap().len() >= 4);
        assert!(v["rule_id"].is_string());
        assert!(v["bytecode_hash"].is_string());

        // 反序列化回结构（审计包 → 复核工具）
        let back: ChargeDecision = serde_json::from_value(v).unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn in_memory_rule_source_reports_nearest_previous_version() {
        let rule_id = RuleId::new();
        let other = RuleId::new();
        let src = InMemoryRuleSource::new()
            .with_rule(&rule_id, Version(1), charge_program())
            .with_rule(&rule_id, Version(3), charge_program())
            .with_rule(&other, Version(2), charge_program());

        assert_eq!(src.previous_version(&rule_id, Version(4)), Some(Version(3)));
        assert_eq!(src.previous_version(&rule_id, Version(3)), Some(Version(1)));
        assert_eq!(src.previous_version(&rule_id, Version(1)), None);
        assert_eq!(src.len(), 3);
    }
}
