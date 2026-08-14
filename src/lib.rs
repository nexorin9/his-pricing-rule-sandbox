//! HIS 价表规则沙箱执行管理系统
//!
//! 公开 re-exports：业务实体（RuleId / Version / RequestId）、执行上下文（RuleContext）、
//! helper 契约（Helper / HelperError / HelperRegistry / HelperContext / TraceBuffer）、
//! 沙箱引擎入口（FieldAllowlist / VerifierError / StackVerifier / StackUsage）、
//! 三种业务数据形态（RuleForCharge / RuleForSettle / RuleForAudit）、
//! 对接层（AdapterError / PriceService / MoneyCents / MockPriceService / InsuranceCatalog /
//! InsuranceCategory / Percent / MockInsuranceCatalog / SettlementService / MockSettlementService /
//! PrepaymentAccount / PrepaymentEntry / PrepaymentKind / SettlementSnapshot）、持久化层
//! （store::db::open / DbError / DbStats / 状态常量 / RuleRecord / AuditRecord / AuditAction /
//! AuditExportError / write_audit / export_audit_jsonl / count_traces）、HTTP API 层
//! （AppState / ApiError / load_handler / dryrun_handler）。
//!
//! 详见：`spec.md` 与 round 根目录 `CLAUDE.md` Phase 4。

pub mod adapters;
pub mod api;
pub mod bytecode;
pub mod cli;
pub mod config;
pub mod context;
pub mod engine;
pub mod helpers;
pub mod ids;
pub mod insn_builder;
pub mod store;

pub use adapters::insurance::{
    InsuranceCatalog, InsuranceCategory, InsuranceItem, InsuranceSnapshot, MockInsuranceCatalog,
    Percent,
};
pub use adapters::price_service::{MockPriceService, MoneyCents, PriceService};
pub use adapters::settlement::{
    AdoptionState, ApplyError, ApplyGuard, ChargeApplyService, ChargeDecision, ChargeRequest,
    DecisionAction, InMemoryRuleSource, MockSettleBatchSource, MockSettlementService,
    PrepaymentAccount, PrepaymentEntry, PrepaymentKind, RuleProgramSource, SettleBatch,
    SettleBatchItem, SettleBatchSource, SettleItemView, SettlementService, SettlementSnapshot,
};
pub use adapters::sqlite_rule_source::{SqliteRuleSource, SqliteRuleSourceListing};
pub use adapters::AdapterError;
pub use api::{
    dryrun_handler, execute_handler, load_handler, publish_handler, query_audit_handler,
    query_rules_handler, require_internal_token, rollback_handler, ApiError, ApiResult, AppState,
    AuthError, DryrunRequest, DryrunResponse, ExecuteContext, ExecuteRequest, ExecuteResponse,
    LoadRequest, LoadResponse, PublishRequest, PublishResponse, QueryAuditQuery,
    QueryRulesQuery, QueryRulesResponse, RollbackRequest, RollbackResponse, RuleVersionInfo,
};
pub use config::{
    Config, ConfigError, DEFAULT_BIND_ADDR, DEFAULT_DB_PATH, DEFAULT_MAX_CALL_DEPTH,
    DEFAULT_MAX_INSNS, DEFAULT_RULE_DIR, DEFAULT_RUST_LOG, PLACEHOLDER_TOKEN,
};
pub use context::RuleContext;
pub use engine::context::{
    ContextKind, RuleContextView, RuleForAudit, RuleForCharge, RuleForSettle,
};
pub use engine::interpreter::{
    execute_for_view, execute_for_view_traced, execute_program, execute_program_traced,
    ExecOutcome, InterpreterError,
};
pub use engine::field_allowlist::{FieldAllowlist, FieldAllowlistError};
pub use engine::stack::{stack_validate, StackError, StackUsage, StackVerifier, MAX_CALL_DEPTH};
pub use engine::verifier::{verify_with_allowlist, VerifierError};
pub use helpers::audit::{TraceBuffer, TraceRecord};
pub use helpers::context::{HelperContext, InstallOutcome};
pub use helpers::registry::{
    HelperRegistry, HelperRegistryError, RegisterPolicy, STANDARD_HELPER_KEYS,
};
pub use helpers::{
    register_default, register_default_stubs, Helper, HelperError, H_CALC_PREPAYMENT,
    H_GET_INSURANCE_RATIO, H_GET_ITEM_PRICE, H_LOG_AUDIT,
};
pub use ids::{RequestId, RuleId, Version};
pub use insn_builder::{program_bytes, InsnBuilder};
pub use store::audit::{
    count_traces as audit_count_traces, export_audit_jsonl, write_audit as audit_write,
    AuditAction, AuditActionError, AuditExportError, AuditRecord,
};
pub use store::db::{
    default_db_path, open as open_db, DbError, DbStats, CURRENT_SCHEMA_VERSION, STATUS_DRAFT,
    STATUS_DRY_RUN, STATUS_PUBLISHED, STATUS_RETIRED, STATUS_VERIFIED,
};
pub use store::rules::{
    fetch as rules_fetch, fetch_bytecode_and_status as rules_fetch_bytecode_and_status,
    insert as rules_insert, latest_published_before as rules_latest_published_before,
    list_versions as rules_list_versions, retire_and_link_prev as rules_retire_and_link_prev,
    set_status as rules_set_status, transition as rules_transition, update_status as rules_update_status,
    RuleRecord, RuleStatus, RuleStatusError, StatusChangeError,
};
