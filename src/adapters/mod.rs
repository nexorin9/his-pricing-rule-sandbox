//! 业务侧对接层（adapters / integration surface）。
//!
//! 沙箱通过 trait 与 HIS / 医保主系统对接，**禁止**规则字节码直接读取或修改任何库表。
//! 本模块定义正式对接契约 + 测试替身（mock）+ 统一错误语义。
//!
//! ## 子模块
//!
//! - [`price_service`]：HIS 价格服务接口（价表查询 / 版本校验）。
//! - [`insurance`]：医保目录接口（`InsuranceCatalog` trait + `MockInsuranceCatalog`，task 10）。
//! - [`settlement`]：HIS 结算 / 预交金接口（`SettlementService` trait + `MockSettlementService`，task 11）。
//! - [`failure`]：失败回退策略（verifier / helper / 字段三类降级，task 22）。
//!
//! 后续 task 落地：
//! - task 12：`settlement::charge_apply` / `settle_apply` — 收费确认 / 日结对账接入（已落地）
//! - task 23：规则五态生命周期与 `RuleStatus` 枚举
//! - task 28：`config.rs` + main.rs 启动期装配 FailurePolicy
//!
//! ## 设计原则
//!
//! - **trait + `Arc<dyn>` 共享**：生产实现走真实 HTTP / DB 客户端；测试 / 启动期可换 mock。
//! - **统一错误语义**：所有 adapter 错误都收口到 [`AdapterError`]，便于 axum 层做 HTTP 状态码映射。
//! - **不写业务逻辑到 trait**：trait 只暴露"按 key 查值"原子能力；规则语义留给沙箱字节码。

pub mod failure;
pub mod insurance;
pub mod price_service;
pub mod settlement;
pub mod sqlite_rule_source;

pub use failure::{FailureError, FailureKind, FailurePolicy, FallbackDecision};
pub use insurance::{
    InsuranceCatalog, InsuranceCategory, InsuranceItem, InsuranceSnapshot, MockInsuranceCatalog,
    Percent,
};
pub use price_service::{MockPriceService, MoneyCents, PriceService};
pub use settlement::{
    AdoptionState, ApplyError, ApplyGuard, ChargeApplyService, ChargeDecision, ChargeRequest,
    DecisionAction, InMemoryRuleSource, MockSettleBatchSource, MockSettlementService,
    PrepaymentAccount, PrepaymentEntry, PrepaymentKind, RuleProgramSource, SettleBatch,
    SettleBatchItem, SettleBatchSource, SettleItemView, SettlementService, SettlementSnapshot,
};
pub use sqlite_rule_source::{SqliteRuleSource, SqliteRuleSourceListing};

use thiserror::Error;

/// 对接层统一错误。
///
/// 沙箱执行期间，规则 helper 调到的"取价 / 查医保 / 算预交金"等对接点发生异常时，
/// 由 adapter 层抛本错误。沙箱不静默推进——调用方（task 22 failure policy）按错误类型决定
/// 是回退到上一版本规则、报警，还是标记异常写审计。
///
/// # 错误变体
///
/// - `NotFound`：键值查不到（如价表里没有这个 item_code）。
/// - `VersionMismatch`：版本对齐失败（如规则要求的 `price_version` 与当前价表版本不一致）。
/// - `ServiceUnavailable`：底层服务（HTTP / DB）不可达。
/// - `InvalidArgument`：参数非法（如 `item_code == 0`），属于 caller bug。
/// - `Internal`：adapter 自身异常（反序列化失败、SQLite 损坏等）。
#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("对接层查无此项目：{resource}={key}")]
    NotFound { resource: &'static str, key: String },

    #[error("对接层版本不匹配：{resource} 期望 {expected} 实际 {actual}")]
    VersionMismatch {
        resource: &'static str,
        expected: u32,
        actual: u32,
    },

    #[error("对接层服务不可用：{resource}={detail}")]
    ServiceUnavailable {
        resource: &'static str,
        detail: String,
    },

    #[error("对接层参数非法：{detail}")]
    InvalidArgument { detail: String },

    #[error("对接层内部异常：{detail}")]
    Internal { detail: String },
}

impl AdapterError {
    /// 给 HTTP / API 层用的语义归类：
    /// - `NotFound` → 404
    /// - `VersionMismatch` → 409
    /// - `InvalidArgument` → 400
    /// - `ServiceUnavailable` → 503
    /// - `Internal` → 500
    pub fn http_status_class(&self) -> &'static str {
        match self {
            Self::NotFound { .. } => "not_found",
            Self::VersionMismatch { .. } => "version_conflict",
            Self::InvalidArgument { .. } => "bad_request",
            Self::ServiceUnavailable { .. } => "service_unavailable",
            Self::Internal { .. } => "internal_error",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_found_displays_resource_and_key() {
        let err = AdapterError::NotFound {
            resource: "price_table",
            key: "9999".to_string(),
        };
        let s = format!("{err}");
        assert!(s.contains("price_table"));
        assert!(s.contains("9999"));
        assert!(s.contains("查无此项目"));
    }

    #[test]
    fn version_mismatch_displays_expected_and_actual() {
        let err = AdapterError::VersionMismatch {
            resource: "price_table",
            expected: 7,
            actual: 6,
        };
        let s = format!("{err}");
        assert!(s.contains("7"));
        assert!(s.contains("6"));
        assert!(s.contains("不匹配"));
    }

    #[test]
    fn http_status_class_maps_correctly() {
        assert_eq!(
            AdapterError::NotFound {
                resource: "x",
                key: "y".into()
            }
            .http_status_class(),
            "not_found"
        );
        assert_eq!(
            AdapterError::VersionMismatch {
                resource: "x",
                expected: 1,
                actual: 2,
            }
            .http_status_class(),
            "version_conflict"
        );
        assert_eq!(
            AdapterError::InvalidArgument {
                detail: "x".into()
            }
            .http_status_class(),
            "bad_request"
        );
        assert_eq!(
            AdapterError::ServiceUnavailable {
                resource: "x",
                detail: "x".into()
            }
            .http_status_class(),
            "service_unavailable"
        );
        assert_eq!(
            AdapterError::Internal {
                detail: "x".into()
            }
            .http_status_class(),
            "internal_error"
        );
    }
}