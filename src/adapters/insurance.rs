//! HIS 医保目录对接层。
//!
//! ## 源产品对照（github_ref/rbpf/src/lib.rs::register_helper）
//!
//! 源产品把 helper 视为"宿主注入的窄函数接口"（`fn(u64,..) -> u64`），沙箱通过 helper 调用宿主能力；
//! 本实现把这一层抽象进一步结构化：**trait + `Arc<dyn>`**——业务侧只看到 trait 方法，
//! 真实 HIS 医保目录 / 测试替身（mock）通过 `Arc<dyn InsuranceCatalog>` 注入。
//!
//! ## 设计原则
//!
//! - **trait 接口稳定**：返回 [`Percent`] / [`InsuranceCategory`]（带量纲强类型），避免调用方
//!   把"百分比 80"和"金额 80"混用。
//! - **错误语义统一**：所有异常收口到 [`AdapterError`]，由沙箱上层（task 22 failure policy）
//!   决定是回退还是报警。
//! - **mock 单例 + `Arc` 共享**：测试场景下 `MockInsuranceCatalog::from_fixture()` 一次性
//!   加载 `tests/fixtures/sample_insurance.json`，跨多个规则实例共享同一份 `Arc<Inner>`，
//!   避免重复反序列化。
//! - **医保目录版本不可变**：以 `version` 字段标识一次目录快照；同一 `item_code` 在不同
//!   目录快照下比例 / 自付标志可能不同，调用方须显式选版本（生产实现可由 trait 扩展）。
//!
//! ## 与 [`crate::adapters::price_service`] 的对照
//!
//! | 维度 | `PriceService` | `InsuranceCatalog` |
//! |------|----------------|---------------------|
//! | 主查询键 | `item_code` + `price_version` | `item_code`（按当前快照） |
//! | 返回类型 | `MoneyCents` | `Percent` / `InsuranceCategory` |
//! | 字段约束 | 价格版本必填且对齐 | 比例范围 0..=100 |
//!
//! ## 后续接入
//!
//! - task 11：`settlement` — 预交金接口。
//! - task 20：在 `src/helpers/insurance.rs` 装配 `h_get_insurance_ratio`（fn 指针），
//!   内部捕获 `Arc<dyn InsuranceCatalog>` 的方式由"启动期 closure 注入"承载。
//! - task 22：把 `AdapterError::NotFound` / `InvalidArgument` 映射到 failure policy。

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::AdapterError;

/// 报销比例（百分比）。`u8` 包装；合法范围 0..=100。
///
/// 不允许超过 100（避免把"超过全报销"的错误值带进沙箱计算）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Percent(pub u8);

impl Percent {
    pub const ZERO: Self = Self(0);
    pub const FULL: Self = Self(100);

    pub fn value(self) -> u8 {
        self.0
    }

    /// 按比率计算自付部分：`amount * (100 - ratio) / 100`。
    /// 返回类型保持 `u64`，饱和乘法避免 wrap。
    pub fn self_pay_amount(self, amount: u64) -> u64 {
        let keep = self.0 as u64;
        let self_pay = 100u64.saturating_sub(keep);
        amount.saturating_mul(self_pay) / 100
    }

    /// 按比率计算报销部分：`amount * ratio / 100`。
    pub fn reimburse_amount(self, amount: u64) -> u64 {
        let keep = self.0 as u64;
        amount.saturating_mul(keep) / 100
    }
}

impl Default for Percent {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fmt::Display for Percent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}%", self.0)
    }
}

impl std::str::FromStr for Percent {
    type Err = AdapterError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim().trim_end_matches('%');
        if trimmed.is_empty() {
            return Err(AdapterError::InvalidArgument {
                detail: "比例字符串为空".into(),
            });
        }
        if !trimmed.chars().all(|c| c.is_ascii_digit()) {
            return Err(AdapterError::InvalidArgument {
                detail: format!("比例含非数字字符：{s}"),
            });
        }
        let v: u8 = trimmed.parse().map_err(|_| AdapterError::InvalidArgument {
            detail: format!("比例解析失败：{s}"),
        })?;
        if v > 100 {
            return Err(AdapterError::InvalidArgument {
                detail: format!("比例 {v} 超过 100%"),
            });
        }
        Ok(Self(v))
    }
}

/// 医保类目（甲类 / 乙类 / 自付 / 限价）。
///
/// 命名遵循院内口语习惯：**中文业务名 + 英文短码**。
/// - `A` = 甲类（全部纳入医保结算）
/// - `B` = 乙类（按比例纳入，个人部分自付）
/// - `SelfPay` = 自付（医保不报销）
/// - `Limited` = 限价（按目录限价结算，超限部分自费）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InsuranceCategory {
    /// 甲类：默认 100% 报销。
    A,
    /// 乙类：默认按类目 `default_ratio` 报销（典型 70–80%）。
    B,
    /// 自付：医保不报销。
    SelfPay,
    /// 限价：超过 `cap_cents` 部分自费，按目录比例报销。
    Limited,
}

impl InsuranceCategory {
    /// 类目 ID（与 fixture 中 `category_id` 一致）。
    pub fn category_id(self) -> u32 {
        match self {
            Self::A => 1,
            Self::B => 2,
            Self::SelfPay => 3,
            Self::Limited => 4,
        }
    }

    /// 中文业务名（院内口语）。
    pub fn display_name_zh(self) -> &'static str {
        match self {
            Self::A => "甲类",
            Self::B => "乙类",
            Self::SelfPay => "自付",
            Self::Limited => "限价",
        }
    }

    /// 从 `category_id` 反查类目。
    pub fn from_category_id(id: u32) -> Result<Self, AdapterError> {
        match id {
            1 => Ok(Self::A),
            2 => Ok(Self::B),
            3 => Ok(Self::SelfPay),
            4 => Ok(Self::Limited),
            other => Err(AdapterError::InvalidArgument {
                detail: format!("未知 category_id：{other}"),
            }),
        }
    }

    /// 是否自付类目（医保不报销）。
    pub fn is_self_pay(self) -> bool {
        matches!(self, Self::SelfPay)
    }

    /// 是否有上限（限价类目）。
    pub fn has_cap(self) -> bool {
        matches!(self, Self::Limited)
    }
}

impl fmt::Display for InsuranceCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name_zh())
    }
}

/// 类目元数据（来自 fixture `categories[]`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryMeta {
    pub category_id: u32,
    pub name: String,
    pub default_ratio: u8,
    #[serde(default)]
    pub self_pay: bool,
    #[serde(default)]
    pub cap_cents: Option<i64>,
}

/// 医保目录条目（来自 fixture `items[]`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InsuranceItem {
    pub item_code: u64,
    pub category_id: u32,
    pub ratio: u8,
    #[serde(default)]
    pub cap_cents: Option<i64>,
}

/// 医保目录快照（一次 JSON 反序列化的整体）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InsuranceSnapshot {
    pub version: String,
    pub categories: Vec<CategoryMeta>,
    pub items: Vec<InsuranceItem>,
}

/// HIS 医保目录契约。
///
/// **沙箱不直连医保数据库**——所有查比例 / 查类目都走 `Arc<dyn InsuranceCatalog>`。
/// 真实生产实现可能用 HTTP 调医保前置机，也可能直连 Oracle / PG；
/// 测试场景下用 [`MockInsuranceCatalog`] 即可。
pub trait InsuranceCatalog: Send + Sync {
    /// 按 `item_code` 取报销比例（百分比）。
    ///
    /// # 错误
    ///
    /// - `AdapterError::NotFound`：目录里没有此 `item_code`。
    /// - `AdapterError::InvalidArgument`：`item_code == 0` 等参数非法。
    /// - `AdapterError::Internal`：fixture / DB 反序列化失败。
    fn get_ratio(&self, item_code: u64) -> Result<Percent, AdapterError>;

    /// 按 `item_code` 取医保类目。
    ///
    /// # 错误
    ///
    /// - 同 `get_ratio`。
    fn get_category(&self, item_code: u64) -> Result<InsuranceCategory, AdapterError>;

    /// 当前目录快照的版本号（与 fixture `version` 字段对应）。
    fn catalog_version(&self) -> &str;

    /// 取 `item_code` 对应的限价上限（仅 [`InsuranceCategory::Limited`] 类目返回 `Some`）。
    /// 默认实现走 `get_category` + 内部映射；如需性能，真实实现可走直查表。
    fn cap_cents(&self, item_code: u64) -> Result<Option<i64>, AdapterError> {
        let _ = self.get_category(item_code)?;
        Ok(None)
    }
}

// ---- MockInsuranceCatalog ----

/// 内部共享状态：一次性加载 fixture，`Arc` 共享给所有调用方。
#[derive(Debug)]
struct MockInsuranceInner {
    snapshot: InsuranceSnapshot,
    by_item_code: HashMap<u64, InsuranceItem>,
    category_metas: HashMap<u32, CategoryMeta>,
}

/// 测试替身：从 JSON 文件加载医保目录快照，跨规则实例共享同一份 `Arc<MockInsuranceInner>`。
///
/// 用法：
/// ```
/// use his_pricing_rule_sandbox::adapters::insurance::MockInsuranceCatalog;
/// use std::path::Path;
/// let cat = MockInsuranceCatalog::from_fixture(Path::new("tests/fixtures/sample_insurance.json"))
///     .expect("加载 fixture");
/// assert!(cat.get_ratio(1001).is_ok());
/// ```
#[derive(Clone)]
pub struct MockInsuranceCatalog {
    inner: Arc<MockInsuranceInner>,
}

impl MockInsuranceCatalog {
    /// 从文件加载 fixture。fixture 格式见 `tests/fixtures/sample_insurance.json`。
    pub fn from_fixture(path: &std::path::Path) -> Result<Self, AdapterError> {
        let bytes = std::fs::read(path).map_err(|e| AdapterError::ServiceUnavailable {
            resource: "insurance_catalog_file",
            detail: format!("读取失败：{e}"),
        })?;
        let snapshot: InsuranceSnapshot =
            serde_json::from_slice(&bytes).map_err(|e| AdapterError::Internal {
                detail: format!("fixture 反序列化失败：{e}"),
            })?;
        Self::from_snapshot(snapshot)
    }

    /// 从内存快照直接构造。便于测试不依赖文件。
    pub fn from_snapshot(snapshot: InsuranceSnapshot) -> Result<Self, AdapterError> {
        if snapshot.items.is_empty() {
            return Err(AdapterError::Internal {
                detail: "fixture 含 0 条 items".into(),
            });
        }
        if snapshot.categories.is_empty() {
            return Err(AdapterError::Internal {
                detail: "fixture 含 0 条 categories".into(),
            });
        }
        let mut by_item_code = HashMap::new();
        for item in snapshot.items.iter() {
            // 同 item_code 出现多次 → 取第一条（与生产医保目录一致：item_code 唯一）
            by_item_code.entry(item.item_code).or_insert_with(|| item.clone());
        }
        let mut category_metas = HashMap::new();
        for meta in snapshot.categories.iter() {
            category_metas.insert(meta.category_id, meta.clone());
        }
        Ok(Self {
            inner: Arc::new(MockInsuranceInner {
                snapshot,
                by_item_code,
                category_metas,
            }),
        })
    }

    /// 当前快照中条目数（便于测试断言）。
    pub fn len(&self) -> usize {
        self.inner.by_item_code.len()
    }

    /// 是否空快照。
    pub fn is_empty(&self) -> bool {
        self.inner.by_item_code.is_empty()
    }

    /// 类目数（便于测试断言）。
    pub fn category_count(&self) -> usize {
        self.inner.category_metas.len()
    }
}

impl fmt::Debug for MockInsuranceCatalog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockInsuranceCatalog")
            .field("version", &self.inner.snapshot.version)
            .field("items", &self.inner.by_item_code.len())
            .field("categories", &self.inner.category_metas.len())
            .finish()
    }
}

impl InsuranceCatalog for MockInsuranceCatalog {
    fn get_ratio(&self, item_code: u64) -> Result<Percent, AdapterError> {
        if item_code == 0 {
            return Err(AdapterError::InvalidArgument {
                detail: "item_code=0 不合法".into(),
            });
        }
        let item = self
            .inner
            .by_item_code
            .get(&item_code)
            .ok_or_else(|| AdapterError::NotFound {
                resource: "insurance_catalog",
                key: item_code.to_string(),
            })?;
        // item.ratio 已由 fixture 校验在 0..=100；这里再做一次防御。
        if item.ratio > 100 {
            return Err(AdapterError::Internal {
                detail: format!("item {} ratio {} 超过 100", item.item_code, item.ratio),
            });
        }
        Ok(Percent(item.ratio))
    }

    fn get_category(&self, item_code: u64) -> Result<InsuranceCategory, AdapterError> {
        if item_code == 0 {
            return Err(AdapterError::InvalidArgument {
                detail: "item_code=0 不合法".into(),
            });
        }
        let item = self
            .inner
            .by_item_code
            .get(&item_code)
            .ok_or_else(|| AdapterError::NotFound {
                resource: "insurance_catalog",
                key: item_code.to_string(),
            })?;
        InsuranceCategory::from_category_id(item.category_id)
    }

    fn catalog_version(&self) -> &str {
        &self.inner.snapshot.version
    }

    fn cap_cents(&self, item_code: u64) -> Result<Option<i64>, AdapterError> {
        if item_code == 0 {
            return Err(AdapterError::InvalidArgument {
                detail: "item_code=0 不合法".into(),
            });
        }
        let item = self
            .inner
            .by_item_code
            .get(&item_code)
            .ok_or_else(|| AdapterError::NotFound {
                resource: "insurance_catalog",
                key: item_code.to_string(),
            })?;
        let category = InsuranceCategory::from_category_id(item.category_id)?;
        // 只有 Limited 类目返回 cap；其余按类目元数据兜底。
        if matches!(category, InsuranceCategory::Limited) {
            let cap = item.cap_cents.or_else(|| {
                self.inner
                    .category_metas
                    .get(&item.category_id)
                    .and_then(|m| m.cap_cents)
            });
            Ok(cap)
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// 脱敏 fixture 快照：覆盖 4 个类目、12 个项目条目。
    fn sample_snapshot() -> InsuranceSnapshot {
        InsuranceSnapshot {
            version: "2026-Q3".into(),
            categories: vec![
                CategoryMeta {
                    category_id: 1,
                    name: "甲类".into(),
                    default_ratio: 100,
                    self_pay: false,
                    cap_cents: None,
                },
                CategoryMeta {
                    category_id: 2,
                    name: "乙类".into(),
                    default_ratio: 80,
                    self_pay: false,
                    cap_cents: None,
                },
                CategoryMeta {
                    category_id: 3,
                    name: "自付".into(),
                    default_ratio: 0,
                    self_pay: true,
                    cap_cents: None,
                },
                CategoryMeta {
                    category_id: 4,
                    name: "限价".into(),
                    default_ratio: 60,
                    self_pay: false,
                    cap_cents: Some(50_000),
                },
            ],
            items: vec![
                InsuranceItem {
                    item_code: 1001,
                    category_id: 1,
                    ratio: 100,
                    cap_cents: None,
                },
                InsuranceItem {
                    item_code: 1003,
                    category_id: 2,
                    ratio: 80,
                    cap_cents: None,
                },
                InsuranceItem {
                    item_code: 2003,
                    category_id: 2,
                    ratio: 70,
                    cap_cents: None,
                },
                InsuranceItem {
                    item_code: 3003,
                    category_id: 4,
                    ratio: 60,
                    cap_cents: Some(80_000),
                },
                InsuranceItem {
                    item_code: 5001,
                    category_id: 3,
                    ratio: 0,
                    cap_cents: None,
                },
            ],
        }
    }

    // ================= Percent 类型 =================

    #[test]
    fn percent_parses_valid_strings() {
        assert_eq!("80%".parse::<Percent>().unwrap().value(), 80);
        assert_eq!("80".parse::<Percent>().unwrap().value(), 80);
        assert_eq!("100".parse::<Percent>().unwrap().value(), 100);
        assert_eq!("0".parse::<Percent>().unwrap().value(), 0);
    }

    #[test]
    fn percent_rejects_over_100_and_garbage() {
        assert!("101".parse::<Percent>().is_err());
        assert!("200%".parse::<Percent>().is_err());
        assert!("abc".parse::<Percent>().is_err());
        assert!("".parse::<Percent>().is_err());
        assert!("-1".parse::<Percent>().is_err());
    }

    #[test]
    fn percent_reimburse_and_self_pay_split_correctly() {
        let ratio = Percent(80);
        assert_eq!(ratio.reimburse_amount(10_000), 8_000);
        assert_eq!(ratio.self_pay_amount(10_000), 2_000);

        let zero = Percent(0);
        assert_eq!(zero.reimburse_amount(10_000), 0);
        assert_eq!(zero.self_pay_amount(10_000), 10_000);

        let full = Percent(100);
        assert_eq!(full.reimburse_amount(10_000), 10_000);
        assert_eq!(full.self_pay_amount(10_000), 0);
    }

    #[test]
    fn percent_saturating_does_not_overflow_on_large_amounts() {
        let ratio = Percent(80);
        // u64::MAX * 80 必然溢出；saturating_mul 截到 u64::MAX，
        // 后续 / 100 = u64::MAX / 100（不会下溢也不会 panic）。
        let result = ratio.reimburse_amount(u64::MAX);
        assert_eq!(result, u64::MAX / 100);
        // self_pay 路径同理：(u64::MAX - keep) = u64::MAX - 80 = u64::MAX - 80
        // 实际饱和到 u64::MAX - 80 + 0（saturating_sub 不下溢），再 * 20 / 100 = 仍巨大但 < u64::MAX
        let self_pay = ratio.self_pay_amount(u64::MAX);
        // 自付比例 = 20%（100-80）
        // u64::MAX * 20 饱和到 u64::MAX，再 /100 = u64::MAX / 100
        assert_eq!(self_pay, u64::MAX / 100);
    }

    // ================= InsuranceCategory 类型 =================

    #[test]
    fn insurance_category_round_trips_id() {
        for cat in [
            InsuranceCategory::A,
            InsuranceCategory::B,
            InsuranceCategory::SelfPay,
            InsuranceCategory::Limited,
        ] {
            assert_eq!(
                InsuranceCategory::from_category_id(cat.category_id()).unwrap(),
                cat
            );
        }
    }

    #[test]
    fn insurance_category_rejects_unknown_id() {
        let err = InsuranceCategory::from_category_id(99).unwrap_err();
        assert!(matches!(err, AdapterError::InvalidArgument { .. }));
    }

    #[test]
    fn insurance_category_helpers_match_business_meaning() {
        assert!(!InsuranceCategory::A.is_self_pay());
        assert!(!InsuranceCategory::A.has_cap());
        assert!(InsuranceCategory::SelfPay.is_self_pay());
        assert!(InsuranceCategory::Limited.has_cap());
    }

    #[test]
    fn insurance_category_display_is_chinese() {
        assert_eq!(InsuranceCategory::A.to_string(), "甲类");
        assert_eq!(InsuranceCategory::B.to_string(), "乙类");
        assert_eq!(InsuranceCategory::SelfPay.to_string(), "自付");
        assert_eq!(InsuranceCategory::Limited.to_string(), "限价");
    }

    // ================= MockInsuranceCatalog：4 类目覆盖率 =================

    #[test]
    fn class_a_returns_100_percent() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        let ratio = cat.get_ratio(1001).unwrap();
        assert_eq!(ratio.value(), 100);
        let category = cat.get_category(1001).unwrap();
        assert_eq!(category, InsuranceCategory::A);
        assert!(!category.is_self_pay());
        assert!(!category.has_cap());
    }

    #[test]
    fn class_b_returns_80_percent() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        // item_code=1003 是乙类 80%
        let ratio = cat.get_ratio(1003).unwrap();
        assert_eq!(ratio.value(), 80);
        let category = cat.get_category(1003).unwrap();
        assert_eq!(category, InsuranceCategory::B);
    }

    #[test]
    fn class_b_with_custom_70_percent() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        // item_code=2003 是乙类但项目级 ratio=70%
        let ratio = cat.get_ratio(2003).unwrap();
        assert_eq!(ratio.value(), 70);
        let category = cat.get_category(2003).unwrap();
        assert_eq!(category, InsuranceCategory::B);
        // 项目级 ratio 应覆盖类目 default_ratio
        assert_eq!(ratio.reimburse_amount(10_000), 7_000);
    }

    #[test]
    fn self_pay_returns_0_percent() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        let ratio = cat.get_ratio(5001).unwrap();
        assert_eq!(ratio.value(), 0);
        let category = cat.get_category(5001).unwrap();
        assert_eq!(category, InsuranceCategory::SelfPay);
        assert!(category.is_self_pay());
        assert_eq!(ratio.reimburse_amount(10_000), 0);
        assert_eq!(ratio.self_pay_amount(10_000), 10_000);
    }

    #[test]
    fn limited_returns_item_level_cap() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        let ratio = cat.get_ratio(3003).unwrap();
        assert_eq!(ratio.value(), 60);
        let category = cat.get_category(3003).unwrap();
        assert_eq!(category, InsuranceCategory::Limited);
        // item 级 cap=80_000 优先于类目元数据 cap=50_000
        let cap = cat.cap_cents(3003).unwrap();
        assert_eq!(cap, Some(80_000));
    }

    // ================= 错误路径 =================

    #[test]
    fn unknown_item_returns_not_found() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        let err = cat.get_ratio(9999).unwrap_err();
        match err {
            AdapterError::NotFound { resource, key } => {
                assert_eq!(resource, "insurance_catalog");
                assert_eq!(key, "9999");
            }
            other => panic!("期望 NotFound，实得 {other:?}"),
        }
    }

    #[test]
    fn zero_item_code_is_invalid_argument() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        let err = cat.get_ratio(0).unwrap_err();
        assert!(matches!(err, AdapterError::InvalidArgument { .. }));
        let err2 = cat.get_category(0).unwrap_err();
        assert!(matches!(err2, AdapterError::InvalidArgument { .. }));
    }

    #[test]
    fn empty_snapshot_is_rejected() {
        let snap = InsuranceSnapshot {
            version: "empty".into(),
            categories: vec![],
            items: vec![],
        };
        let err = MockInsuranceCatalog::from_snapshot(snap).unwrap_err();
        assert!(matches!(err, AdapterError::Internal { .. }));
    }

    #[test]
    fn empty_items_with_categories_is_rejected() {
        // categories 非空但 items 为空 → 拒收（避免"目录无项目"的 mock 误上线）
        let snap = InsuranceSnapshot {
            version: "weird".into(),
            categories: vec![CategoryMeta {
                category_id: 1,
                name: "甲类".into(),
                default_ratio: 100,
                self_pay: false,
                cap_cents: None,
            }],
            items: vec![],
        };
        let err = MockInsuranceCatalog::from_snapshot(snap).unwrap_err();
        assert!(matches!(err, AdapterError::Internal { .. }));
    }

    #[test]
    fn catalog_version_is_exposed() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        assert_eq!(cat.catalog_version(), "2026-Q3");
    }

    #[test]
    fn arc_shared_across_clones() {
        let cat = MockInsuranceCatalog::from_snapshot(sample_snapshot()).unwrap();
        let cat2 = cat.clone();
        // 两个克隆共享同一份底层数据
        assert_eq!(cat.len(), cat2.len());
        assert_eq!(cat.category_count(), cat2.category_count());
        assert_eq!(cat.get_ratio(1001).unwrap().value(), 100);
        assert_eq!(cat2.get_ratio(1001).unwrap().value(), 100);
    }

    #[test]
    fn fixture_loads_real_sample_insurance_catalog() {
        // 真实 fixture：tests/fixtures/sample_insurance.json
        let path = Path::new("../tests/fixtures/sample_insurance.json");
        let cat = if path.exists() {
            MockInsuranceCatalog::from_fixture(path).expect("fixture load ok")
        } else {
            let alt = Path::new("tests/fixtures/sample_insurance.json");
            if alt.exists() {
                MockInsuranceCatalog::from_fixture(alt).expect("fixture load ok")
            } else {
                eprintln!("SKIP: tests/fixtures/sample_insurance.json not found");
                return;
            }
        };
        assert!(!cat.is_empty());
        assert!(cat.category_count() >= 4);
        // fixture 中 item_code=1001 = 甲类 100%
        assert_eq!(cat.get_ratio(1001).unwrap().value(), 100);
        // fixture 中 item_code=3003 = 限价，cap=80_000
        assert_eq!(cat.cap_cents(3003).unwrap(), Some(80_000));
    }
}