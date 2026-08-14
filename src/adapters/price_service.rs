//! HIS 价格服务对接层。
//!
//! ## 源产品对照（github_ref/rbpf/src/lib.rs::register_helper）
//!
//! 源产品把 helper 视为"宿主注入的窄函数接口"（`fn(u64,..) -> u64`），沙箱通过 helper 调用宿主能力；
//! 本实现把这一层抽象进一步结构化：**trait + `Arc<dyn>`**——业务侧只看到 trait 方法，
//! 真实 HIS 价格服务 / 测试替身（mock）通过 `Arc<dyn PriceService>` 注入。
//!
//! ## 设计原则
//!
//! - **trait 接口稳定**：返回 [`MoneyCents`]（带量纲强类型），避免调用方把"分"和"元"混用。
//! - **版本必填**：`get_item_price` 必须传入 `price_version`，避免"用错版本的价表"事故。
//! - **错误语义统一**：所有异常收口到 [`AdapterError`]，由沙箱上层（task 22 failure policy）
//!   决定是回退还是报警。
//! - **mock 单例 + `Arc` 共享**：测试场景下 `MockPriceService::from_fixture()` 一次性
//!   加载 `tests/fixtures/sample_price_table.json`，跨多个规则实例共享同一份 `Arc<Inner>`，
//!   避免重复反序列化。
//!
//! ## 后续接入
//!
//! - task 20：在 `src/helpers/pricing.rs` 装配 `h_get_item_price`（fn 指针），
//!   内部捕获 `Arc<dyn PriceService>` 的方式由"启动期 closure 注入"承载。
//! - task 22：把 `AdapterError::NotFound` / `VersionMismatch` 映射到 failure policy。

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::AdapterError;

/// 金额（单位：分）。`i64` 包装；负值仅在"应退"语义下出现。
///
/// 避免在调用方裸用 `i64` / `u64` 携带金额——一旦混用"分 / 元"或符号语义，
/// 静默错算的可能性极高。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MoneyCents(pub i64);

impl MoneyCents {
    /// 0 元（0 分）。
    pub const ZERO: Self = Self(0);

    pub fn value(self) -> i64 {
        self.0
    }

    /// 饱和加法（避免 wrap）。
    pub fn saturating_add(self, rhs: MoneyCents) -> MoneyCents {
        Self(self.0.saturating_add(rhs.0))
    }

    /// 饱和减法（避免 wrap；为正时按 0 截断，避免"应退大于应收"出现负溢出）。
    pub fn saturating_sub(self, rhs: MoneyCents) -> MoneyCents {
        // 不允许负值；如确实出现"退款多于收取"，由调用方走人工通道，本类型层不暴露负金额。
        Self(self.0.saturating_sub(rhs.0).max(0))
    }

    /// 从人民币元（保留两位小数）解析；非法输入返回 `AdapterError::InvalidArgument`。
    pub fn from_yuan_str(s: &str) -> Result<Self, AdapterError> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(AdapterError::InvalidArgument {
                detail: "金额字符串为空".into(),
            });
        }
        let (int_part, frac_part) = match trimmed.split_once('.') {
            Some((i, f)) => (i, f),
            None => (trimmed, ""),
        };
        if int_part.is_empty() && frac_part.is_empty() {
            return Err(AdapterError::InvalidArgument {
                detail: format!("金额格式非法：{s}"),
            });
        }
        if !int_part.chars().all(|c| c.is_ascii_digit())
            || !frac_part.chars().all(|c| c.is_ascii_digit())
        {
            return Err(AdapterError::InvalidArgument {
                detail: format!("金额含非数字字符：{s}"),
            });
        }
        if frac_part.len() > 2 {
            return Err(AdapterError::InvalidArgument {
                detail: format!("金额小数位超过 2：{s}"),
            });
        }
        let int_val: i64 = int_part.parse().map_err(|_| AdapterError::InvalidArgument {
            detail: format!("金额整数部分解析失败：{s}"),
        })?;
        let frac_val: i64 = match frac_part {
            "" => 0,
            "0" | "00" => 0,
            s if s.len() == 1 => {
                // x.y → x0 + y（"1.5" 表示 1.50）
                let d: i64 = s.parse().map_err(|_| AdapterError::InvalidArgument {
                    detail: format!("金额小数解析失败：{s}"),
                })?;
                d * 10
            }
            _ => {
                let d: i64 = frac_part.parse().map_err(|_| AdapterError::InvalidArgument {
                    detail: format!("金额小数解析失败：{s}"),
                })?;
                d
            }
        };
        let cents = int_val
            .saturating_mul(100)
            .saturating_add(frac_val);
        Ok(Self(cents))
    }
}

impl Default for MoneyCents {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fmt::Display for MoneyCents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let abs = self.0.unsigned_abs();
        let yuan = abs / 100;
        let cents = abs % 100;
        write!(f, "{}.{:02}", yuan, cents)
    }
}

impl FromStr for MoneyCents {
    type Err = AdapterError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_yuan_str(s)
    }
}

/// 价表条目（来自 `tests/fixtures/sample_price_table.json`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PriceEntry {
    pub item_code: u64,
    pub name: String,
    pub price_cents: i64,
    pub price_version: u32,
    pub effective_from: String,
}

/// 价表快照（一次 JSON 反序列化的整体）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PriceTableSnapshot {
    pub version: String,
    pub currency_unit: String,
    pub items: Vec<PriceEntry>,
}

/// HIS 价格服务契约。
///
/// **沙箱不直连 HIS 价格主表**——所有查价都走 `Arc<dyn PriceService>`。
/// 真实生产实现可能用 HTTP 调 HIS 价表服务，也可能直连 Oracle / PG，
/// 测试场景下用 [`MockPriceService`] 即可。
pub trait PriceService: Send + Sync {
    /// 按 `item_code` + `price_version` 取价（单位：分）。
    ///
    /// # 错误
    ///
    /// - `AdapterError::NotFound`：价表里没有此 `item_code`。
    /// - `AdapterError::VersionMismatch`：条目存在但 `price_version` 与请求版本不一致。
    /// - `AdapterError::ServiceUnavailable`：底层服务不可达。
    /// - `AdapterError::InvalidArgument`：`item_code == 0` 等参数非法。
    fn get_item_price(
        &self,
        item_code: u64,
        price_version: u32,
    ) -> Result<MoneyCents, AdapterError>;

    /// 当前生效价表的版本号。
    ///
    /// 沙箱执行期间若规则要求的 `price_version` 跟当前不一致，
    /// 走 failure policy 回退而非静默采用旧价。
    fn current_price_version(&self) -> u32;
}

// ---- MockPriceService ----

/// 内部共享状态：一次性加载 fixture，`Arc` 共享给所有调用方。
#[derive(Debug)]
struct MockInner {
    by_item_code: std::collections::HashMap<u64, PriceEntry>,
    /// fixture 中"主要版本号"——`effective_from` 不一致时优先以版本号字段为准。
    dominant_version: u32,
}

/// 测试替身：从 JSON 文件加载价表快照，跨规则实例共享同一份 `Arc<MockInner>`。
///
/// 用法：
/// ```
/// use his_pricing_rule_sandbox::adapters::price_service::MockPriceService;
/// use std::path::Path;
/// let svc = MockPriceService::from_fixture(Path::new("tests/fixtures/sample_price_table.json"))
///     .expect("加载 fixture");
/// assert!(svc.get_item_price(1001, 7).is_ok());
/// ```
#[derive(Clone)]
pub struct MockPriceService {
    inner: Arc<MockInner>,
}

impl MockPriceService {
    /// 从文件加载 fixture。fixture 格式见 `tests/fixtures/sample_price_table.json`。
    pub fn from_fixture(path: &std::path::Path) -> Result<Self, AdapterError> {
        let bytes = std::fs::read(path).map_err(|e| AdapterError::ServiceUnavailable {
            resource: "price_table_file",
            detail: format!("读取失败：{e}"),
        })?;
        let snapshot: PriceTableSnapshot =
            serde_json::from_slice(&bytes).map_err(|e| AdapterError::Internal {
                detail: format!("fixture 反序列化失败：{e}"),
            })?;
        Self::from_snapshot(snapshot)
    }

    /// 从内存快照直接构造。便于测试不依赖文件。
    pub fn from_snapshot(snapshot: PriceTableSnapshot) -> Result<Self, AdapterError> {
        if snapshot.items.is_empty() {
            return Err(AdapterError::Internal {
                detail: "fixture 含 0 条记录".into(),
            });
        }
        let mut by_item_code = std::collections::HashMap::new();
        let mut dominant_version: Option<u32> = None;
        let mut max_count = 0usize;
        let mut counts: std::collections::HashMap<u32, usize> =
            std::collections::HashMap::new();
        for entry in snapshot.items.iter() {
            // 同 item_code 出现多次 → 取第一条（与生产 HIS 价表一致：item_code 唯一）
            by_item_code.entry(entry.item_code).or_insert_with(|| entry.clone());
            *counts.entry(entry.price_version).or_insert(0) += 1;
        }
        for (v, c) in counts.iter() {
            if *c > max_count {
                max_count = *c;
                dominant_version = Some(*v);
            }
        }
        let dominant_version = dominant_version.unwrap_or(0);
        Ok(Self {
            inner: Arc::new(MockInner {
                by_item_code,
                dominant_version,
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
}

impl fmt::Debug for MockPriceService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockPriceService")
            .field("entries", &self.inner.by_item_code.len())
            .field("dominant_version", &self.inner.dominant_version)
            .finish()
    }
}

impl PriceService for MockPriceService {
    fn get_item_price(
        &self,
        item_code: u64,
        price_version: u32,
    ) -> Result<MoneyCents, AdapterError> {
        if item_code == 0 {
            return Err(AdapterError::InvalidArgument {
                detail: "item_code=0 不合法".into(),
            });
        }
        let entry = self
            .inner
            .by_item_code
            .get(&item_code)
            .ok_or_else(|| AdapterError::NotFound {
                resource: "price_table",
                key: item_code.to_string(),
            })?;
        if entry.price_version != price_version {
            return Err(AdapterError::VersionMismatch {
                resource: "price_table",
                expected: price_version,
                actual: entry.price_version,
            });
        }
        Ok(MoneyCents(entry.price_cents))
    }

    fn current_price_version(&self) -> u32 {
        self.inner.dominant_version
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot() -> PriceTableSnapshot {
        PriceTableSnapshot {
            version: "2026-Q3".into(),
            currency_unit: "cents".into(),
            items: vec![
                PriceEntry {
                    item_code: 1001,
                    name: "常规门诊诊查费".into(),
                    price_cents: 1500,
                    price_version: 7,
                    effective_from: "2026-07-01".into(),
                },
                PriceEntry {
                    item_code: 2003,
                    name: "生化全套".into(),
                    price_cents: 18000,
                    price_version: 7,
                    effective_from: "2026-07-01".into(),
                },
                PriceEntry {
                    item_code: 3003,
                    name: "心脏彩超".into(),
                    price_cents: 12000,
                    price_version: 6,
                    effective_from: "2025-07-01".into(),
                },
            ],
        }
    }

    // ================= MoneyCents 解析 / 算术 / 序列化 =================

    #[test]
    fn money_cents_parses_yuan_string_with_two_decimals() {
        let m = MoneyCents::from_yuan_str("12.50").unwrap();
        assert_eq!(m.value(), 1250);
        assert_eq!(format!("{m}"), "12.50");
    }

    #[test]
    fn money_cents_parses_yuan_string_with_one_decimal() {
        // "1.5" 视为 1.50（即 150 分）
        let m = MoneyCents::from_yuan_str("1.5").unwrap();
        assert_eq!(m.value(), 150);
    }

    #[test]
    fn money_cents_parses_integer_yuan_string() {
        let m = MoneyCents::from_yuan_str("12").unwrap();
        assert_eq!(m.value(), 1200);
    }

    #[test]
    fn money_cents_rejects_empty_or_garbage() {
        assert!(MoneyCents::from_yuan_str("").is_err());
        assert!(MoneyCents::from_yuan_str("  ").is_err());
        assert!(MoneyCents::from_yuan_str("12.5.6").is_err());
        assert!(MoneyCents::from_yuan_str("abc").is_err());
        assert!(MoneyCents::from_yuan_str("12.ab").is_err());
    }

    #[test]
    fn money_cents_rejects_more_than_two_decimals() {
        // "1.234" 拒绝（医院账务不允许三位小数）
        let err = MoneyCents::from_yuan_str("1.234").unwrap_err();
        assert!(matches!(err, AdapterError::InvalidArgument { .. }));
    }

    #[test]
    fn money_cents_saturating_arithmetic_does_not_wrap() {
        let a = MoneyCents(i64::MAX);
        let b = MoneyCents(1);
        assert_eq!(a.saturating_add(b).value(), i64::MAX);
        let c = MoneyCents(500);
        let d = MoneyCents(2000);
        // 不会下溢成负数；按 0 截断
        assert_eq!(c.saturating_sub(d).value(), 0);
    }

    #[test]
    fn money_cents_display_strips_to_two_decimal_places() {
        assert_eq!(format!("{}", MoneyCents(0)), "0.00");
        assert_eq!(format!("{}", MoneyCents(5)), "0.05");
        assert_eq!(format!("{}", MoneyCents(50)), "0.50");
        assert_eq!(format!("{}", MoneyCents(12345)), "123.45");
    }

    #[test]
    fn money_cents_serde_transparent() {
        let m = MoneyCents(1234);
        let json = serde_json::to_string(&m).unwrap();
        assert_eq!(json, "1234");
        let back: MoneyCents = serde_json::from_str(&json).unwrap();
        assert_eq!(back, m);
    }

    // ================= MockPriceService 行为 =================

    #[test]
    fn mock_returns_expected_price_for_known_item() {
        let svc = MockPriceService::from_snapshot(sample_snapshot()).unwrap();
        let p = svc.get_item_price(1001, 7).unwrap();
        assert_eq!(p.value(), 1500);
    }

    #[test]
    fn mock_returns_not_found_for_unknown_item() {
        let svc = MockPriceService::from_snapshot(sample_snapshot()).unwrap();
        let err = svc.get_item_price(9999, 7).unwrap_err();
        match err {
            AdapterError::NotFound { resource, key } => {
                assert_eq!(resource, "price_table");
                assert_eq!(key, "9999");
            }
            other => panic!("期望 NotFound，实得 {other:?}"),
        }
    }

    #[test]
    fn mock_returns_version_mismatch_when_item_exists_but_version_differs() {
        let svc = MockPriceService::from_snapshot(sample_snapshot()).unwrap();
        // item_code=3003 实际是 price_version=6，请求 7 → VersionMismatch
        let err = svc.get_item_price(3003, 7).unwrap_err();
        match err {
            AdapterError::VersionMismatch {
                resource,
                expected,
                actual,
            } => {
                assert_eq!(resource, "price_table");
                assert_eq!(expected, 7);
                assert_eq!(actual, 6);
            }
            other => panic!("期望 VersionMismatch，实得 {other:?}"),
        }
        // 但请求 version=6 应成功
        let p = svc.get_item_price(3003, 6).unwrap();
        assert_eq!(p.value(), 12000);
    }

    #[test]
    fn mock_rejects_zero_item_code() {
        let svc = MockPriceService::from_snapshot(sample_snapshot()).unwrap();
        let err = svc.get_item_price(0, 7).unwrap_err();
        assert!(matches!(err, AdapterError::InvalidArgument { .. }));
    }

    #[test]
    fn mock_rejects_empty_snapshot() {
        let snap = PriceTableSnapshot {
            version: "empty".into(),
            currency_unit: "cents".into(),
            items: vec![],
        };
        let err = MockPriceService::from_snapshot(snap).unwrap_err();
        assert!(matches!(err, AdapterError::Internal { .. }));
    }

    #[test]
    fn mock_current_price_version_picks_dominant_version() {
        // 2 条 price_version=7 + 1 条 =6 → 主流版本 = 7
        let svc = MockPriceService::from_snapshot(sample_snapshot()).unwrap();
        assert_eq!(svc.current_price_version(), 7);
    }

    #[test]
    fn mock_arc_shared_across_clones() {
        let svc = MockPriceService::from_snapshot(sample_snapshot()).unwrap();
        let svc2 = svc.clone();
        // 两个克隆共享同一份底层数据；改 svc 引用计数不变（只读共享）
        let p1 = svc.get_item_price(1001, 7).unwrap();
        let p2 = svc2.get_item_price(1001, 7).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(svc.len(), svc2.len());
    }

    #[test]
    fn mock_from_fixture_loads_real_sample_price_table() {
        // 真实 fixture：tests/fixtures/sample_price_table.json 含 12 条
        let path = std::path::Path::new("../tests/fixtures/sample_price_table.json");
        // 从项目子目录（`his-pricing-rule-sandbox/`）跑 cargo test 时
        // `tests/fixtures/...` 路径需相对仓库根写一次。
        // 为兼容两种工作目录，先尝试子目录相对路径；
        // 失败再回退到当前目录。
        let svc = if path.exists() {
            MockPriceService::from_fixture(path).expect("fixture load ok")
        } else {
            let alt = std::path::Path::new("tests/fixtures/sample_price_table.json");
            if alt.exists() {
                MockPriceService::from_fixture(alt).expect("fixture load ok")
            } else {
                // 跳过：本环境跑不到 fixture。
                eprintln!("SKIP: tests/fixtures/sample_price_table.json not found");
                return;
            }
        };
        assert!(!svc.is_empty());
        // fixture 中 item_code=2003 是 18000 分
        let p = svc.get_item_price(2003, 7).unwrap();
        assert_eq!(p.value(), 18000);
    }
}