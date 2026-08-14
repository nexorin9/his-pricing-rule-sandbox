//! 运行时配置加载：从 `.env` 与进程环境变量装配 [`Config`]。
//!
//! ## 设计原则
//!
//! - **dotenvy 优先 + 系统环境兜底**：`.env` 文件覆盖默认；进程环境变量兜底。
//!   两者同名时 **dotenv 不覆盖** 已有进程环境变量（dotenvy 默认行为）。
//! - **强类型 + 解析失败即 ConfigError**：bind addr / 时间 / 步数等解析失败
//!   不静默吞掉，启动期直接报错。
//! - **INTERNAL_TOKEN 必填校验**：生产部署要求 token 非占位值 `"changeme"`，
//!   由调用方决定是否在测试场景下走 `Config::for_test()` 跳过该校验。
//!
//! ## 与 `bin/smoke_server.rs` 的关系
//!
//! smoke_server 直接读 `std::env::var(...)` 不走本模块；本模块是 main.rs `serve`
//! 子命令（task 28）的入口装配点，HTTP 启动期一次性 `Config::load_from_env()`。

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use thiserror::Error;

/// 默认绑定地址（与 `.env.example` 对齐）。
pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";
/// 默认 SQLite 路径。
pub const DEFAULT_DB_PATH: &str = "./data/sandbox.db";
/// 默认规则源目录。
pub const DEFAULT_RULE_DIR: &str = "./rules";
/// 默认 helper 超时。
pub const DEFAULT_HELPER_TIMEOUT_MS: u64 = 200;
/// 默认单条规则最大指令数。
pub const DEFAULT_MAX_INSNS: usize = 1_000_000;
/// 默认最大 CALL 递归深度。
pub const DEFAULT_MAX_CALL_DEPTH: u32 = 8;
/// 占位 token，启动期视为未配置。
pub const PLACEHOLDER_TOKEN: &str = "changeme";
/// 默认 `RUST_LOG` 过滤。
pub const DEFAULT_RUST_LOG: &str = "info";

/// 启动期配置错误。
#[derive(Debug, Error)]
pub enum ConfigError {
    /// `BIND_ADDR` 解析失败（含具体值 + 解析阶段错误）。
    #[error("BIND_ADDR 解析失败：{value:?}（{source}）")]
    InvalidBindAddr {
        value: String,
        #[source]
        source: std::net::AddrParseError,
    },

    /// 数值字段解析失败。
    #[error("{field} 解析失败：{value:?}（{source}）")]
    InvalidNumber {
        field: &'static str,
        value: String,
        #[source]
        source: std::num::ParseIntError,
    },

    /// `INTERNAL_TOKEN` 未设置或为占位值 `changeme`。
    #[error("INTERNAL_TOKEN 未配置或为占位值（{value:?}）")]
    TokenNotConfigured { value: String },
}

/// 启动期一次性装配的配置。
///
/// 字段命名与 `.env.example` 完全一致；调用方按需 `.clone()` / `Arc::new(config)` 注入 axum State。
#[derive(Debug, Clone)]
pub struct Config {
    /// HTTP 监听地址（axum `bind`）。
    pub bind_addr: SocketAddr,
    /// SQLite 文件路径（自动创建父目录）。
    pub db_path: PathBuf,
    /// 规则源目录（task 28 暂仅落日志，未读取）。
    pub rule_dir: PathBuf,
    /// helper 单次调度超时（毫秒）。
    pub helper_timeout: Duration,
    /// 单条规则最大指令数。
    pub max_insns: usize,
    /// 最大 CALL 递归深度。
    pub max_call_depth: u32,
    /// 内部鉴权 token（与 `X-Internal-Token` 头比较）。
    pub internal_token: String,
    /// `RUST_LOG` 过滤值。
    pub rust_log: String,
}

impl Config {
    /// 从 `.env` + 进程环境装配 [`Config`]。
    ///
    /// 装配顺序：
    /// 1. `dotenvy::dotenv()` 加载 `.env`（找不到文件不报错）
    /// 2. `Config::from_env()` 读各字段；缺失项用 `DEFAULT_*` 默认值
    /// 3. `validate()` 校验 `INTERNAL_TOKEN` 非占位
    ///
    /// **失败情形**：`BIND_ADDR` 解析失败 / 数值字段解析失败 / token 为 `changeme`。
    pub fn load_from_env() -> Result<Self, ConfigError> {
        // dotenv 不存在不报错（生产部署可纯靠环境变量）
        let _ = dotenvy::dotenv();
        let cfg = Self::from_env()?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// 仅从进程环境装配（dotenvy 已加载或不需要时调用）。
    ///
    /// **不**调用 [`Config::validate`]；调用方负责在拿到 `Config` 后自行校验。
    /// 公开入口 [`Config::load_from_env`] 会自动 `validate()`。
    pub fn from_env() -> Result<Self, ConfigError> {
        let bind_addr = read_string("BIND_ADDR", DEFAULT_BIND_ADDR)
            .parse::<SocketAddr>()
            .map_err(|source| ConfigError::InvalidBindAddr {
                value: std::env::var("BIND_ADDR").unwrap_or_else(|_| DEFAULT_BIND_ADDR.into()),
                source,
            })?;

        let db_path = PathBuf::from(read_string("DB_PATH", DEFAULT_DB_PATH));
        let rule_dir = PathBuf::from(read_string("RULE_DIR", DEFAULT_RULE_DIR));

        let helper_timeout_ms = read_number::<u64>("HELPER_TIMEOUT_MS", DEFAULT_HELPER_TIMEOUT_MS)?;
        let helper_timeout = Duration::from_millis(helper_timeout_ms);

        let max_insns = read_number::<usize>("MAX_INSNS", DEFAULT_MAX_INSNS)?;
        let max_call_depth = read_number::<u32>("MAX_CALL_DEPTH", DEFAULT_MAX_CALL_DEPTH)?;

        let internal_token = read_string("INTERNAL_TOKEN", PLACEHOLDER_TOKEN);
        let rust_log = read_string("RUST_LOG", DEFAULT_RUST_LOG);

        Ok(Self {
            bind_addr,
            db_path,
            rule_dir,
            helper_timeout,
            max_insns,
            max_call_depth,
            internal_token,
            rust_log,
        })
    }

    /// 仅供单元测试 / smoke 场景使用：跳过 `INTERNAL_TOKEN` 占位校验。
    pub fn for_test() -> Result<Self, ConfigError> {
        let mut cfg = Self::from_env()?;
        if cfg.internal_token == PLACEHOLDER_TOKEN {
            cfg.internal_token = "test-internal-token".into();
        }
        // 不调 validate（for_test 必然让 token 非空）
        Ok(cfg)
    }

    /// 校验关键字段。`internal_token == "changeme"` 视为未配置。
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.internal_token.is_empty() || self.internal_token == PLACEHOLDER_TOKEN {
            return Err(ConfigError::TokenNotConfigured {
                value: self.internal_token.clone(),
            });
        }
        Ok(())
    }
}

fn read_string(field: &'static str, default: &str) -> String {
    std::env::var(field).unwrap_or_else(|_| default.to_string())
}

fn read_number<T>(field: &'static str, default: T) -> Result<T, ConfigError>
where
    T: std::str::FromStr<Err = std::num::ParseIntError>,
{
    let raw = match std::env::var(field) {
        Ok(v) => v,
        Err(_) => return Ok(default),
    };
    raw.parse::<T>().map_err(|source| ConfigError::InvalidNumber {
        field,
        value: raw,
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    /// 清空本测试关心的所有环境变量。
    fn clear_env() {
        for v in [
            "BIND_ADDR",
            "DB_PATH",
            "RULE_DIR",
            "HELPER_TIMEOUT_MS",
            "MAX_INSNS",
            "MAX_CALL_DEPTH",
            "INTERNAL_TOKEN",
            "RUST_LOG",
        ] {
            std::env::remove_var(v);
        }
    }

    #[test]
    #[serial]
    fn from_env_defaults_apply_when_no_env_set() {
        clear_env();
        // 默认 token 是占位 → from_env() 返回 OK（不调 validate），
        // validate() 单独调用时报 TokenNotConfigured
        let cfg = Config::from_env().unwrap();
        match cfg.validate() {
            Err(ConfigError::TokenNotConfigured { .. }) => {}
            other => panic!("应报错 TokenNotConfigured，实为 {other:?}"),
        }
        assert_eq!(cfg.bind_addr.to_string(), DEFAULT_BIND_ADDR);
        assert_eq!(cfg.db_path.display().to_string(), DEFAULT_DB_PATH);
        assert_eq!(cfg.helper_timeout, Duration::from_millis(DEFAULT_HELPER_TIMEOUT_MS));
        assert_eq!(cfg.max_insns, DEFAULT_MAX_INSNS);
        assert_eq!(cfg.max_call_depth, DEFAULT_MAX_CALL_DEPTH);
        clear_env();
    }

    #[test]
    #[serial]
    fn load_from_env_rejects_placeholder_token() {
        clear_env();
        let err = Config::load_from_env().unwrap_err();
        match err {
            ConfigError::TokenNotConfigured { .. } => {}
            other => panic!("应报错 TokenNotConfigured，实为 {other:?}"),
        }
        clear_env();
    }

    #[test]
    #[serial]
    fn from_env_reads_overrides() {
        clear_env();
        std::env::set_var("BIND_ADDR", "0.0.0.0:9999");
        std::env::set_var("DB_PATH", "/tmp/test.db");
        std::env::set_var("HELPER_TIMEOUT_MS", "500");
        std::env::set_var("MAX_INSNS", "42");
        std::env::set_var("MAX_CALL_DEPTH", "5");
        std::env::set_var("INTERNAL_TOKEN", "real-token");
        let cfg = Config::from_env().unwrap();
        assert_eq!(cfg.bind_addr.to_string(), "0.0.0.0:9999");
        assert_eq!(cfg.db_path.display().to_string(), "/tmp/test.db");
        assert_eq!(cfg.helper_timeout, Duration::from_millis(500));
        assert_eq!(cfg.max_insns, 42);
        assert_eq!(cfg.max_call_depth, 5);
        assert_eq!(cfg.internal_token, "real-token");
        clear_env();
    }

    #[test]
    #[serial]
    fn invalid_bind_addr_is_rejected() {
        clear_env();
        std::env::set_var("BIND_ADDR", "not-an-addr");
        let err = Config::from_env().unwrap_err();
        match err {
            ConfigError::InvalidBindAddr { value, .. } => {
                assert_eq!(value, "not-an-addr");
            }
            other => panic!("应报错 InvalidBindAddr，实为 {other:?}"),
        }
        clear_env();
    }

    #[test]
    #[serial]
    fn invalid_max_insns_is_rejected() {
        clear_env();
        std::env::set_var("MAX_INSNS", "abc");
        let err = Config::from_env().unwrap_err();
        match err {
            ConfigError::InvalidNumber { field, value, .. } => {
                assert_eq!(field, "MAX_INSNS");
                assert_eq!(value, "abc");
            }
            other => panic!("应报错 InvalidNumber，实为 {other:?}"),
        }
        clear_env();
    }

    #[test]
    fn placeholder_token_is_rejected_by_validate() {
        let cfg = Config {
            bind_addr: DEFAULT_BIND_ADDR.parse().unwrap(),
            db_path: PathBuf::from(DEFAULT_DB_PATH),
            rule_dir: PathBuf::from(DEFAULT_RULE_DIR),
            helper_timeout: Duration::from_millis(DEFAULT_HELPER_TIMEOUT_MS),
            max_insns: DEFAULT_MAX_INSNS,
            max_call_depth: DEFAULT_MAX_CALL_DEPTH,
            internal_token: PLACEHOLDER_TOKEN.into(),
            rust_log: DEFAULT_RUST_LOG.into(),
        };
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::TokenNotConfigured { .. })
        ));
    }

    #[test]
    fn empty_token_is_rejected_by_validate() {
        let mut cfg = Config {
            bind_addr: DEFAULT_BIND_ADDR.parse().unwrap(),
            db_path: PathBuf::from(DEFAULT_DB_PATH),
            rule_dir: PathBuf::from(DEFAULT_RULE_DIR),
            helper_timeout: Duration::from_millis(DEFAULT_HELPER_TIMEOUT_MS),
            max_insns: DEFAULT_MAX_INSNS,
            max_call_depth: DEFAULT_MAX_CALL_DEPTH,
            internal_token: "real".into(),
            rust_log: DEFAULT_RUST_LOG.into(),
        };
        cfg.internal_token.clear();
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::TokenNotConfigured { .. })
        ));
    }

    #[test]
    #[serial]
    fn for_test_substitutes_placeholder_token() {
        clear_env();
        let cfg = Config::for_test().unwrap();
        assert_eq!(cfg.internal_token, "test-internal-token");
        clear_env();
    }

    #[test]
    fn defaults_match_env_example() {
        // 文档纪律：.env.example 与本模块默认值必须一致
        assert_eq!(DEFAULT_BIND_ADDR, "127.0.0.1:8080");
        assert_eq!(DEFAULT_DB_PATH, "./data/sandbox.db");
        assert_eq!(DEFAULT_RULE_DIR, "./rules");
        assert_eq!(DEFAULT_HELPER_TIMEOUT_MS, 200);
        assert_eq!(DEFAULT_MAX_INSNS, 1_000_000);
        assert_eq!(DEFAULT_MAX_CALL_DEPTH, 8);
    }
}