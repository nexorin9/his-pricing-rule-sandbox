//! 业务标识类型：规则 ID、规则版本、请求 ID。
//!
//! - `RuleId` / `RequestId` 包装 `uuid::Uuid`，对外保持字符串形式。
//! - `Version` 包装 `u32`，代表同一规则的版本号（1 起，便于回退到上一版本）。

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// 规则 ID（uuid v4 包装）。物价员 / 财务上报某条规则时使用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RuleId(pub uuid::Uuid);

impl RuleId {
    /// 生成新的规则 ID（uuid v4 随机）。
    pub fn new() -> Self {
        Self(uuid::Uuid::new_v4())
    }

    /// 取内部 uuid 值。
    pub fn as_uuid(&self) -> uuid::Uuid {
        self.0
    }
}

impl Default for RuleId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for RuleId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(uuid::Uuid::from_str(s)?))
    }
}

/// 请求 ID（uuid v4 包装）。同一 request_id 重试应命中幂等缓存。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId(pub uuid::Uuid);

impl RequestId {
    pub fn new() -> Self {
        Self(uuid::Uuid::new_v4())
    }

    pub fn as_uuid(&self) -> uuid::Uuid {
        self.0
    }
}

impl Default for RequestId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for RequestId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(uuid::Uuid::from_str(s)?))
    }
}

/// 规则版本号（u32 包装，自 1 起）。回退路径通过 `latest_published_before` 实现。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Version(pub u32);

impl Version {
    /// 初始版本号。
    pub const INITIAL: Self = Self(1);

    pub fn value(self) -> u32 {
        self.0
    }

    /// 下一个版本号（不饱和；调用方应保证不溢出）。
    pub fn next(self) -> Self {
        Self(self.0 + 1)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for Version {
    type Err = std::num::ParseIntError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let n: u32 = s.parse()?;
        Ok(Self(n))
    }
}

impl From<u32> for Version {
    fn from(v: u32) -> Self {
        Self(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_id_roundtrip() {
        let id = RuleId::new();
        let s = id.to_string();
        let parsed: RuleId = s.parse().unwrap();
        assert_eq!(id, parsed);
    }

    #[test]
    fn request_id_roundtrip() {
        let id = RequestId::new();
        let s = id.to_string();
        let parsed: RequestId = s.parse().unwrap();
        assert_eq!(id, parsed);
    }

    #[test]
    fn version_init_and_next() {
        let v = Version::INITIAL;
        assert_eq!(v.value(), 1);
        assert_eq!(v.next().value(), 2);
        let parsed: Version = "7".parse().unwrap();
        assert_eq!(parsed, Version(7));
    }

    #[test]
    fn ids_serde_transparent() {
        let id = RuleId::new();
        let json = serde_json::to_string(&id).unwrap();
        // transparent: 直接就是字符串
        assert_eq!(json, format!("\"{}\"", id));
    }
}
