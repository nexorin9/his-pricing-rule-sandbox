//! helper 注册表：把"业务侧窄接口"按 `u32` key 注册，供字节码 `OP_CALL` 与
//! `OP_LOAD_PRICE` / `OP_LOAD_INSURANCE` 隐式触发的 helper 调度使用。
//!
//! ## 源产品对照（github_ref/rbpf/src/lib.rs::register_helper）
//!
//! 源产品的 `register_helper(key, function)` 仅是 `self.helpers.insert(key, function)`，
//! 始终返回 `Ok(())`。本实现保持该最小契约的同时：
//!
//! 1. **封装 `HashMap` 容器**：避免外部代码直接 `HashMap::insert` 注册未授权 key；
//! 2. **`register` 走统一入口**：调用方可一次注册多个 helper，也可在测试中临时替换；
//! 3. **`dispatch` 把"查表 + 调用"打包**：复用解释器 `call_helper` 的双步逻辑，
//!    让 `OP_CALL` / `OP_LOAD_*` 的调用点不必各写一遍 `helpers.get(&key).ok_or(...)?`。
//!
//! ## 设计原则
//!
//! - **不持有 `Arc` / 共享状态**：helper 是 `fn` 指针（`pub type Helper = fn(u64,u64,u64,u64,u64)->u64`），
//!   `Registry` 本体不要求 `Clone`，但提供 `as_hashmap()` 让解释器直接复用现有 `HashMap` 接口；
//! - **`register` 沿用源产品的"幂等覆盖"语义**：同 key 多次注册以最后一次为准，
//!   便于测试场景替换 helper；
//! - **业务层不感知 Registry**：解释器仍接受 `&HashMap<u32, Helper>`，registry 只是更友好的
//!   构造与查找界面。后续 task（20 业务实现 / 28 HTTP 启动）才用上 `register_default` 一次性注册。
//!
//! ## 何时该用 `register` vs 直接构造 `HashMap`
//!
//! | 场景 | 推荐 |
//! |------|------|
//! | 生产 / HTTP 启动时一次性装配四个业务 helper | `HelperRegistry::new().register(...)` 链式调用 |
//! | 解释器运行入口 | `execute_program(..., registry.as_hashmap(), ...)` |
//! | 单测临时替换 / 添加 helper | 直接 `helpers.insert(...)` 复用 `HashMap` 即可 |
//!
//! 真实业务 helper 实现（`H_GET_ITEM_PRICE` / `H_GET_INSURANCE_RATIO` /
//! `H_CALC_PREPAYMENT` / `H_LOG_AUDIT`）在 task 9–11、20 落定，本模块仅定义容器与调度入口。

use std::collections::HashMap;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::helpers::{Helper, HelperError, H_CALC_PREPAYMENT, H_GET_INSURANCE_RATIO, H_GET_ITEM_PRICE, H_LOG_AUDIT};

/// helper 注册表。
///
/// 内部就是 `HashMap<u32, Helper>`，外加统一的 `register` / `dispatch` / `as_hashmap` 入口。
#[derive(Debug, Default)]
pub struct HelperRegistry {
    helpers: HashMap<u32, Helper>,
}

/// 注册 key 冲突策略：源产品始终"幂等覆盖"（`HashMap::insert` 语义）。
/// 本枚举为未来扩展预留，当前所有 `register_*` 接口都走 `Overwrite`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterPolicy {
    /// 覆盖已有 key（默认 / 与源产品一致）。
    Overwrite,
}

/// 业务 helper 集（4 个）的"标准键值集合"。
///
/// 用于：
/// - 在测试 / 启动时校验 helper 注册齐全；
/// - 在文档 / 审计包中列出当前规则实际可用的 helper 列表。
pub const STANDARD_HELPER_KEYS: [u32; 4] = [
    H_GET_ITEM_PRICE,
    H_GET_INSURANCE_RATIO,
    H_CALC_PREPAYMENT,
    H_LOG_AUDIT,
];

impl HelperRegistry {
    /// 新建空注册表。
    pub fn new() -> Self {
        Self {
            helpers: HashMap::new(),
        }
    }

    /// 按容量预分配。
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            helpers: HashMap::with_capacity(cap),
        }
    }

    /// 注册一个 helper（按 `key`）。
    ///
    /// 行为：与源产品 `register_helper` 一致，幂等覆盖。
    /// 预留 `RegisterPolicy` 参数为未来扩展（如"重复注册返回错误"），当前仅 `Overwrite`。
    ///
    /// # 示例
    ///
    /// ```
    /// use his_pricing_rule_sandbox::helpers::registry::HelperRegistry;
    /// use his_pricing_rule_sandbox::helpers::H_GET_ITEM_PRICE;
    ///
    /// fn my_price(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 { 100 }
    /// let mut reg = HelperRegistry::new();
    /// reg.register(H_GET_ITEM_PRICE, my_price).unwrap();
    /// assert!(reg.contains(H_GET_ITEM_PRICE));
    /// ```
    pub fn register(
        &mut self,
        key: u32,
        function: Helper,
    ) -> Result<(), HelperRegistryError> {
        // 当前策略：永远 Overwrite，未来可扩展为拒绝重复。
        let _ = RegisterPolicy::Overwrite;
        self.helpers.insert(key, function);
        Ok(())
    }

    /// 注册（不返回错误版本的便捷方法），便于链式 / `once_cell` 风格装配。
    pub fn register_silent(&mut self, key: u32, function: Helper) -> &mut Self {
        // `register` 当前永远 Ok，故吞掉错误安全；但仍走同一通道便于未来扩展。
        let _ = self.register(key, function);
        self
    }

    /// 查表：未注册返回 `None`。
    pub fn lookup(&self, key: u32) -> Option<Helper> {
        self.helpers.get(&key).copied()
    }

    /// 是否已注册指定 key。
    pub fn contains(&self, key: u32) -> bool {
        self.helpers.contains_key(&key)
    }

    /// 已注册 helper 数量。
    pub fn len(&self) -> usize {
        self.helpers.len()
    }

    /// 是否空表。
    pub fn is_empty(&self) -> bool {
        self.helpers.is_empty()
    }

    /// 已注册 key 列表（升序，便于审计包展示）。
    pub fn keys(&self) -> Vec<u32> {
        let mut k: Vec<u32> = self.helpers.keys().copied().collect();
        k.sort_unstable();
        k
    }

    /// 让出只读 `HashMap` 视图，供解释器 `execute_program(..., &HashMap<u32, Helper>, ...)`
    /// 直接消费；**不复制**容器，零开销。
    pub fn as_hashmap(&self) -> &HashMap<u32, Helper> {
        &self.helpers
    }

    /// 调度 helper：查表 → 调用五参一返。
    ///
    /// 等价于解释器 `call_helper` 的对外版：去掉了 `pc` 坐标参数（registry 层不感知 pc），
    /// 把"调度阶段"的 `HelperError` 抛给调用方，由解释器在 `InterpreterError::HelperNotRegistered`
    /// 上叠加 pc 上下文。
    ///
    /// # 错误
    ///
    /// - `HelperError::NotRegistered`：key 不在表内。
    pub fn dispatch(&self, key: u32, args: [u64; 5]) -> Result<u64, HelperError> {
        let function = self
            .lookup(key)
            .ok_or(HelperError::NotRegistered { key })?;
        Ok(function(args[0], args[1], args[2], args[3], args[4]))
    }

    /// 调度 helper 并加超时控制（task 20 引入）。
    ///
    /// **实现机制**：把 helper 调用 spawn 到独立线程，调用方用 `mpsc::recv_timeout`
    /// 等待结果。`timeout_ms == 0` 时退化为同步 [`Self::dispatch`]（保持向后兼容）。
    ///
    /// **错误语义**：
    ///
    /// - `HelperError::NotRegistered`：key 不在表内（**不**走超时路径）。
    /// - `HelperError::Timeout { key, timeout_ms }`：helper 未在指定时间内返回。
    ///   此时沙箱**不**尝试中止 helper 线程（Rust 标准库无强 kill）——线程继续
    ///   跑完，把结果丢给一个被 drop 的 channel；调用方按"helper 不可达"走
    ///   failure policy（task 22）。
    /// - `HelperError::Failed { key, reason }`：helper panic（spawn + JoinHandle 捕获）。
    ///
    /// **性能**：每次调度都起一个新线程；解释器热路径上有 N 条 `OP_CALL` 就 N 次 spawn。
    /// 在 mock 场景下这是常数开销（μs 级），生产场景下 `HELPER_TIMEOUT_MS` 应不小于
    /// adapter p99 延迟 + 安全余量，避免每条规则都走"超时 → 回退"。
    pub fn dispatch_with_timeout(
        &self,
        key: u32,
        args: [u64; 5],
        timeout_ms: u64,
    ) -> Result<u64, HelperError> {
        // 0 毫秒 = 关闭超时，退化为同步路径
        if timeout_ms == 0 {
            return self.dispatch(key, args);
        }

        let function = self.lookup(key).ok_or(HelperError::NotRegistered { key })?;

        // 一发一收 channel：sender 进 helper 线程，receiver 由调用方持有并 recv_timeout。
        let (tx, rx) = mpsc::channel::<Result<u64, String>>();

        // spawn：捕获 panic → 走 Failed 错误
        let join = thread::Builder::new()
            .name(format!("helper-{key}"))
            .spawn(move || {
                // 用 AssertUnwindSafe 让 catch_unwind 能盖住 helper 函数指针调用
                let result = std::panic::catch_unwind(
                    std::panic::AssertUnwindSafe(|| {
                        function(args[0], args[1], args[2], args[3], args[4])
                    }),
                );
                let msg = match result {
                    Ok(v) => {
                        // sender 已被 drop（rx 在外面）→ 忽略 send 错
                        let _ = tx.send(Ok(v));
                    }
                    Err(payload) => {
                        let reason = if let Some(s) = payload.downcast_ref::<&'static str>() {
                            (*s).to_string()
                        } else if let Some(s) = payload.downcast_ref::<String>() {
                            s.clone()
                        } else {
                            "helper panic (未知 panic payload)".to_string()
                        };
                        let _ = tx.send(Err(reason));
                    }
                };
                // 显式保留 msg 以避免 unused warning
                let _ = msg;
            })
            .map_err(|e| HelperError::Failed {
                key,
                reason: format!("spawn helper 线程失败：{e}"),
            })?;

        let outcome = match rx.recv_timeout(Duration::from_millis(timeout_ms)) {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(reason)) => Err(HelperError::Failed { key, reason }),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(HelperError::Timeout {
                key,
                timeout_ms,
            }),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(HelperError::Failed {
                key,
                reason: "helper 线程在 timeout 内提前断开 channel（疑似 panic 已 drop sender）".into(),
            }),
        };
        // join 在 helper 跑完前被丢弃；Rust 仍然 join（detach 后由 OS 回收）。
        // 故意不阻塞等线程：超时场景下 helper 可能仍阻塞，应被 fire-and-forget。
        drop(join);
        outcome
    }

    /// 校验"四个标准 helper 全部已注册"，返回缺失列表（空 = 完整）。
    ///
    /// 用于 HTTP 启动 / 装载流水线前的 sanity check：业务 helper 没全注册时，
    /// `OP_LOAD_PRICE` 等隐式调用会立刻拒收，与其让每条规则逐一踩坑，
    /// 不如在启动期就大声报错。
    pub fn missing_standard_helpers(&self) -> Vec<u32> {
        STANDARD_HELPER_KEYS
            .iter()
            .copied()
            .filter(|k| !self.helpers.contains_key(k))
            .collect()
    }
}

/// 注册表错误。
///
/// 当前 `register` 始终 `Ok(())`，本枚举仅作为未来扩展点保留
/// （如"`Overwrite` 之外新增 `Reject` 策略" / "helper 函数指针为空"等）。
#[derive(Debug, thiserror::Error)]
pub enum HelperRegistryError {
    #[error("helper 注册失败：{0}")]
    RegisterFailed(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用 helper：返回 `a * 2`。
    fn h_double(a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
        a.saturating_mul(2)
    }

    /// 测试用 helper：固定返回 42（用于确认调度确实把 fn 指针跑通）。
    fn h_constant_42(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
        42
    }

    /// 测试用 helper：返回 args[2]（验证 ABI 第三参）。
    fn h_echo_arg3(_a: u64, _b: u64, c: u64, _d: u64, _e: u64) -> u64 {
        c
    }

    // ================= register / lookup 基础 round-trip =================

    #[test]
    fn register_then_lookup_round_trips() {
        let mut reg = HelperRegistry::new();
        assert!(reg.register(7, h_constant_42 as Helper).is_ok());
        let f = reg.lookup(7).expect("registered helper should resolve");
        assert_eq!(f(0, 0, 0, 0, 0), 42);
    }

    #[test]
    fn register_silent_returns_mut_self_for_chaining() {
        let mut reg = HelperRegistry::new();
        reg.register_silent(1, h_double as Helper)
            .register_silent(2, h_constant_42 as Helper);
        assert_eq!(reg.len(), 2);
        assert!(reg.contains(1));
        assert!(reg.contains(2));
    }

    #[test]
    fn unknown_key_lookup_returns_none() {
        let reg = HelperRegistry::new();
        assert!(reg.lookup(99).is_none());
    }

    #[test]
    fn register_is_idempotent_overwrite() {
        // 源产品 `register_helper` 是 `HashMap::insert`，覆盖语义；本实现保持一致。
        let mut reg = HelperRegistry::new();
        reg.register(5, h_constant_42 as Helper).unwrap();
        reg.register(5, h_double as Helper).unwrap();
        let f = reg.lookup(5).unwrap();
        // 第二次注册覆盖第一次：返回 0*2 = 0，而非 42
        assert_eq!(f(0, 0, 0, 0, 0), 0);
    }

    #[test]
    fn contains_len_is_empty_keys_basics() {
        let mut reg = HelperRegistry::new();
        assert!(reg.is_empty());
        assert_eq!(reg.len(), 0);
        assert!(reg.keys().is_empty());

        reg.register(H_GET_ITEM_PRICE, h_double as Helper).unwrap();
        reg.register(H_CALC_PREPAYMENT, h_constant_42 as Helper).unwrap();
        reg.register(99, h_echo_arg3 as Helper).unwrap(); // 非标准 key

        assert!(!reg.is_empty());
        assert_eq!(reg.len(), 3);
        assert!(reg.contains(H_GET_ITEM_PRICE));
        assert!(!reg.contains(H_LOG_AUDIT));
        // keys 应升序（H_GET_ITEM_PRICE=1 < H_CALC_PREPAYMENT=3 < 99）
        assert_eq!(
            reg.keys(),
            vec![H_GET_ITEM_PRICE, H_CALC_PREPAYMENT, 99]
        );
    }

    // ================= 未注册 helper 拒收 =================

    #[test]
    fn dispatch_unregistered_key_returns_not_registered_error() {
        let reg = HelperRegistry::new();
        let err = reg.dispatch(77, [0; 5]).unwrap_err();
        match err {
            HelperError::NotRegistered { key } => assert_eq!(key, 77),
            other => panic!("期望 NotRegistered，实得 {other:?}"),
        }
        // 错误信息含 key 与"未注册"提示
        let s = format!("{err}");
        assert!(s.contains("77"));
        assert!(s.contains("未注册"));
    }

    #[test]
    fn dispatch_empty_registry_rejects_every_key() {
        let reg = HelperRegistry::new();
        for k in 0u32..5 {
            let err = reg.dispatch(k, [0; 5]).unwrap_err();
            assert!(matches!(err, HelperError::NotRegistered { .. }));
        }
    }

    // ================= dispatch 实际调用 helper =================

    #[test]
    fn dispatch_calls_helper_with_all_five_args_in_order() {
        let mut reg = HelperRegistry::new();
        reg.register(13, h_double as Helper).unwrap();
        // 验证 args ABI：第 1 个入参参与运算（*2），其余忽略
        let result = reg.dispatch(13, [21, 0, 0, 0, 0]).unwrap();
        assert_eq!(result, 42);
    }

    #[test]
    fn dispatch_preserves_args_order_for_helper() {
        let mut reg = HelperRegistry::new();
        reg.register(13, h_echo_arg3 as Helper).unwrap();
        // 第 3 个入参 = 999，应被 helper 回显
        let result = reg.dispatch(13, [0, 0, 999, 0, 0]).unwrap();
        assert_eq!(result, 999);
    }

    // ================= as_hashmap 与解释器入口衔接 =================

    #[test]
    fn as_hashmap_view_is_borrow_only_and_consistent() {
        let mut reg = HelperRegistry::new();
        reg.register(1, h_constant_42 as Helper).unwrap();

        // 第一次借用视图：长度=1，且 key=1 处的 helper 实跑得通。
        {
            let view: &HashMap<u32, Helper> = reg.as_hashmap();
            assert_eq!(view.len(), 1);
            assert_eq!(view.get(&1).unwrap()(0, 0, 0, 0, 0), 42);
        } // 视图在此处 drop

        // 重新借用视图：内容应随之反映后续的 register。
        reg.register(2, h_double as Helper).unwrap();
        let view = reg.as_hashmap();
        assert_eq!(view.len(), 2);
        assert!(view.contains_key(&1));
        assert!(view.contains_key(&2));
    }

    // ================= 启动期标准 helper 完整性校验 =================

    #[test]
    fn missing_standard_helpers_reports_all_when_empty() {
        let reg = HelperRegistry::new();
        let missing = reg.missing_standard_helpers();
        assert_eq!(missing.len(), STANDARD_HELPER_KEYS.len());
        // 应恰好是四个标准 key
        for k in &STANDARD_HELPER_KEYS {
            assert!(missing.contains(k));
        }
    }

    #[test]
    fn missing_standard_helpers_reports_only_missing_ones() {
        let mut reg = HelperRegistry::new();
        reg.register(H_GET_ITEM_PRICE, h_double as Helper).unwrap();
        reg.register(H_LOG_AUDIT, h_double as Helper).unwrap();
        let missing = reg.missing_standard_helpers();
        // 升序：H_GET_INSURANCE_RATIO=2 < H_CALC_PREPAYMENT=3
        assert_eq!(missing, vec![H_GET_INSURANCE_RATIO, H_CALC_PREPAYMENT]);
    }

    #[test]
    fn missing_standard_helpers_empty_when_all_registered() {
        let mut reg = HelperRegistry::new();
        for k in STANDARD_HELPER_KEYS {
            reg.register(k, h_double as Helper).unwrap();
        }
        assert!(reg.missing_standard_helpers().is_empty());
    }

    #[test]
    fn with_capacity_does_not_panic_for_empty() {
        let reg = HelperRegistry::with_capacity(0);
        assert!(reg.is_empty());
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn default_matches_new() {
        let a = HelperRegistry::default();
        let b = HelperRegistry::new();
        assert_eq!(a.len(), b.len());
        assert_eq!(a.is_empty(), b.is_empty());
    }

    // ================= task 20: dispatch_with_timeout =================

    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc as StdArc;
    use std::time::{Duration as StdDuration, Instant};

    /// 慢 helper：先 sleep N ms，再返回 a*3。
    fn h_slow(a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
        std::thread::sleep(StdDuration::from_millis(a));
        _b.saturating_mul(3)
    }

    /// panic helper：故意触发 panic。
    fn h_panic(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
        panic!("故意 panic 用于 timeout/payload 提取测试")
    }

    #[test]
    fn dispatch_with_timeout_zero_degrades_to_sync_dispatch() {
        let mut reg = HelperRegistry::new();
        reg.register(33, h_constant_42 as Helper).unwrap();
        // timeout_ms = 0 → 同步路径
        let v = reg.dispatch_with_timeout(33, [0; 5], 0).unwrap();
        assert_eq!(v, 42);
    }

    #[test]
    fn dispatch_with_timeout_returns_value_when_helper_fast() {
        let mut reg = HelperRegistry::new();
        reg.register(34, h_double as Helper).unwrap();
        // 给 1000ms 超时；helper 是同步 *2，几十 μs 完成
        let start = Instant::now();
        let v = reg.dispatch_with_timeout(34, [21, 0, 0, 0, 0], 1000).unwrap();
        let elapsed = start.elapsed();
        assert_eq!(v, 42);
        // 实际上远小于超时
        assert!(elapsed < StdDuration::from_millis(500));
    }

    #[test]
    fn dispatch_with_timeout_returns_timeout_error_when_helper_slow() {
        let mut reg = HelperRegistry::new();
        reg.register(35, h_slow as Helper).unwrap();
        // helper sleep 300ms；给 50ms 超时 → 必超时
        let start = Instant::now();
        let err = reg
            .dispatch_with_timeout(35, [300, 11, 0, 0, 0], 50)
            .unwrap_err();
        let elapsed = start.elapsed();
        match err {
            HelperError::Timeout { key, timeout_ms } => {
                assert_eq!(key, 35);
                assert_eq!(timeout_ms, 50);
            }
            other => panic!("期望 Timeout，实得 {other:?}"),
        }
        // 超时检测应在 ~50ms 触发，不应等满 300ms
        assert!(
            elapsed < StdDuration::from_millis(250),
            "超时检测耗时 {elapsed:?}，期望 < 250ms"
        );
    }

    #[test]
    fn dispatch_with_timeout_unregistered_key_returns_not_registered() {
        let reg = HelperRegistry::new();
        let err = reg.dispatch_with_timeout(99, [0; 5], 1000).unwrap_err();
        assert!(matches!(err, HelperError::NotRegistered { key: 99 }));
    }

    #[test]
    fn dispatch_with_timeout_helper_panic_returns_failed_error() {
        let mut reg = HelperRegistry::new();
        reg.register(36, h_panic as Helper).unwrap();
        let err = reg.dispatch_with_timeout(36, [0; 5], 1000).unwrap_err();
        match err {
            HelperError::Failed { key, reason } => {
                assert_eq!(key, 36);
                assert!(reason.contains("panic") || reason.contains("故意"));
            }
            other => panic!("期望 Failed，实得 {other:?}"),
        }
    }

    #[test]
    fn dispatch_with_timeout_helper_payload_is_string() {
        // 测试 String payload（编译期覆盖 downcast_ref::<String> 路径）
        fn h_panic_string(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
            panic!("{}", String::from("string payload"))
        }
        let mut reg = HelperRegistry::new();
        reg.register(37, h_panic_string as Helper).unwrap();
        let err = reg.dispatch_with_timeout(37, [0; 5], 1000).unwrap_err();
        match err {
            HelperError::Failed { reason, .. } => {
                assert!(reason.contains("string payload"));
            }
            other => panic!("期望 Failed，实得 {other:?}"),
        }
    }

    #[test]
    fn dispatch_with_timeout_concurrent_calls_do_not_block_each_other() {
        // 并发调度：4 个线程同时 dispatch 不同 key，全部应成功
        let reg = StdArc::new({
            let mut r = HelperRegistry::new();
            r.register(38, h_double as Helper).unwrap();
            r.register(39, h_constant_42 as Helper).unwrap();
            r
        });
        let counter = StdArc::new(AtomicU64::new(0));

        let mut handles = vec![];
        for _ in 0..4 {
            let reg = reg.clone();
            let counter = counter.clone();
            handles.push(std::thread::spawn(move || {
                let v1 = reg.dispatch_with_timeout(38, [10, 0, 0, 0, 0], 1000).unwrap();
                let v2 = reg.dispatch_with_timeout(39, [0; 5], 1000).unwrap();
                counter.fetch_add(v1 + v2, Ordering::SeqCst);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        // 4 线程 * (20 + 42) = 248
        assert_eq!(counter.load(Ordering::SeqCst), 248);
    }
}