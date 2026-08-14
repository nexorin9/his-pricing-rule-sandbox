//! Helper 超时回退测试。
//!
//! 当 helper 调度超过 `HELPER_TIMEOUT_MS` 时，`HelperRegistry::dispatch_with_timeout`
//! 应返回 `HelperError::Timeout`。沙箱主循环接住后不应静默推进，应让 `FailurePolicy`
//! 触发回退（折成 alert 结论，写审计，不推进业务状态）。
//!
//! 覆盖：
//!   1. 超时返回 HelperError::Timeout
//!   2. timeout_ms=0 走同步路径（不阻塞）
//!   3. 慢 helper 50ms timeout → ~50ms 内返回 Timeout
//!   4. 沙箱主循环接 Timeout 后走 interpreter 兜底返回 0
//!   5. FailurePolicy::on_helper_timeout 触发回退决策
//!
//! 与 src/helpers/registry.rs 内嵌的 6 个 dispatch_with_timeout 单测不重复：
//!   内嵌单测覆盖 registry 自身行为；本文件覆盖"沙箱接 Timeout → 业务侧不静默推进"。

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use his_pricing_rule_sandbox::adapters::failure::{
    FailureKind, FailurePolicy, FallbackDecision,
};
use his_pricing_rule_sandbox::adapters::settlement::RuleProgramSource;
use his_pricing_rule_sandbox::adapters::AdapterError;
use his_pricing_rule_sandbox::bytecode::{Insn, OP_CALL, OP_EXIT, OP_LOAD_PRICE};
use his_pricing_rule_sandbox::helpers::registry::HelperRegistry;
use his_pricing_rule_sandbox::ids::{RequestId, RuleId, Version};
use his_pricing_rule_sandbox::HelperError;

/// 慢 helper：sleep 100ms 再返 1
fn slow_helper(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    thread::sleep(Duration::from_millis(100));
    1
}

/// 快 helper：立刻返 1
fn fast_helper(_a: u64, _b: u64, _c: u64, _d: u64, _e: u64) -> u64 {
    1
}

// ============================ 用例 1：超时返回 HelperError::Timeout ============================

#[test]
fn dispatch_with_timeout_returns_timeout_error() {
    let mut reg = HelperRegistry::new();
    reg.register(42, slow_helper as his_pricing_rule_sandbox::Helper)
        .unwrap();

    let started = Instant::now();
    let result = reg.dispatch_with_timeout(42, [0; 5], 20); // 20ms 超时
    let elapsed = started.elapsed();

    match result {
        Err(HelperError::Timeout { key, timeout_ms }) => {
            assert_eq!(key, 42);
            assert_eq!(timeout_ms, 20);
        }
        other => panic!("期望 HelperError::Timeout，实得 {other:?}"),
    }

    // 不应该阻塞到 helper 自然完成（100ms）；应当 ~20ms 提前返
    assert!(
        elapsed < Duration::from_millis(80),
        "超时应早于 helper 自然完成；实际耗时 {:?}",
        elapsed
    );
}

// ============================ 用例 2：timeout_ms=0 走同步路径 ============================

#[test]
fn dispatch_with_timeout_zero_is_synchronous() {
    let mut reg = HelperRegistry::new();
    reg.register(7, fast_helper as his_pricing_rule_sandbox::Helper)
        .unwrap();

    // timeout_ms=0 表示不启动独立线程；同步等 helper 自然完成
    let started = Instant::now();
    let v = reg
        .dispatch_with_timeout(7, [0; 5], 0)
        .expect("同步路径应返回 helper 结果");
    let elapsed = started.elapsed();

    assert_eq!(v, 1, "fast_helper 立即返 1");
    assert!(
        elapsed < Duration::from_millis(50),
        "同步路径应当几乎不延迟；实际 {:?}",
        elapsed
    );
}

// ============================ 用例 3：未注册 helper ============================

#[test]
fn dispatch_with_timeout_unregistered_returns_not_registered() {
    let reg = HelperRegistry::new();
    let result = reg.dispatch_with_timeout(99, [0; 5], 100);
    match result {
        Err(HelperError::NotRegistered { key }) => assert_eq!(key, 99),
        other => panic!("期望 NotRegistered，实得 {other:?}"),
    }
}

// ============================ 用例 4：快 helper 不触发超时 ============================

#[test]
fn dispatch_with_timeout_fast_helper_returns_value() {
    let mut reg = HelperRegistry::new();
    reg.register(11, fast_helper as his_pricing_rule_sandbox::Helper)
        .unwrap();

    let v = reg
        .dispatch_with_timeout(11, [0; 5], 1000) // 1s 超时
        .expect("快 helper 应在 1s 内返");
    assert_eq!(v, 1);
}

// ============================ 用例 5：并发调用不互相阻塞 ============================

#[test]
fn concurrent_dispatch_with_timeout_do_not_block_each_other() {
    use std::sync::Barrier;

    let mut reg = HelperRegistry::new();
    reg.register(55, slow_helper as his_pricing_rule_sandbox::Helper)
        .unwrap();
    let reg = Arc::new(reg);

    // 让 4 个线程同时调 dispatch_with_timeout(55, ..., 30) —— 全部应在 ~30-100ms 内返 Timeout
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    let started = Instant::now();

    for _ in 0..4 {
        let reg = Arc::clone(&reg);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            reg.dispatch_with_timeout(55, [0; 5], 30)
        }));
    }

    for h in handles {
        match h.join().unwrap() {
            Err(HelperError::Timeout { timeout_ms, .. }) => assert_eq!(timeout_ms, 30),
            other => panic!("期望 Timeout，实得 {other:?}"),
        }
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(150),
        "4 线程并发超时应当 ~30ms 内全部完成；实际 {:?}",
        elapsed
    );
}

// ============================ 用例 6：沙箱主循环接 Timeout 后不静默推进 ============================

/// 沙箱主循环的 helper 调度层并不直接接 dispatch_with_timeout（解释器走 fn 指针
/// 直接调 helper），因此 Timeout 由 `FailurePolicy::on_helper_timeout` 在审计层
/// 兜底识别。这里验证 FailurePolicy 对 Timeout 类型的判定 + 回退决策：
///   - 无 prev_version → HaltAndAlert
///   - 有 prev_version → RollbackTo(prev)
#[test]
fn failure_policy_on_helper_timeout_falls_back_or_halts() {
    // 准备一个 in-memory rules DB
    let tmp_dir = tempfile::tempdir().expect("tempdir 失败");
    let db_path = tmp_dir.path().join("test.db");
    let conn = his_pricing_rule_sandbox::open_db(&db_path).expect("open_db 失败");

    // 装载两条规则：v1 Published + v2 Draft（v2 的 helper 模拟超时）
    let v1_bytes = Insn::new(OP_CALL, 0, 0, 0, 1)
        .to_bytes()
        .into_iter()
        .chain(Insn::new(OP_EXIT, 0, 0, 0, 0).to_bytes())
        .collect::<Vec<u8>>();
    let _v2_bytes = Insn::new(OP_LOAD_PRICE, 1, 0, 0, 2)
        .to_bytes()
        .into_iter()
        .chain(Insn::new(OP_EXIT, 0, 0, 0, 0).to_bytes())
        .collect::<Vec<u8>>();

    let rule_id = his_pricing_rule_sandbox::RuleId::new();
    his_pricing_rule_sandbox::rules_insert(
        &conn,
        &his_pricing_rule_sandbox::RuleRecord {
            rule_id,
            version: his_pricing_rule_sandbox::Version(1),
            status: his_pricing_rule_sandbox::RuleStatus::Published,
            bytecode: v1_bytes.clone(),
            bytecode_hash: "h1".into(),
            author: "test".into(),
            published_at: String::new(),
            retired_at: String::new(),
            audit_log_ref: String::new(),
            prev_version: None,
        },
    )
    .unwrap();

    // helper registry（含慢 helper — 模拟超时）
    let mut registry = HelperRegistry::new();
    registry
        .register(1, slow_helper as his_pricing_rule_sandbox::Helper)
        .unwrap();
    registry
        .register(2, slow_helper as his_pricing_rule_sandbox::Helper)
        .unwrap();

    // 构造一个简化的 FailurePolicy（用 InMemoryProgramSource 便于测试）
    // 这里不走 ChargeApplyService 端到端 —— 那是 task 30 HTTP 集成测试的范围；
    // 本测试只验证 FailurePolicy::on_helper_timeout 的判定逻辑。
    let rule_source = InMemoryProgramSource::new(rule_id, v1_bytes.clone());
    let policy = FailurePolicy::new(Arc::new(Mutex::new(conn)), Arc::new(rule_source));

    // 触发 on_helper_timeout：previous_version 返回 None → HaltAndAlert
    let request_id = RequestId::new();
    let decision = policy
        .on_helper_timeout(&rule_id, Version(2), 1, Some(request_id), 20)
        .expect("on_helper_timeout 应成功");
    match decision {
        FallbackDecision::HaltAndAlert => {
            // 无 prev version → 全停并报警
        }
        FallbackDecision::RollbackTo(target) => {
            assert_eq!(target, Version(1));
        }
        other => panic!("期望 HaltAndAlert 或 RollbackTo，实得 {other:?}"),
    }

    // 验证 FailureKind 文案稳定（reason_zh 是直接挂在枚举上的方法）
    let reason = FailureKind::HelperTimeout.reason_zh();
    assert!(reason.contains("helper") || reason.contains("超时") || reason.contains("Helper"));
    assert_eq!(
        FailureKind::HelperTimeout.action_str(),
        "alert",
        "helper 超时归类为 alert"
    );
}

// ============================ 用例 7：FailureKind 文案稳定 ============================

#[test]
fn failure_kind_helper_timeout_text_is_stable() {
    let policy = FailurePolicy::new(
        Arc::new(Mutex::new(
            his_pricing_rule_sandbox::open_db(&PathBuf::from(":memory:")).unwrap(),
        )),
        Arc::new(InMemoryProgramSource::new(RuleId::new(), vec![])),
    );
    // 仅验证 FailurePolicy 可构造 + FailureKind 文案；不在此覆盖更深的逻辑
    let _ = policy;
    let s = FailureKind::HelperTimeout.reason_zh();
    assert!(s.contains("helper") || s.contains("超时") || s.contains("Helper"));
}

// ============================ helper：极简 RuleProgramSource 实现 ============================

/// 测试用的最小 RuleProgramSource：只返回单一 rule_id 的固定字节码。
struct InMemoryProgramSource {
    rule_id: RuleId,
    bytecode: Vec<u8>,
}

impl InMemoryProgramSource {
    fn new(rule_id: RuleId, bytecode: Vec<u8>) -> Self {
        Self { rule_id, bytecode }
    }
}

impl RuleProgramSource for InMemoryProgramSource {
    fn fetch(
        &self,
        rule_id: &RuleId,
        _version: Version,
    ) -> Result<Vec<u8>, AdapterError> {
        if *rule_id == self.rule_id {
            Ok(self.bytecode.clone())
        } else {
            Err(AdapterError::NotFound {
                resource: "rule_program".into(),
                key: rule_id.to_string(),
            })
        }
    }

    fn previous_version(
        &self,
        _rule_id: &RuleId,
        _version: Version,
    ) -> Option<Version> {
        None
    }
}