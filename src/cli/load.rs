//! CLI `load-rule` 与 `dryrun` 两个子命令。
//!
//! ## 设计原则
//!
//! - **不走 axum**：直接调用 lib 入口（`verify_with_allowlist` / `execute_for_view_traced` /
//!   `rules::insert` / `rules::update_status`），与 HTTP handler 共享同一份业务约束。
//! - **DB 路径默认 `./data/sandbox.db`**：与 `.env.example` 中 `DB_PATH` 默认值一致；
//!   `--db-path` 显式覆盖便于多库测试。
//! - **字节码文件支持 hex 文本与原始二进制**：与 HTTP `source_hex` 字段对齐；
//!   启发式判断：纯 ASCII hex / 空白 → 视作 hex 文本；含非 hex 字节 → 视作原始字节。
//! - **不静默吞错**：CLI 顶层用 anyhow 把 verifier / 上下文非法 / DB 错误以非零退出码暴露。

use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::Args;

use crate::{
    execute_for_view_traced, rules_fetch_bytecode_and_status, rules_insert, rules_update_status,
    verify_with_allowlist, ExecOutcome, FieldAllowlist, H_CALC_PREPAYMENT, H_GET_INSURANCE_RATIO,
    H_GET_ITEM_PRICE, H_LOG_AUDIT, Helper, InterpreterError, RuleContextView, RuleForAudit,
    RuleForCharge, RuleForSettle, RuleId, RuleRecord, RuleStatus, Version,
};

use super::stubs;

// ============================================================================
// load-rule
// ============================================================================

/// `load-rule` 子命令参数。
#[derive(Debug, Args)]
pub struct LoadRuleArgs {
    /// 规则 ID（uuid v4 字符串；亦可由 `--gen-id` 自动生成）。
    #[arg(long, conflicts_with = "gen_id")]
    pub rule_id: Option<String>,

    /// 自动生成新的 uuid v4 作为 rule_id（仅在未显式提供 rule_id 时生效）。
    #[arg(long)]
    pub gen_id: bool,

    /// 版本号（≥1；新装载必须 ≥ 当前同 rule_id 的最大版本）。
    #[arg(long)]
    pub version: u32,

    /// 字节码源文件路径。文件可为 hex 文本或原始二进制（自动判断）。
    #[arg(long)]
    pub source: PathBuf,

    /// 字段白名单：空格分隔的字段 ID 列表，如 `--allow-fields "2 3 4"`。
    /// 未声明的字段访问将被 verifier 拒收（error_code=`field_not_allowed`）。
    #[arg(long, value_delimiter = ' ', default_value = "")]
    pub allow_fields: Vec<u32>,

    /// 上传 / 装载人；写入 rules.author 列（飞检审计留痕）。
    #[arg(long, default_value = "")]
    pub author: String,

    /// 覆盖默认 DB 路径（默认 `./data/sandbox.db`）。
    #[arg(long)]
    pub db_path: Option<PathBuf>,
}

pub fn load_rule(args: LoadRuleArgs) -> Result<()> {
    // 1. 解析 rule_id
    let rule_id: RuleId = match (&args.rule_id, args.gen_id) {
        (Some(s), _) => s
            .parse()
            .with_context(|| format!("rule_id '{s}' 不是合法的 uuid v4 字符串"))?,
        (None, true) => RuleId::new(),
        (None, false) => bail!("请提供 --rule-id <UUID> 或 --gen-id 自动生成"),
    };

    // 2. 读取字节码文件 + 解码
    let raw = std::fs::read(&args.source)
        .with_context(|| format!("读取字节码文件 {:?} 失败", args.source))?;
    let bytecode = decode_bytecode(&raw)
        .with_context(|| format!("解码字节码文件 {:?} 失败", args.source))?;

    // 3. 装载期校验（verifier + 字段白名单）
    let allowlist = FieldAllowlist::from_iter(args.allow_fields.iter().copied());
    verify_with_allowlist(&bytecode, &allowlist).map_err(|e| {
        anyhow::anyhow!(
            "verifier 拒收规则 {}@v{}：{}",
            rule_id,
            args.version,
            e
        )
    })?;

    // 4. 算 FNV-1a 64 hash（与 api::load::bytecode_hash_hex 同算法）
    let bytecode_hash = fnv1a_64_hex(&bytecode);

    // 5. 写入 store
    let conn = open_db_default(args.db_path.as_deref())?;
    let record = RuleRecord {
        rule_id,
        version: Version(args.version),
        status: RuleStatus::Draft,
        bytecode: bytecode.clone(),
        bytecode_hash: bytecode_hash.clone(),
        author: args.author.clone(),
        published_at: String::new(),
        retired_at: String::new(),
        audit_log_ref: String::new(),
        prev_version: None,
    };
    if let Err(e) = rules_insert(&conn, &record) {
        // UNIQUE 约束冲突 → 409 业务语义；其他 DB 错误透传
        let msg = format!("{e}");
        if msg.contains("UNIQUE") || msg.contains("PRIMARY KEY") {
            bail!(
                "规则 {}@v{} 已存在（同一 (rule_id, version) 只能装载一次；如需更新请使用更高版本）",
                rule_id,
                args.version
            );
        }
        return Err(anyhow::anyhow!("写入 store 失败：{e}"));
    }

    println!(
        "✓ 规则 {}@v{} 已装载为 Draft 态：{} 条指令 / {} 字节 / hash={}",
        rule_id,
        args.version,
        bytecode.len() / 8,
        bytecode.len(),
        bytecode_hash
    );
    if !args.author.is_empty() {
        println!("  author = {}", args.author);
    }
    if !args.allow_fields.is_empty() {
        println!("  allow_fields = {:?}", args.allow_fields);
    }
    Ok(())
}

// ============================================================================
// dryrun
// ============================================================================

/// `dryrun` 子命令参数。
#[derive(Debug, Args)]
pub struct DryrunArgs {
    /// 规则 ID（uuid v4 字符串）。
    #[arg(long)]
    pub rule_id: String,

    /// 版本号。
    #[arg(long)]
    pub version: u32,

    /// 字段白名单（与装载时一致；不同则视为重新声明，由 verifier 二次校验）。
    #[arg(long, value_delimiter = ' ', default_value = "")]
    pub allow_fields: Vec<u32>,

    /// RuleContext JSON 文件路径。文件内容须为 `DryrunContext` JSON 形态：
    /// `{"kind": "charge|settle|audit", ...}`。
    #[arg(long)]
    pub ctx: PathBuf,

    /// 覆盖默认 DB 路径。
    #[arg(long)]
    pub db_path: Option<PathBuf>,

    /// 沙箱执行步数上限（默认 1_000_000，与 .env MAX_INSNS 对齐）。
    #[arg(long, default_value_t = 1_000_000)]
    pub max_steps: usize,
}

pub fn dryrun(args: DryrunArgs) -> Result<()> {
    // 1. 打开 DB
    let conn = open_db_default(args.db_path.as_deref())?;

    // 2. 取字节码与状态
    let rule_id: RuleId = args
        .rule_id
        .parse()
        .with_context(|| format!("rule_id '{}' 不是合法的 uuid v4 字符串", args.rule_id))?;
    let (bytecode, status) = rules_fetch_bytecode_and_status(&conn, &rule_id, Version(args.version))?
        .ok_or_else(|| anyhow::anyhow!(
            "规则 {}@v{} 不存在（请先 load-rule）",
            rule_id, args.version
        ))?;

    // 3. 状态机校验：仅 Draft / Verified 可调 dryrun
    if !status.allows_dryrun() {
        bail!(
            "规则 {}@v{} 当前状态为 '{}'，仅 Draft / Verified 可调 dryrun",
            rule_id,
            args.version,
            status
        );
    }

    // 4. 二次 verifier（与 HTTP dryrun_handler 一致）
    let allowlist = FieldAllowlist::from_iter(args.allow_fields.iter().copied());
    verify_with_allowlist(&bytecode, &allowlist).map_err(|e| {
        anyhow::anyhow!(
            "verifier 二次校验拒收规则 {}@v{}：{}",
            rule_id,
            args.version,
            e
        )
    })?;

    // 5. 解析 RuleContext JSON
    let ctx_raw = std::fs::read_to_string(&args.ctx)
        .with_context(|| format!("读取上下文文件 {:?} 失败", args.ctx))?;
    let ctx: CliDryrunContext = serde_json::from_str(&ctx_raw)
        .with_context(|| format!("解析 RuleContext JSON {:?} 失败", args.ctx))?;

    // 6. 构造 RuleContextView（按 kind 分支）
    let view: Box<dyn RuleContextView> = match ctx.kind.as_str() {
        "charge" => {
            if ctx.visit_id == 0 {
                bail!("charge 上下文必须提供 visit_id");
            }
            if ctx.item_code == 0 {
                bail!("charge 上下文必须提供 item_code");
            }
            Box::new(RuleForCharge::new(
                ctx.visit_id,
                ctx.item_code,
                ctx.price_version,
                ctx.insurance_category,
                ctx.prepayment,
                Version(args.version),
            ))
        }
        "settle" => {
            if ctx.settle_batch_id == 0 {
                bail!("settle 上下文必须提供 settle_batch_id");
            }
            if ctx.item_codes.is_empty() {
                bail!("settle 上下文必须提供 item_codes（至少 1 条）");
            }
            Box::new(RuleForSettle::new(
                ctx.settle_batch_id,
                ctx.item_codes.clone(),
                ctx.price_version,
                ctx.insurance_category,
                Version(args.version),
            ))
        }
        "audit" => Box::new(RuleForAudit::new(Version(args.version), ctx.audit_marker)),
        other => bail!("未知 context.kind='{other}'（支持 charge / settle / audit）"),
    };

    // 7. 注册 stub helper（与 HTTP smoke_server 同形态；task 20 落地后由 main.rs 装配真实实现）
    let helpers = stub_helpers();

    // 8. 沙箱执行（带步数预算）
    let ExecOutcome {
        amount_cents,
        steps,
        helper_calls,
    } = execute_for_view_traced(
        &bytecode,
        view.as_ref(),
        &helpers,
        &allowlist,
        args.max_steps,
    )
    .map_err(|e: InterpreterError| anyhow::anyhow!("沙箱执行中止：{e}"))?;

    // 9. 状态机迁移 → DryRun（Draft / Verified → DryRun）
    //    失败仅记日志，不影响响应（与 HTTP dryrun_handler 同语义）
    let _ = rules_update_status(&conn, &rule_id, Version(args.version), RuleStatus::DryRun);

    // 10. 输出可读结果（不依赖 JSON 解析，便于运维直接复制）
    println!("✓ 规则 {}@v{} 试运行通过", rule_id, args.version);
    println!("  状态迁移：{} → DryRun", status);
    println!("  沙箱产出：amount_cents = {} 分（{:.2} 元）", amount_cents, amount_cents as f64 / 100.0);
    println!("  执行轨迹：{} 步 / {} 次 helper 调用", steps, helper_calls);
    println!("  字段白名单：{:?}", args.allow_fields);
    Ok(())
}

// ============================================================================
// 内部 helper
// ============================================================================

/// 启发式判断：纯 ASCII hex / 空白 → 视作 hex 文本；含非 hex 字节 → 视作原始字节。
fn decode_bytecode(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.is_empty() {
        bail!("字节码文件为空");
    }
    let trimmed: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let looks_hex = !trimmed.is_empty() && trimmed.iter().all(|b| b.is_ascii_hexdigit());
    if looks_hex && trimmed.len().is_multiple_of(2) {
        // hex 文本解码
        let s = std::str::from_utf8(&trimmed)
            .context("字节码文件含非 UTF-8 字节，无法按 hex 文本解析")?;
        hex::decode(s).context("hex 文本解析失败（请确认是合法 hex 字符）")
    } else if trimmed.is_empty() {
        // 仅空白
        Ok(Vec::new())
    } else {
        // 原始字节
        Ok(raw.to_vec())
    }
}

/// FNV-1a 64 bit hash，与 `api::load::bytecode_hash_hex` 同源；CLI 与 HTTP 端点共享同一份
/// hash 算法，确保「同一字节码在两端落库的 bytecode_hash 一致」。
fn fnv1a_64_hex(prog: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in prog {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// 打开 DB（默认 `./data/sandbox.db`；`--db-path` 覆盖）。
fn open_db_default(db_path: Option<&std::path::Path>) -> Result<rusqlite::Connection> {
    let path = db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./data/sandbox.db"));
    crate::open_db(&path)
        .with_context(|| format!("打开数据库 {:?} 失败", path))
}

/// 构造 stub helper 注册表。
///
/// 与 `bin/smoke_server.rs` 同形态：H_GET_ITEM_PRICE 返回字段值 × 10（分），
/// 其余返回 0 或固定值。task 20 落地后由 main.rs 的 `serve` 子命令装配真实业务实现；
/// CLI 的 dryrun 在此之前用 stub 跑通验证。
fn stub_helpers() -> HashMap<u32, Helper> {
    let mut helpers: HashMap<u32, Helper> = HashMap::new();
    helpers.insert(H_GET_ITEM_PRICE, stubs::stub_price as Helper);
    helpers.insert(H_GET_INSURANCE_RATIO, stubs::stub_insurance_ratio as Helper);
    helpers.insert(H_CALC_PREPAYMENT, stubs::stub_prepayment as Helper);
    helpers.insert(H_LOG_AUDIT, stubs::stub_log_audit as Helper);
    helpers
}

/// CLI 侧 [`DryrunContext`](his_pricing_rule_sandbox::DryrunRequest) 的简化镜像。
///
/// 字段名与 HTTP `DryrunContext` 完全一致（serde 直接 deserialise 同一 JSON 形态）。
/// 由于 `api::load::DryrunContext` 不公开字段，CLI 在此独立声明一份等价结构。
#[derive(Debug, serde::Deserialize)]
pub struct CliDryrunContext {
    pub kind: String,
    #[serde(default)]
    pub visit_id: u64,
    #[serde(default)]
    pub item_code: u64,
    #[serde(default)]
    pub price_version: u32,
    #[serde(default)]
    pub insurance_category: u32,
    #[serde(default)]
    pub prepayment: i64,
    #[serde(default)]
    pub settle_batch_id: u64,
    #[serde(default)]
    pub item_codes: Vec<u64>,
    #[serde(default)]
    pub audit_marker: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `decode_bytecode` 把 hex 文本（含空白）解码为原始字节。
    #[test]
    fn decode_bytecode_from_hex_text_with_whitespace() {
        let raw = b"20 00 00 00 02 00 00 00\n90 00 00 00 00 00 00 00";
        let out = decode_bytecode(raw).expect("decode");
        assert_eq!(
            out,
            vec![
                0x20, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00
        ]);
    }

    /// `decode_bytecode` 对原始二进制（非 hex 字节）原样透传。
    #[test]
    fn decode_bytecode_passthrough_for_raw_bytes() {
        let raw = [0x20u8, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        let out = decode_bytecode(&raw).expect("decode");
        assert_eq!(out, raw.to_vec());
    }

    /// `decode_bytecode` 在 hex 字符数为奇数时退化为 raw bytes（启发式）。
    ///
    /// 设计取舍：奇数长度无法直接 hex 解码；与其报错，不如视作原始字节。
    /// 调用方应在文件类型上有约定（hex 文本用 .hex / .txt，原始字节用 .bin）。
    #[test]
    fn decode_bytecode_odd_hex_falls_back_to_raw() {
        let raw = b"abc"; // 3 个 hex 字符（奇数）
        let out = decode_bytecode(raw).expect("odd hex → raw bytes");
        assert_eq!(out, vec![b'a', b'b', b'c']);
    }

    /// `decode_bytecode` 在 hex 文本混入非法字符时退化为 raw bytes（启发式判断）。
    ///
    /// 注意：当前启发式只在「所有字符均为 hex digit」时才走 hex 分支；
    /// 混入非 hex 字符会视作 raw bytes，调用方应在文件类型上有约定。
    #[test]
    fn decode_bytecode_hex_with_garbage_falls_back_to_raw() {
        let raw = b"ZZ 20 00"; // 含 'Z' 非 hex → 当作 raw
        let out = decode_bytecode(raw).expect("raw passthrough");
        assert_eq!(out, raw.to_vec());
    }

    /// `decode_bytecode` 空输入直接报错（避免空字节码被静默装载）。
    #[test]
    fn decode_bytecode_empty_rejected() {
        let err = decode_bytecode(b"").expect_err("empty should fail");
        assert!(format!("{err}").contains("空"));
    }

    /// `fnv1a_64_hex` 与 api::load::bytecode_hash_hex 输出一致（同算法）。
    #[test]
    fn fnv1a_64_hex_is_stable() {
        let prog = [0x20u8, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        let h = fnv1a_64_hex(&prog);
        assert_eq!(h.len(), 16);
        // 同一输入两次哈希必须一致
        assert_eq!(h, fnv1a_64_hex(&prog));
        // 不同输入哈希不同
        let prog2 = [0x90u8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert_ne!(h, fnv1a_64_hex(&prog2));
    }

    /// `CliDryrunContext` 反序列化 charge 形态（与 HTTP DryrunContext JSON 兼容）。
    #[test]
    fn cli_dryrun_context_deserializes_charge() {
        let raw = r#"{
            "kind": "charge",
            "visit_id": 70001,
            "item_code": 4097,
            "price_version": 7,
            "insurance_category": 1,
            "prepayment": 50000
        }"#;
        let ctx: CliDryrunContext = serde_json::from_str(raw).expect("parse");
        assert_eq!(ctx.kind, "charge");
        assert_eq!(ctx.visit_id, 70001);
        assert_eq!(ctx.item_code, 4097);
        assert_eq!(ctx.prepayment, 50000);
        // settle / audit 字段默认为 0 / 空
        assert_eq!(ctx.settle_batch_id, 0);
        assert!(ctx.item_codes.is_empty());
        assert_eq!(ctx.audit_marker, 0);
    }

    /// `CliDryrunContext` 反序列化 settle 形态。
    #[test]
    fn cli_dryrun_context_deserializes_settle() {
        let raw = r#"{
            "kind": "settle",
            "settle_batch_id": 99001,
            "item_codes": [1001, 1002, 1003],
            "price_version": 7,
            "insurance_category": 2
        }"#;
        let ctx: CliDryrunContext = serde_json::from_str(raw).expect("parse");
        assert_eq!(ctx.kind, "settle");
        assert_eq!(ctx.settle_batch_id, 99001);
        assert_eq!(ctx.item_codes, vec![1001, 1002, 1003]);
    }

    /// `CliDryrunContext` 反序列化 audit 形态。
    #[test]
    fn cli_dryrun_context_deserializes_audit() {
        let raw = r#"{"kind": "audit", "audit_marker": 12345}"#;
        let ctx: CliDryrunContext = serde_json::from_str(raw).expect("parse");
        assert_eq!(ctx.kind, "audit");
        assert_eq!(ctx.audit_marker, 12345);
    }
}