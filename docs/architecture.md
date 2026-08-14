# 架构与数据流

> 字节码规则 → 沙箱校验 → 解释器执行 → 受控 helper → 结构化建议值 → HIS 主流程采纳。本文档描绘融合后产品的完整数据流，并把每个闭维度（权威数据源 / 状态机 / 回写 / 对接层 / 审计 / 幂等）锚定到具体模块。

## 总体数据流

```mermaid
flowchart LR
    subgraph SRC["规则源（物价员 / 集成方）"]
        TXTF["规则文本<br/>tests/fixtures/*.txt"]
        BUILDER["InsnBuilder 链式 API<br/>src/insn_builder.rs"]
    end

    subgraph PIPELINE["字节码流水线"]
        PARSER["asm_parser<br/>ParsedInstruction"]
        ASM["assembler<br/>8 字节定长指令"]
        VERIFIER["verifier<br/>EXIT / 对齐 / 白名单 / imm"]
        DISASM["disassembler<br/>人类可读 trace"]
    end

    subgraph STORE["持久化（SQLite）"]
        RULES["rules 表<br/>五态状态机"]
        AUDIT["audit_traces 表<br/>JSONL 导出"]
        IDEMP["idempotency<br/>RequestId→Response"]
    end

    subgraph ENGINE["沙箱执行引擎"]
        INTERP["interpreter<br/>主循环 + 字段白名单"]
        ALLOWLIST["FieldAllowlist"]
        HELPER_REG["HelperRegistry<br/>4 个固定 key"]
    end

    subgraph HELPERS["业务 helper（含超时调度）"]
        H_PRICE["h_get_item_price<br/>PriceService trait"]
        H_INS["h_get_insurance_ratio<br/>InsuranceCatalog trait"]
        H_PRE["h_calc_prepayment<br/>SettlementService trait"]
        H_LOG["h_log_audit<br/>TraceBuffer → DB"]
    end

    subgraph ADAPTERS["外部系统适配层"]
        PRICE_SVC["价表服务<br/>trait + Mock"]
        INS_SVC["医保目录<br/>trait + Mock"]
        SETTLE_SVC["预交金 / 日结<br/>trait + Mock"]
    end

    subgraph API["HTTP 旁路服务（axum 0.7）"]
        LOAD["POST /rules<br/>装载 + verifier"]
        DRYRUN["POST /rules/{id}/dryrun"]
        PUB["POST /rules/{id}/publish"]
        RB["POST /rules/{id}/rollback"]
        EXEC["POST /execute<br/>幂等"]
        QRY["GET /rules/{id}<br/>GET /audit/{id}"]
    end

    subgraph HIS["HIS 主流程（外部）"]
        CHARGE["收费确认"]
        SETTLE["日结账页"]
        ROLLBACK["灰度回退"]
    end

    TXTF --> PARSER
    BUILDER --> ASM
    PARSER --> ASM
    ASM --> VERIFIER
    VERIFIER --> RULES
    VERIFIER -.拒绝时.-> AUDIT
    RULES --> INTERP
    INTERP --> ALLOWLIST
    INTERP --> HELPER_REG
    HELPER_REG --> H_PRICE
    HELPER_REG --> H_INS
    HELPER_REG --> H_PRE
    HELPER_REG --> H_LOG
    H_PRICE --> PRICE_SVC
    H_INS --> INS_SVC
    H_PRE --> SETTLE_SVC
    H_LOG --> AUDIT
    INTERP --> AUDIT
    EXEC --> IDEMP
    EXEC --> INTERP

    API --> LOAD
    API --> DRYRUN
    API --> PUB
    API --> RB
    API --> EXEC
    API --> QRY

    LOAD --> RULES
    PUB --> RULES
    RB --> RULES
    DRYRUN --> INTERP
    EXEC --> RULES
    QRY --> RULES
    QRY --> AUDIT

    CHARGE --> EXEC
    SETTLE --> EXEC
    ROLLBACK --> RB

    INTERP -.结构化 ChargeDecision<br/>带 adopted 标签.-> HIS
```

## 模块到闭维度的锚定表

| 闭维度 | 落在哪个模块 | 实现位置 | 验收方式 |
|--------|--------------|----------|----------|
| **权威数据源** | `PriceService` / `InsuranceCatalog` / `SettlementService` trait | `src/adapters/{price_service,insurance,settlement}.rs` | 单元测试覆盖 NotFound / VersionMismatch / ServiceUnavailable；正式对接层协议兼容测试守住契约 |
| **关键实体绑定** | `RuleContext`（visit_id / item_code / price_version / insurance_category / prepayment / rule_version） | `src/context.rs` + `src/engine/context.rs`（三种业务数据形态） | 上下文切换不丢字段；Audit 上下文只允许 h_log_audit |
| **业务状态生命周期** | 规则五态状态机 Draft → Verified → DryRun → Published → Retired | `src/store/rules.rs` | 合法转换全图 / 非法转换拒收；回退时 prev_version 写入 |
| **确认回写** | `ChargeDecision { adopted: bool, suggested_by: RuleRef }`；HIS 主流程采纳后才打 `adopted=true` | `src/api/execute.rs` + `src/adapters/settlement.rs` | 单元测试：单笔收费建议值 / 日结批量 / 标签位采纳 |
| **正式对接层** | axum HTTP 旁路服务 + X-Internal-Token 中间件 | `src/api/{auth,load,execute,publish,query}.rs` | curl 端到端：合法 token 200，错误 token 401；422 + error code=VerifierReject |
| **幂等并发重试** | `RequestId → Response` 持久化 + 二次请求直接命中缓存 | `src/store/idempotency.rs` + `src/api/execute.rs` | 单元测试：首次执行建议值 / 同 request_id 二次请求命中缓存 |
| **失败模式与降级** | `FailurePolicy`（verifier / helper / 字段三类）+ 回退到上一 Published 版本 + 写审计 + 不静默推进 | `src/adapters/failure.rs` | 单元测试：verifier 拒收回退 / helper 超时回退 / 字段越界回退 |
| **审计留痕** | `audit_traces` 表 + JSONL 导出（含字节码 hash / helper 调用次数 / 采纳标志 / 操作员 / 时间戳） | `src/store/audit.rs` | round-trip 单测：写入后查询一致；JSONL 可被 serde_json 解析回结构 |
| **容量与存储演进** | `PROG_MAX_INSNS=1_000_000` / `MAX_CALL_DEPTH=8` / `HELPER_TIMEOUT_MS=200` 全部配置化 | `src/config.rs` + `src/engine/{verifier,stack}.rs` | 单元测试：长度超限拒收 / 栈深超限拒收 / 指令计数拒收 |

## 状态机：规则五态合法转换图

```mermaid
stateDiagram-v2
    [*] --> Draft: load-rule 装载
    Draft --> Verified: verifier 通过
    Draft --> [*]: verifier 拒收（422）
    Verified --> DryRun: 触发 dryrun
    Verified --> Retired: 直接废弃（不走发布）
    DryRun --> Published: publish 端点
    DryRun --> Verified: dryrun 失败回退
    Published --> Retired: rollback 端点 / 新版发布自动退役
    Published --> Published: 同 request_id 幂等执行（不变更）
    Retired --> [*]: 永久归档（不可复活）
```

> 非法转换示例（拒收）：Retired → Published（必须重走 load→verify→publish 流程）、Draft → Published（跳过 dryrun）、Published → Draft（向下重置）。

## helper 调用路径（带超时控制）

```mermaid
sequenceDiagram
    participant C as CLI/HTTP 调用方
    participant I as interpreter
    participant R as HelperRegistry
    participant H as h_get_item_price
    participant P as PriceService trait
    participant A as audit_traces

    C->>I: POST /execute {request_id, rule_id, ctx}
    I->>I: OP_LOAD_PRICE r1, imm=item_code
    I->>R: lookup(H_GET_ITEM_PRICE)
    R->>H: dispatch(args, timeout_ms=200)
    H->>P: get_item_price(item_code, price_version)
    P-->>H: MoneyCents { amount }
    H-->>R: u64 (amount)
    R-->>I: r1 = amount
    I->>I: OP_MUL_PERCENT / OP_LIMIT / OP_EXIT
    I-->>C: ChargeDecision { amount_cents, trace, adopted }
    I->>A: write_audit({helper_calls, byte_hash, adopted})
    Note over H,R: 超时返 0 + HelperTimeout<br/>触发 FailurePolicy.on_helper_timeout<br/>回退到 prev_version + 写审计
```

## 端到端闭环路径

```
物价员装规则 (POST /rules)
    → verifier (EXIT / 对齐 / 白名单 / imm)
        → 拒收：422 + 字节码位置 + 原因；写 audit；不进 rules 表
        → 通过：rules 表写入 Draft
            → 财务试运行 (POST /rules/{id}/dryrun)
                → interpreter 执行（不持久化）
                → 返回 trace + 建议金额
            → 物价员确认 (POST /rules/{id}/publish)
                → 状态转换 Verified → DryRun → Published
                → 写 published_at + audit
            → 收费确认 (POST /execute)
                → 检查 request_id 幂等缓存
                → interpreter 执行 → ChargeDecision
                → 写 audit
                → HIS 主流程采纳（adopted=true）
            → 异常回退 (POST /rules/{id}/rollback {target_version})
                → 当前 Published → Retired
                → target_version → Published
                → prev_version 链留痕
            → 审计导出 (GET /audit/{id}?version=V)
                → JSONL 文件下载
```

## 参考地基（不展开）

本系统的产品主路径改自上游「用户态字节码 VM + verifier + interpreter + helper 注册表 + 字段白名单」机制族：

- 字节码格式 / 8 字节定长指令 → 改自上游 `src/ebpf.rs::Insn`
- 校验器 EXIT / 对齐 / imm 校验 → 改自上游 `src/verifier.rs::check_prog_len` + `check_imm_endian`
- 字段白名单 → 改自上游 `src/lib.rs::register_allowed_memory`
- helper 注册表 → 改自上游 `src/lib.rs::register_helper`
- 栈深 / 指令计数 → 改自上游 `src/stack.rs::StackVerifier`
- 汇编 / parser / 反汇编 / insn_builder → 改自上游 `src/{assembler,asm_parser,disassembler,insn_builder}.rs`

> 上述对照仅在 `docs/` 维护溯源；README 仅描述融合后的方法（字节码规则 + 沙箱执行 + 受控 helper + 字段白名单），不出现上游仓库名。

## 关键不变量

1. **沙箱只产出建议值**：本系统**不直接修改** HIS 主数据库，所有 ChargeDecision 都带 `adopted=true` 标签，由 HIS 主流程采纳；越权覆盖走人工确认通道。
2. **字段白名单强制**：规则只能访问声明过的字段 ID，越界立即被 verifier 拒收并建议加入白名单。
3. **回退边界**：rollback 不允许把已经 Retired 的版本直接复活，必须重走 load → verify → publish 流程。
4. **审计留痕**：每次执行都记录字节码 hash / helper 调用次数 / 采纳标志 / 操作员；导出 JSONL 可被 HIS 内审或医保飞检直接核对。
5. **幂等执行**：同 `request_id` 第二次请求直接命中缓存，不重复产生建议值。
6. **超时降级**：helper 超时返 0 + HelperTimeout + 触发 FailurePolicy + 回退到 prev_version + 写审计，**不静默推进**。