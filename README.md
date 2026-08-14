# HIS 价表规则沙箱执行管理系统

> 物价员上传一条调价规则字节码 → 沙箱在白名单字段内安全执行 → 输出"应收 X 元 / 应退 Y 元"结构化建议值，HIS 主流程采纳，24 小时内可一键回退到上一版本。

把"字节码 + 沙箱 + 校验器 + 受控 helper + 字段白名单"原生写进 HIS 价表 / 收费 / 日结流程的旁路服务，让医保调价、套餐变更、专项收费异常规则可以**热加载、安全执行、可审计、可一键回退**。

## 适用场景 / 目标岗位

| 岗位 | 什么时候用 | 得到什么 |
|------|------------|----------|
| 物价员 | 医保局发布调价政策、科室新增套餐项目 | 把新规则编译成字节码、装载到沙箱后立即生效，旧规则自动进 Retired 待回退 |
| 财务 / 收费员 | 收费确认、日结账页生成、跨日退费 | 按当前已发布规则试算应收/应退金额，结果直接回流到 HIS 主流程作为建议值 |
| 信息科 | 规则异常告警、新版本灰度上线 | 装→试→发→执→回退 闭环；每一步的字节码 hash、操作员、采纳与否都写入审计包 |
| 医保办 | 医保目录更新后旧规则被字段白名单拦截 | 异常规则被标记、写审计、不静默推进；可一键切回上一 Published 版本 |

> **表格纪律**：本表只写岗位口语 + 业务时刻 + 可核对产出；HL7/ASTM/REST 路径、状态枚举、webhook 参数等**一律放到**「命令 / API / 配置说明」。

## 能力要点

- **可热加载的字节码规则**：HIS 业务动作（取价、查医保比例、按比例计算、累加、判断限价、退出）以 8 字节定长指令表达，装载前由校验器逐条审；未以 EXIT 结尾或越界立即拒收。
- **字段白名单强制**：规则只能访问声明过的字段（患者类别 / 就诊类型 / 项目分类 / 价格版本 / 医保类别 / 预交金余额）；越界访问立即被 verifier 拒收并建议加入白名单。
- **受控 helper 注册表**：所有外部调用（取价、查医保、算预交金、写审计）走固定的 4 个 helper key，调度层加超时控制，超时返回 0 并触发回退策略，**不偷偷推进**。
- **五态生命周期**：Draft → Verified → DryRun → Published → Retired，每次状态变更都打 hash + 操作员 + 时间戳；非法转换（如把 Retired 直接复活）被拒收。
- **24 小时可一键回退**：rollback 端点把当前 Published 转 Retired 并把目标 Verified 版本提到 Published，`prev_version` 引用链全程留痕。
- **审计 JSONL 导出**：每次执行都记录字节码 hash、helper 调用次数、采纳/被覆盖标志、操作员全程留痕；导出文件可被 HIS 内审或医保飞检直接核对。
- **幂等 execute**：同 `request_id` 第二次请求直接命中缓存，不重复产生建议值，避免 HIS 主流程被重试风暴冲击。

## 快速开始

```bash
# 1. 安装依赖（需要 Rust stable 1.75+）
cargo build --release

# 2. 复制配置：cp .env.example .env，按需修改 BIND_ADDR / INTERNAL_TOKEN
cp .env.example .env

# 3. 启动服务（HTTP 旁路服务）
cargo run --release -- serve

# 4. 验证：装一条样例规则 → 试运行 → 发布 → 执行
curl -sS -H "X-Internal-Token: changeme" \
  -X POST http://127.0.0.1:8080/rules \
  --data-binary @tests/fixtures/sample_rule.charge.txt

# 5. 一键闭环演示：cargo build + serve & + 装→试→发→执→回退→导出审计
bash scripts/demo.sh
```

> **`scripts/demo.sh` 是 README 「快速开始」的可执行验收脚本**：单次调用会
> `cargo build --release` → 启动 `serve`（后台） → 依次 curl 装 v1 / 试运行 /
> 发布 / 执行；再装 v2 / 试运行 / 发布 / 执行；再 `rollback v2 → v1`；并验证
> `execute v2` 被拒收（409 Retired）、`execute v1` 仍可用；最后 `GET /audit/{id}`
> 导出 JSONL 审计包并 `GET /rules/{id}` 列出全部版本状态。
> 任何步骤失败立即退出并 kill 后台 serve，终端可见每步 HTTP 状态码与金额。
> 默认 bind `127.0.0.1:18131`、token `demo-token-abc123`（可通过
> `BIND_ADDR` / `INTERNAL_TOKEN` 环境变量覆盖）。

## 命令 / API / 配置说明

### CLI 子命令（`cargo run -- <cmd>`）

| 子命令 | 作用 | 关键参数 |
|--------|------|----------|
| `serve` | 启动 HTTP 旁路服务 | （从 `.env` 读 `BIND_ADDR` / `INTERNAL_TOKEN`） |
| `load-rule` | 从文件装载一条规则 + 走 verifier | `--rule-id <ID> --source <FILE>` |
| `dryrun` | 按给定上下文试运行已装载规则 | `--rule-id <ID> --version <V> --ctx <JSON_FILE>` |
| `replay-audit` | 导出 JSONL 审计包到文件 | `--rule-id <ID> --out <FILE>` |
| `healthz` | 健康检查 | （无） |

### HTTP 端点（需 `X-Internal-Token`）

| 方法 | 路径 | 作用 |
|------|------|------|
| GET | `/healthz` | 健康检查（无需鉴权） |
| POST | `/rules` | 装载规则 → verifier → 写入 Draft 态 |
| POST | `/rules/{id}/dryrun` | 按 RuleContext 试运行（不持久化） |
| POST | `/rules/{id}/publish` | Verified → DryRun → Published |
| POST | `/rules/{id}/rollback` | Published → Retired + 引用上一版本 |
| POST | `/execute` | 按 request_id 幂等执行，返回 ChargeDecision |
| GET | `/rules/{id}` | 列出所有版本与状态 |
| GET | `/audit/{id}?version=V` | 导出 JSONL 审计包 |

### 关键配置（`.env`）

| 变量 | 默认 | 说明 |
|------|------|------|
| `BIND_ADDR` | `127.0.0.1:8080` | HTTP 监听地址 |
| `DB_PATH` | `./data/sandbox.db` | SQLite 路径（自动建） |
| `RULE_DIR` | `./rules` | 规则源目录 |
| `HELPER_TIMEOUT_MS` | `200` | 单个 helper 调用超时 |
| `MAX_INSNS` | `1000000` | 单条规则最大指令数 |
| `MAX_CALL_DEPTH` | `8` | helper 递归调用最大深度 |
| `INTERNAL_TOKEN` | `changeme` | 内网 Bearer Token（生产环境必改） |

## 典型场景

**场景 1 · 医保调价上线**
物价员把医保局新发布的调价规则文本写入 `tests/fixtures/sample_rule.charge.txt`，跑 `cargo run -- load-rule --rule-id PR-2026-Q3 --source <FILE>`，verifier 审完通过后状态为 Draft；再跑 `dryrun` 用现有价表和医保目录试算一遍，金额对得上后 `publish` 推到生产。下一次 HIS 收费确认时，execute 端点直接返回带 `adopted=true` 标签的建议值，HIS 主流程采纳。

**场景 2 · 套餐累加**
某体检套餐要新增 5 个子项目，物价员用字节码 builder（`HisAction::load_price` → `mul_percent` → `add` → `limit` → `exit`）把规则编出来；verifier 在 5 个白名单字段访问之外立即拒收；通过后上线，新日结账页生成时直接走沙箱。

**场景 3 · 异常回退**
医保目录更新后，旧规则的 `insurance_category` 字段被字段白名单拦截，verifier 拒收、`FailurePolicy` 自动 rollback 到上一 Published 版本、审计里写下"reason=FieldNotAllowed, field_id=insurance_category, fallback_to=v2"，HIS 主流程不受冲击。

## 输出样例

执行一次收费确认后，HTTP 响应如下（金额单位均为分）：

```json
{
  "rule_id": "PR-2026-Q3",
  "version": 3,
  "action": "charge",
  "amount_cents": 12000,
  "trace": [
    "OP_LOAD_PRICE r1, item=CT-ABDOMEN-001, imm=10000",
    "OP_MUL_PERCENT r2, r1, 80",
    "OP_ADD r0, r2, 0",
    "OP_LIMIT r0, r0, 20000",
    "OP_EXIT r0"
  ],
  "audit_ref": "audit://2026-08-14/PR-2026-Q3/v3/exec-9b8e",
  "adopted": true
}
```

完整脱敏审计包样例见 [`docs/sample_audit.jsonl`](docs/sample_audit.jsonl)（10 条脱敏记录，覆盖 charge / refund / alert / 幂等命中 / 字段越界 / helper 超时 6 类场景）。完整架构与模块闭维度锚定见 [`docs/architecture.md`](docs/architecture.md)。

## 架构与数据流

```
┌──────────────────────────────────────────────────────────┐
│  HIS 主流程（挂号收费 / 收费确认 / 日结账页）              │
└───────────────────────┬──────────────────────────────────┘
                        │ HTTPS (X-Internal-Token)
                        ▼
┌──────────────────────────────────────────────────────────┐
│  axum HTTP 旁路服务                                      │
│  ┌─────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐ │
│  │ /rules  │ │ /execute │ │ /publish │ │ /rollback    │ │
│  │ /dryrun │ │ (幂等)   │ │ /audit   │ │ /healthz     │ │
│  └────┬────┘ └────┬─────┘ └────┬─────┘ └──────┬───────┘ │
│       │           │            │              │          │
│       ▼           ▼            ▼              ▼          │
│  ┌────────────────────────────────────────────────────┐  │
│  │  规则五态状态机（Draft→Verified→DryRun→Published   │  │
│  │                  →Retired）+ prev_version 链        │  │
│  └─────────────────────────┬──────────────────────────┘  │
│                            ▼                             │
│  ┌────────────────────────────────────────────────────┐  │
│  │  字节码沙箱执行引擎                                │  │
│  │  ┌──────────┐ ┌───────────┐ ┌───────────────────┐ │  │
│  │  │ verifier │ │ interpreter│ │ FieldAllowlist    │ │  │
│  │  └────┬─────┘ └─────┬─────┘ └─────────┬─────────┘ │  │
│  │       │             │                  │           │  │
│  │       └─────────────┴──────────────────┘           │  │
│  │                     │                              │  │
│  │                     ▼                              │  │
│  │           ┌──────────────────┐                     │  │
│  │           │ HelperRegistry   │                     │  │
│  │           │ h_get_item_price │ ← PriceService      │  │
│  │           │ h_get_insurance  │ ← InsuranceCatalog  │  │
│  │           │ h_calc_prepay    │ ← SettlementService │  │
│  │           │ h_log_audit      │ → TraceBuffer → DB  │  │
│  │           └──────────────────┘                     │  │
│  └────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────┘
            │                │                │
            ▼                ▼                ▼
       ┌─────────┐    ┌──────────┐    ┌──────────────┐
       │ 价表服务 │    │ 医保目录 │    │ 预交金/审计  │
       │ (trait)  │    │ (trait)  │    │ (SQLite JSONL)│
       └─────────┘    └──────────┘    └──────────────┘
```

闭维度对照：`权威数据源`=价表/医保目录 trait、`状态机`=五态 RuleStatus、`回写`=ChargeDecision.adopted 标签、`对接层`=HTTP X-Internal-Token、`审计`=audit_traces 表 + JSONL 导出、`幂等`=RequestId→Response 落库。

## 安全与合规边界

- **沙箱不可写业务**：本系统不直接修改 HIS 主数据库，所有 `ChargeDecision` 都是带 `adopted=true` 标签的**建议值**，由 HIS 主流程采纳；越权覆盖走人工确认通道。
- **字段白名单**：规则只能访问声明过的字段 ID（patient_category / visit_type / item_category / price_version / insurance_category / prepayment_balance），不在白名单内的字段访问立即被 verifier 拒收并建议加入白名单。
- **回退边界**：rollback 不允许把已经 Retired 的版本直接复活，必须重新走 load → verify → publish 流程，避免"绕过发布"的灰路径。
- **审计留痕**：每次执行都记录字节码 hash、helper 调用次数、采纳/被覆盖标志、操作员全程留痕，导出 JSONL 可被 HIS 内审或医保飞检直接核对。

## 项目结构

```
his-pricing-rule-sandbox/
├── Cargo.toml              # 依赖清单（axum / tokio / serde / rusqlite / clap 4 ...）
├── Cargo.lock
├── README.md               # 本文件
├── README_EN.md           # 英文版（Phase 5 生成）
├── LICENSE                # MIT
├── qrcode.jpg             # 公众号二维码（关注区块用）
├── .env.example           # 配置示例
├── .gitignore             # 排除 .env / target / data / logs / score.json 等
├── src/                   # 业务源码（Phase 4 后续 task 补齐）
│   ├── main.rs
│   ├── lib.rs
│   ├── ids.rs / context.rs
│   ├── bytecode/          # 8 字节定长指令 + 汇编/反汇编
│   ├── engine/            # 校验器 / 解释器 / 字段白名单
│   ├── helpers/           # 受控 helper 注册表 + 业务实现
│   ├── adapters/          # PriceService / InsuranceCatalog / SettlementService trait
│   ├── store/             # SQLite 持久化 + 状态机
│   ├── api/               # axum HTTP 端点
│   ├── cli/               # clap 4 CLI 子命令
│   └── config.rs
├── tests/                 # 单元 / 集成 / golden 测试
│   ├── fixtures/          # 脱敏样例价表 / 医保目录 / 规则文本
│   ├── golden_bytecode.rs
│   ├── verifier_reject.rs
│   ├── engine_e2e.rs
│   └── http_api.rs
├── docs/                  # 架构文档与样例审计包
│   ├── architecture.md
│   └── sample_audit.jsonl
└── scripts/
    ├── demo.sh            # 一键闭环演示：装→试→发→执→回退→导出审计
    ├── task14-smoke.sh    # task 14 端点冒烟测试
    └── task28-auth-smoke.sh # task 28 鉴权层冒烟测试
```

## License

MIT

---

## 关注我们

欢迎扫码关注公众号，获取项目更新与交流加群：

![关注我们](qrcode.jpg)