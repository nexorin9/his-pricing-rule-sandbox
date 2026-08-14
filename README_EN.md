# HIS Pricing Rule Sandbox Execution Management System

> A pricing officer uploads a bytecode pricing-rule → the sandbox executes it safely against a field whitelist → outputs a structured recommendation of "charge X yuan / refund Y yuan" that the HIS main flow can adopt, with one-click rollback to the previous version within 24 hours.

A sidecar service that natively writes "bytecode + sandbox + verifier + controlled helpers + field whitelist" into the HIS pricing / charging / daily-settlement workflow, so that medical-insurance price adjustments, package changes, and special-fee exception rules can be **hot-loaded, safely executed, fully audited, and rolled back with one click**.

## Applicable Scenarios / Target Roles

| Role | When to use | What you get |
|------|-------------|--------------|
| Pricing officer | When the medical-insurance bureau issues a new pricing policy, or a department adds a new package item | Compile the new rule into bytecode and load it into the sandbox; it takes effect immediately while the old rule automatically moves to Retired pending rollback |
| Finance / Cashier | Charge confirmation, daily settlement generation, cross-day refunds | Trial-compute charge/refund amounts under the currently published rules; the result is returned to the HIS main flow as a recommended value |
| Information Technology | Rule-exception alerts, canary release of new versions | A closed loop: load → trial → publish → execute → rollback; every step's bytecode hash, operator, and adoption flag is written into the audit package |
| Medical Insurance Office | Field whitelist blocks an old rule after the insurance catalog updates | Exception rules are flagged, audited, and never silently advanced; switch back to the previous Published version with one click |

> **Table discipline**: This table only lists the role's everyday term + business moment + verifiable outcome. HL7/ASTM/REST paths, status enums, and webhook parameters all belong to "Commands / API / Configuration".

## Capability Highlights

- **Hot-loadable bytecode rules**: HIS business actions (load price, query insurance ratio, multiply by ratio, accumulate, apply price cap, exit) are encoded as 8-byte fixed-width instructions; the verifier audits every instruction before loading — any rule not ending with EXIT or that accesses out-of-bounds is rejected immediately.
- **Enforced field whitelist**: A rule can only access fields explicitly declared (patient_category / visit_type / item_category / price_version / insurance_category / prepayment_balance); any out-of-whitelist access is rejected by the verifier with a suggestion to add it.
- **Controlled helper registry**: All external calls (load price, query insurance, compute prepayment, write audit) go through four fixed helper keys; the dispatcher enforces timeouts, returns 0 on timeout and triggers the fallback policy — **never advancing state silently**.
- **Five-state lifecycle**: Draft → Verified → DryRun → Published → Retired; every state transition records hash + operator + timestamp; illegal transitions (such as resurrecting a Retired version directly) are rejected.
- **One-click rollback within 24 hours**: The rollback endpoint retires the current Published version and promotes a target Verified version to Published; the `prev_version` reference chain is fully traceable.
- **JSONL audit export**: Every execution records the bytecode hash, helper call counts, adoption/overridden flag, and the full operator trail; exported files can be checked directly by HIS internal audit or medical-insurance inspections.
- **Idempotent execute**: A second request with the same `request_id` hits the cache directly, no duplicate recommendations are generated, and the HIS main flow is protected from retry storms.

## Quick Start

```bash
# 1. Install dependencies (requires Rust stable 1.75+)
cargo build --release

# 2. Copy config: cp .env.example .env, modify BIND_ADDR / INTERNAL_TOKEN as needed
cp .env.example .env

# 3. Start the service (HTTP sidecar)
cargo run --release -- serve

# 4. Verify: load a sample rule → dry-run → publish → execute
curl -sS -H "X-Internal-Token: changeme" \
  -X POST http://127.0.0.1:8080/rules \
  --data-binary @tests/fixtures/sample_rule.charge.txt

# 5. One-command closed-loop demo: cargo build + serve & + load → trial → publish → execute → rollback → audit export
bash scripts/demo.sh
```

> **`scripts/demo.sh` is the executable acceptance script for the README "Quick Start"**: in a single run it does
> `cargo build --release` → start `serve` (in the background) → sequentially curl-load v1 / dry-run /
> publish / execute; then load v2 / dry-run / publish / execute; then `rollback v2 → v1`; and verify
> that `execute v2` is rejected (409 Retired) while `execute v1` still works; finally `GET /audit/{id}`
> exports the JSONL audit package and `GET /rules/{id}` lists all version states.
> Any failed step immediately exits and kills the background serve, with each step's HTTP status code
> and amount visible in the terminal. The default bind is `127.0.0.1:18131` and the default token is
> `demo-token-abc123` (override via `BIND_ADDR` / `INTERNAL_TOKEN` environment variables).

## Commands / API / Configuration

### CLI subcommands (`cargo run -- <cmd>`)

| Subcommand | Purpose | Key parameters |
|--------|------|----------|
| `serve` | Start the HTTP sidecar service | (reads `BIND_ADDR` / `INTERNAL_TOKEN` from `.env`) |
| `load-rule` | Load a rule from file + run it through the verifier | `--rule-id <ID> --source <FILE>` |
| `dryrun` | Dry-run a loaded rule against the given context | `--rule-id <ID> --version <V> --ctx <JSON_FILE>` |
| `replay-audit` | Export a JSONL audit package to a file | `--rule-id <ID> --out <FILE>` |
| `healthz` | Health check | (none) |

### HTTP endpoints (requires `X-Internal-Token`)

| Method | Path | Purpose |
|------|------|----------|
| GET | `/healthz` | Health check (no auth required) |
| POST | `/rules` | Load rule → verifier → write into Draft state |
| POST | `/rules/{id}/dryrun` | Dry-run against a RuleContext (non-persistent) |
| POST | `/rules/{id}/publish` | Verified → DryRun → Published |
| POST | `/rules/{id}/rollback` | Published → Retired + reference the previous version |
| POST | `/execute` | Idempotent execution by request_id, returns ChargeDecision |
| GET | `/rules/{id}` | List all versions and their states |
| GET | `/audit/{id}?version=V` | Export JSONL audit package |

### Key configuration (`.env`)

| Variable | Default | Description |
|------|------|------|
| `BIND_ADDR` | `127.0.0.1:8080` | HTTP listen address |
| `DB_PATH` | `./data/sandbox.db` | SQLite path (auto-created) |
| `RULE_DIR` | `./rules` | Rule source directory |
| `HELPER_TIMEOUT_MS` | `200` | Per-helper call timeout |
| `MAX_INSNS` | `1000000` | Maximum instructions per rule |
| `MAX_CALL_DEPTH` | `8` | Maximum helper recursion depth |
| `INTERNAL_TOKEN` | `changeme` | Internal Bearer Token (must change in production) |

## Typical Scenarios

**Scenario 1 · Medical-insurance price adjustment goes live**
The pricing officer writes the newly issued medical-insurance pricing rule text into `tests/fixtures/sample_rule.charge.txt`, runs `cargo run -- load-rule --rule-id PR-2026-Q3 --source <FILE>`; after the verifier passes, the rule is in Draft state; then runs `dryrun` with the existing price catalog and insurance catalog to trial-compute, and once the amounts match, runs `publish` to push it to production. On the next HIS charge confirmation, the execute endpoint directly returns a recommended value tagged `adopted=true`, which the HIS main flow adopts.

**Scenario 2 · Package accumulation**
A checkup package needs five new sub-items; the pricing officer uses the bytecode builder (`HisAction::load_price` → `mul_percent` → `add` → `limit` → `exit`) to encode the rule; the verifier rejects it immediately if it touches any field outside the five whitelisted ones; once it passes, it goes live, and the next daily-settlement generation goes through the sandbox directly.

**Scenario 3 · Exception rollback**
After the insurance catalog is updated, the old rule's `insurance_category` field is blocked by the field whitelist; the verifier rejects, the `FailurePolicy` automatically rolls back to the previous Published version, and the audit log records "reason=FieldNotAllowed, field_id=insurance_category, fallback_to=v2"; the HIS main flow is unaffected.

## Output Sample

After a charge confirmation is executed, the HTTP response is as follows (amounts are in cents):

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

For the complete redacted audit-package sample, see [`docs/sample_audit.jsonl`](docs/sample_audit.jsonl) (10 redacted records covering 6 scenarios: charge / refund / alert / idempotent hit / field-out-of-bounds / helper timeout). For the full architecture and module closure-dimension anchoring, see [`docs/architecture.md`](docs/architecture.md).

## Architecture and Data Flow

```
┌──────────────────────────────────────────────────────────┐
│  HIS main flow (registration & charging / charge         │
│  confirmation / daily settlement)                        │
└───────────────────────┬──────────────────────────────────┘
                        │ HTTPS (X-Internal-Token)
                        ▼
┌──────────────────────────────────────────────────────────┐
│  axum HTTP sidecar service                                │
│  ┌─────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐ │
│  │ /rules  │ │ /execute │ │ /publish │ │ /rollback    │ │
│  │ /dryrun │ │ (idempot.)│ │ /audit   │ │ /healthz     │ │
│  └────┬────┘ └────┬─────┘ └────┬─────┘ └──────┬───────┘ │
│       │           │            │              │          │
│       ▼           ▼            ▼              ▼          │
│  ┌────────────────────────────────────────────────────┐  │
│  │  Rule five-state machine (Draft→Verified→DryRun→  │  │
│  │                Published→Retired) + prev_version    │  │
│  │                       chain                         │  │
│  └─────────────────────────┬──────────────────────────┘  │
│                            ▼                             │
│  ┌────────────────────────────────────────────────────┐  │
│  │  Bytecode sandbox execution engine                  │  │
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
       │  Price  │    │ Insurance│    │ Prepayment / │
       │ Catalog │    │ Catalog  │    │   Audit      │
       │ (trait) │    │ (trait)  │    │ (SQLite JSONL)│
       └─────────┘    └──────────┘    └──────────────┘
```

Closure-dimension mapping: `authoritative source` = Price / Insurance catalog trait; `state machine` = five-state RuleStatus; `write-back` = ChargeDecision.adopted tag; `integration surface` = HTTP X-Internal-Token; `audit` = audit_traces table + JSONL export; `idempotency` = RequestId→Response persisted in DB.

## Security and Compliance Boundaries

- **Sandbox cannot write business data**: This system does not modify the HIS main database directly; every `ChargeDecision` is a **recommended value** tagged `adopted=true` and adopted by the HIS main flow; out-of-scope overrides go through a manual-confirmation channel.
- **Field whitelist**: Rules can only access declared field IDs (patient_category / visit_type / item_category / price_version / insurance_category / prepayment_balance); any access to a field not on the whitelist is immediately rejected by the verifier with a suggestion to add it.
- **Rollback boundary**: Rollback is not allowed to resurrect an already-Retired version directly; it must go through load → verify → publish again, avoiding any grey path that bypasses publishing.
- **Audit trail**: Every execution records the bytecode hash, helper call counts, adoption/overridden flag, and full operator trail; the exported JSONL can be checked directly by HIS internal audit or medical-insurance inspections.

## Project Structure

```
his-pricing-rule-sandbox/
├── Cargo.toml              # Dependency manifest (axum / tokio / serde / rusqlite / clap 4 ...)
├── Cargo.lock
├── README.md               # This file (Chinese)
├── README_EN.md            # English version (generated in Phase 5)
├── LICENSE                 # MIT
├── qrcode.jpg              # WeChat QR code (used by the follow section)
├── .env.example            # Configuration example
├── .gitignore              # Excludes .env / target / data / logs / score.json etc.
├── src/                    # Business source code (filled by subsequent Phase 4 tasks)
│   ├── main.rs
│   ├── lib.rs
│   ├── ids.rs / context.rs
│   ├── bytecode/           # 8-byte fixed-width instructions + assembler / disassembler
│   ├── engine/             # verifier / interpreter / field whitelist
│   ├── helpers/            # Controlled helper registry + business implementations
│   ├── adapters/           # PriceService / InsuranceCatalog / SettlementService traits
│   ├── store/              # SQLite persistence + state machine
│   ├── api/                # axum HTTP endpoints
│   ├── cli/                # clap 4 CLI subcommands
│   └── config.rs
├── tests/                  # Unit / integration / golden tests
│   ├── fixtures/           # Redacted sample price catalog / insurance catalog / rule text
│   ├── golden_bytecode.rs
│   ├── verifier_reject.rs
│   ├── engine_e2e.rs
│   └── http_api.rs
├── docs/                   # Architecture docs and sample audit package
│   ├── architecture.md
│   └── sample_audit.jsonl
└── scripts/
    ├── demo.sh             # One-command closed-loop demo: load → trial → publish → execute → rollback → audit
    ├── task14-smoke.sh     # task 14 endpoint smoke test
    └── task28-auth-smoke.sh # task 28 auth layer smoke test
```

## License

MIT

---

## Follow Us

Scan the QR code to follow our official account for updates and community access:

![Follow Us](qrcode.jpg)