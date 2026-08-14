#!/usr/bin/env bash
# demo.sh — 一键演示脚本（闭环：装 → 试 → 发 → 执 → 回退 → 导出审计）
#
# 该脚本为 README 「快速开始」的实操版本：
#   cargo build --release → serve & → 装规则 → 试运行 → 发布 → 执行
#                     → 回退 → 导出审计 JSONL → kill 服务
#
# 任何一步失败立即退出并 kill 后台 serve（set -e + trap cleanup EXIT）。

set -euo pipefail

# ---------------------------------------------------------------------------
# 0. 配置（可被环境变量覆盖）
# ---------------------------------------------------------------------------
BIND="${BIND_ADDR:-127.0.0.1:18131}"
TOKEN="${INTERNAL_TOKEN:-demo-token-abc123}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
LOG_DIR="$PROJECT_DIR/logs"
mkdir -p "$LOG_DIR"
LOG_FILE="$LOG_DIR/demo.log"
AUDIT_FILE="${AUDIT_FILE:-/tmp/demo_audit.jsonl}"

export PATH="$HOME/.cargo/bin:$PATH"

cd "$PROJECT_DIR"

echo "[demo] BIND=$BIND  TOKEN=$TOKEN" | tee "$LOG_FILE"
echo "[demo] PROJECT_DIR=$PROJECT_DIR" | tee -a "$LOG_FILE"

# ---------------------------------------------------------------------------
# 1. cargo build --release
# ---------------------------------------------------------------------------
echo "" | tee -a "$LOG_FILE"
echo "[demo] === step 1/16: cargo build --release ===" | tee -a "$LOG_FILE"
if ! cargo build --release 2>>"$LOG_FILE"; then
    echo "[FAIL] cargo build --release 失败，日志：$LOG_FILE" | tee -a "$LOG_FILE"
    exit 1
fi
echo "[OK] cargo build --release 通过" | tee -a "$LOG_FILE"

# ---------------------------------------------------------------------------
# 2. 启动 serve（后台）
# ---------------------------------------------------------------------------
echo "" | tee -a "$LOG_FILE"
echo "[demo] === step 2/16: 启动 serve ===" | tee -a "$LOG_FILE"

DB_PATH="./data/demo.db" \
INTERNAL_TOKEN="$TOKEN" \
BIND_ADDR="$BIND" \
HELPER_TIMEOUT_MS=200 \
MAX_INSNS=1000000 \
MAX_CALL_DEPTH=8 \
RUST_LOG=info \
cargo run --release --quiet -- serve >>"$LOG_FILE" 2>&1 &
SERVER_PID=$!
echo "[demo] serve pid=$SERVER_PID  log=$LOG_FILE" | tee -a "$LOG_FILE"

cleanup() {
    local exit_code=$?
    if kill -0 "$SERVER_PID" 2>/dev/null; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -f "$PROJECT_DIR/data/demo.db" \
          "$PROJECT_DIR/data/demo.db-wal" \
          "$PROJECT_DIR/data/demo.db-shm"
    if [ "$exit_code" -ne 0 ]; then
        echo "[demo] 异常退出（exit_code=${exit_code}），serve 已 kill" | tee -a "$LOG_FILE" >&2
    fi
    exit "$exit_code"
}
trap cleanup EXIT INT TERM

# 等服务就绪（最多 30 秒）
READY=0
for i in $(seq 1 60); do
    if curl -sS -o /dev/null "http://$BIND/healthz" 2>/dev/null; then
        READY=1
        echo "[OK] 服务就绪（第 $i 次轮询，bind=${BIND}）" | tee -a "$LOG_FILE"
        break
    fi
    sleep 0.5
done
if [ "$READY" -ne 1 ]; then
    echo "[FAIL] 服务启动超时（30 秒内 /healthz 无响应），日志：$LOG_FILE" | tee -a "$LOG_FILE" >&2
    tail -40 "$LOG_FILE" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# 3. 测试 fixture 与 UUID
# ---------------------------------------------------------------------------
RULE_ID="11111111-1111-1111-1111-111111111111"
REQ_ID_V1="22222222-2222-2222-2222-222222222221"
REQ_ID_V2="22222222-2222-2222-2222-222222222222"
REQ_ID_V1_AFTER="44444444-4444-4444-4444-444444444444"
REQ_ID_V2_AFTER="33333333-3333-3333-3333-333333333333"
ALLOW_FIELDS='[2,3,4,5]'

# v1 bytecode: load_price r1 + add r0 + limit r0 + exit r0
#   含义：取 item_code × 10 分；stub_price = item_code * 10
#   执行结果：item_code=1001 → 10010 分（即 ¥100.10）
# 字节布局：8 字节定长指令序列 = 16 hex chars × 4 = 64 hex chars
#   20 01 00 00 02 00 00 00  = OP_LOAD_PRICE  r1, imm=2
#   23 10 00 00 00 00 00 00  = OP_ADD         r0, src=r1
#   24 00 00 00 40 42 0F 00  = OP_LIMIT       r0, cap=1_000_000（verifier 上限）
#   90 00 00 00 00 00 00 00  = OP_EXIT        r0
V1_HEX="200100000200000023100000000000002400000040420f009000000000000000"

# v2 bytecode: load_price r1 + mul_percent(80%) + limit r0 + exit r0
#   含义：取价 × 80%；执行结果：10010 × 0.8 = 8008 分（即 ¥80.08）
#   20 01 00 00 02 00 00 00  = OP_LOAD_PRICE  r1, imm=2
#   22 10 00 00 50 00 00 00  = OP_MUL_PERCENT r0, src=r1, percent=80
#   24 00 00 00 40 42 0F 00  = OP_LIMIT       r0, cap=1_000_000
#   90 00 00 00 00 00 00 00  = OP_EXIT        r0
V2_HEX="200100000200000022100000500000002400000040420f009000000000000000"

# 业务上下文（charge 形态）
CTX='{"kind":"charge","visit_id":70001,"item_code":1001,"price_version":7,"insurance_category":1,"prepayment":0}'

# 通用步骤执行器：失败立即 exit 0（已被 trap 接住）
run_step() {
    local step_no="$1"
    local label="$2"
    local expected="$3"
    shift 3
    local resp http_code body
    resp=$(curl -sS -w '\n%{http_code}' "$@")
    http_code=$(echo "$resp" | tail -n1)
    body=$(echo "$resp" | sed '$d')

    echo "" | tee -a "$LOG_FILE"
    echo "[demo] === step $step_no/16: $label ===" | tee -a "$LOG_FILE"
    if [ "$http_code" = "$expected" ]; then
        echo "[OK] $label → HTTP $http_code" | tee -a "$LOG_FILE"
        # 提取 amount_cents（如有）以便终端可见
        local amount
        amount=$(echo "$body" | grep -oE '"amount_cents"[[:space:]]*:[[:space:]]*-?[0-9]+' | head -1 || true)
        if [ -n "$amount" ]; then
            echo "    amount: $amount" | tee -a "$LOG_FILE"
        fi
        echo "    body:   $body" | tee -a "$LOG_FILE"
    else
        echo "[FAIL] $label → HTTP $http_code (期望 $expected)" | tee -a "$LOG_FILE" >&2
        echo "    body:   $body" | tee -a "$LOG_FILE" >&2
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# 4. 装 v1
# ---------------------------------------------------------------------------
run_step 4 "POST /rules 装载 v1" 200 \
    -X POST "http://$BIND/rules" \
    -H "X-Internal-Token: $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "{\"rule_id\":\"$RULE_ID\",\"version\":1,\"source_hex\":\"$V1_HEX\",\"allow_fields\":$ALLOW_FIELDS,\"author\":\"demo-wujiayi\"}"

# ---------------------------------------------------------------------------
# 5. 试运行 v1
# ---------------------------------------------------------------------------
run_step 5 "POST /rules/{id}/dryrun v1" 200 \
    -X POST "http://$BIND/rules/$RULE_ID/dryrun" \
    -H "X-Internal-Token: $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "{\"version\":1,\"allow_fields\":$ALLOW_FIELDS,\"context\":$CTX}"

# ---------------------------------------------------------------------------
# 6. 发布 v1
# ---------------------------------------------------------------------------
run_step 6 "POST /rules/{id}/publish v1" 200 \
    -X POST "http://$BIND/rules/$RULE_ID/publish" \
    -H "X-Internal-Token: $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "{\"version\":1,\"allow_fields\":$ALLOW_FIELDS}"

# ---------------------------------------------------------------------------
# 7. 执行 v1（request_id 幂等键 1）
# ---------------------------------------------------------------------------
run_step 7 "POST /execute v1 (request_id=REQ_V1)" 200 \
    -X POST "http://$BIND/execute" \
    -H "X-Internal-Token: $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "{\"request_id\":\"$REQ_ID_V1\",\"rule_id\":\"$RULE_ID\",\"version\":1,\"allow_fields\":$ALLOW_FIELDS,\"baseline_cents\":0,\"context\":$CTX}"

# ---------------------------------------------------------------------------
# 8. 装 v2（同一 rule_id）
# ---------------------------------------------------------------------------
run_step 8 "POST /rules 装载 v2" 200 \
    -X POST "http://$BIND/rules" \
    -H "X-Internal-Token: $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "{\"rule_id\":\"$RULE_ID\",\"version\":2,\"source_hex\":\"$V2_HEX\",\"allow_fields\":$ALLOW_FIELDS,\"author\":\"demo-wujiayi\"}"

# ---------------------------------------------------------------------------
# 9. 试运行 v2
# ---------------------------------------------------------------------------
run_step 9 "POST /rules/{id}/dryrun v2" 200 \
    -X POST "http://$BIND/rules/$RULE_ID/dryrun" \
    -H "X-Internal-Token: $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "{\"version\":2,\"allow_fields\":$ALLOW_FIELDS,\"context\":$CTX}"

# ---------------------------------------------------------------------------
# 10. 发布 v2
# ---------------------------------------------------------------------------
run_step 10 "POST /rules/{id}/publish v2" 200 \
    -X POST "http://$BIND/rules/$RULE_ID/publish" \
    -H "X-Internal-Token: $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "{\"version\":2,\"allow_fields\":$ALLOW_FIELDS}"

# ---------------------------------------------------------------------------
# 11. 执行 v2（不同 request_id）
# ---------------------------------------------------------------------------
run_step 11 "POST /execute v2 (request_id=REQ_V2)" 200 \
    -X POST "http://$BIND/execute" \
    -H "X-Internal-Token: $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "{\"request_id\":\"$REQ_ID_V2\",\"rule_id\":\"$RULE_ID\",\"version\":2,\"allow_fields\":$ALLOW_FIELDS,\"baseline_cents\":0,\"context\":$CTX}"

# ---------------------------------------------------------------------------
# 12. 回退 v2 → v1（v2 转 Retired；prev_version=1）
# ---------------------------------------------------------------------------
run_step 12 "POST /rules/{id}/rollback v2→v1" 200 \
    -X POST "http://$BIND/rules/$RULE_ID/rollback" \
    -H "X-Internal-Token: $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "{\"current_version\":2,\"target_version\":1,\"operator\":\"demo-wujiayi\"}"

# ---------------------------------------------------------------------------
# 13. execute v2 应被拒收（v2 已是 Retired；409 version_conflict）
# ---------------------------------------------------------------------------
run_step 13 "POST /execute v2 (期望 409 — v2 Retired)" 409 \
    -X POST "http://$BIND/execute" \
    -H "X-Internal-Token: $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "{\"request_id\":\"$REQ_ID_V2_AFTER\",\"rule_id\":\"$RULE_ID\",\"version\":2,\"allow_fields\":$ALLOW_FIELDS,\"baseline_cents\":0,\"context\":$CTX}"

# ---------------------------------------------------------------------------
# 14. execute v1 仍然可用（v1 仍是 Published；prev_version 链路生效）
# ---------------------------------------------------------------------------
run_step 14 "POST /execute v1 (回退后仍可用)" 200 \
    -X POST "http://$BIND/execute" \
    -H "X-Internal-Token: $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "{\"request_id\":\"$REQ_ID_V1_AFTER\",\"rule_id\":\"$RULE_ID\",\"version\":1,\"allow_fields\":$ALLOW_FIELDS,\"baseline_cents\":0,\"context\":$CTX}"

# ---------------------------------------------------------------------------
# 15. GET /audit/{rule_id} 导出 JSONL 审计包
# ---------------------------------------------------------------------------
echo "" | tee -a "$LOG_FILE"
echo "[demo] === step 15/16: GET /audit/{rule_id} 导出 JSONL ===" | tee -a "$LOG_FILE"
rm -f "$AUDIT_FILE"
HTTP_CODE=$(curl -sS -o "$AUDIT_FILE" -w '%{http_code}' \
    "http://$BIND/audit/$RULE_ID" \
    -H "X-Internal-Token: $TOKEN")
if [ "$HTTP_CODE" != "200" ]; then
    echo "[FAIL] GET /audit → HTTP $HTTP_CODE（期望 200）" | tee -a "$LOG_FILE" >&2
    exit 1
fi
LINES=$(wc -l < "$AUDIT_FILE" | tr -d ' ')
BYTES=$(wc -c < "$AUDIT_FILE" | tr -d ' ')
echo "[OK] GET /audit → HTTP 200, JSONL 文件 $LINES 行 / $BYTES 字节" | tee -a "$LOG_FILE"
echo "    路径：$AUDIT_FILE" | tee -a "$LOG_FILE"
echo "    前 3 行（脱敏样例）：" | tee -a "$LOG_FILE"
head -3 "$AUDIT_FILE" | sed 's/^/      /' | tee -a "$LOG_FILE"

# ---------------------------------------------------------------------------
# 16. GET /rules/{rule_id} 列出版本与状态（应见 v1=Published, v2=Retired）
# ---------------------------------------------------------------------------
echo "" | tee -a "$LOG_FILE"
echo "[demo] === step 16/16: GET /rules/{rule_id} 列出全部版本 ===" | tee -a "$LOG_FILE"
HTTP_CODE=$(curl -sS -o /tmp/demo_versions.json -w '%{http_code}' \
    "http://$BIND/rules/$RULE_ID" \
    -H "X-Internal-Token: $TOKEN")
if [ "$HTTP_CODE" != "200" ]; then
    echo "[FAIL] GET /rules → HTTP $HTTP_CODE" | tee -a "$LOG_FILE" >&2
    exit 1
fi
echo "[OK] GET /rules → HTTP 200" | tee -a "$LOG_FILE"
echo "    body: $(cat /tmp/demo_versions.json)" | tee -a "$LOG_FILE"

# ---------------------------------------------------------------------------
# 收尾
# ---------------------------------------------------------------------------
echo "" | tee -a "$LOG_FILE"
echo "[demo] ============================================" | tee -a "$LOG_FILE"
echo "[demo] 全部 16 步通过" | tee -a "$LOG_FILE"
echo "[demo] 闭环：装 v1 → 试 → 发 → 执 → 装 v2 → 试 → 发 → 执 → 回退 → 拒收 v2 → 仍可执 v1 → 导出审计" | tee -a "$LOG_FILE"
echo "[demo] serve 即将被 trap cleanup kill..." | tee -a "$LOG_FILE"
echo "[demo] 完整日志：$LOG_FILE" | tee -a "$LOG_FILE"
echo "[demo] 审计 JSONL：$AUDIT_FILE" | tee -a "$LOG_FILE"
echo "[demo] ============================================" | tee -a "$LOG_FILE"

# 显式正常退出（trap 仍会执行，但 exit_code=0）
exit 0