#!/usr/bin/env bash
# task 14 烟雾测试：启动 axum 服务（smoke_server），curl 跑 8 个用例验证
# 装→试 路径的 200 / 4xx 错误语义。
#
# 用法：bash scripts/task14-smoke.sh
# 退出码：0 = 全通过；非 0 = 至少一步失败。

set -euo pipefail

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
ROOT_DIR="$( cd "${SCRIPT_DIR}/.." && pwd )"
ROUND_DIR="$( cd "${ROOT_DIR}/.." && pwd )"

# 把 cargo 加入 PATH（macOS 上默认不在 PATH 里）
export PATH="/Users/kamini/.cargo/bin:${PATH:-}"

PORT="${PORT:-18099}"
BASE="http://127.0.0.1:${PORT}"

LOG_DIR="${ROUND_DIR}/logs"
mkdir -p "${LOG_DIR}"
LOG_FILE="${LOG_DIR}/task14-smoke.log"

cd "${ROOT_DIR}"

# 1. 启动服务（用绝对路径避免 PATH 问题）
cargo build --bin smoke_server --quiet 2>&1 | tail -5 || {
  echo "❌ 编译失败"
  exit 1
}

DB_PATH="${ROOT_DIR}/data/smoke.db"
BIND_ADDR="127.0.0.1:${PORT}" \
  DB_PATH="${DB_PATH}" \
  "${ROOT_DIR}/target/debug/smoke_server" >"${LOG_FILE}" 2>&1 &
SERVER_PID=$!

# 给服务 2 秒启动时间
for i in 1 2 3 4 5 6 7 8 9 10; do
  if curl -fsS "${BASE}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

cleanup() {
  if kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

RID=$(python3 -c "import uuid;print(uuid.uuid4())")
PASS=0
FAIL=0

assert_status() {
  local name="$1"
  local expect="$2"
  local actual="$3"
  local body="$4"
  if [[ "${actual}" == "${expect}" ]]; then
    echo "  ✅ [${name}] ${actual} (期望 ${expect})"
    PASS=$((PASS+1))
  else
    echo "  ❌ [${name}] ${actual} (期望 ${expect}) body=${body}"
    FAIL=$((FAIL+1))
  fi
}

assert_body_contains() {
  local name="$1"
  local needle="$2"
  local body="$3"
  if grep -q "${needle}" <<<"${body}"; then
    echo "    ✓ body 含 '${needle}'"
  else
    echo "    ❌ body 缺 '${needle}'"
    FAIL=$((FAIL+1))
  fi
}

# ===== 1. healthz =====
echo "[1] GET /healthz"
RESP=$(curl -sS -w "\n%{http_code}" "${BASE}/healthz")
BODY=$(sed '$d' <<<"${RESP}")
CODE=$(tail -n 1 <<<"${RESP}")
assert_status "healthz" 200 "${CODE}" "${BODY}"

# ===== 2. POST /rules 合法字节码 → 200 =====
echo "[2] POST /rules 合法"
# 3 条指令 × 8 字节 = 24 字节 = 48 hex chars:
#   OP_LOAD_PRICE r0 imm=2 (取价字段 item_code, imm=2 小端 = 02 00 00 00)
#   OP_MUL_PERCENT r0 imm=80 (80%, imm=80 小端 = 50 00 00 00)
#   OP_EXIT r0 imm=0
VALID_HEX="200000000200000022000000500000009000000000000000"
BODY_JSON="{\"rule_id\":\"${RID}\",\"version\":1,\"source_hex\":\"${VALID_HEX}\",\"allow_fields\":[2,3,4],\"author\":\"smoke\"}"
RESP=$(curl -sS -w "\n%{http_code}" -X POST "${BASE}/rules" -H "content-type: application/json" -d "${BODY_JSON}")
BODY=$(sed '$d' <<<"${RESP}")
CODE=$(tail -n 1 <<<"${RESP}")
assert_status "POST /rules valid" 200 "${CODE}" "${BODY}"
assert_body_contains "POST /rules valid" '"status":"Draft"' "${BODY}"

# ===== 3. POST /rules 非法 hex → 400 bad_request =====
echo "[3] POST /rules malformed hex"
BODY_JSON="{\"rule_id\":\"$(python3 -c 'import uuid;print(uuid.uuid4())')\",\"version\":1,\"source_hex\":\"ZZZZ\",\"allow_fields\":[2]}"
RESP=$(curl -sS -w "\n%{http_code}" -X POST "${BASE}/rules" -H "content-type: application/json" -d "${BODY_JSON}")
BODY=$(sed '$d' <<<"${RESP}")
CODE=$(tail -n 1 <<<"${RESP}")
assert_status "POST /rules malformed_hex" 400 "${CODE}" "${BODY}"
assert_body_contains "POST /rules malformed_hex" '"error_code":"bad_request"' "${BODY}"

# ===== 4. POST /rules 未 EXIT → 422 verifier_reject =====
echo "[4] POST /rules no EXIT"
# 2 条指令：取价 + 按比例（缺 EXIT 收尾）
BAD_HEX="20000000020000002200000050000000"
BODY_JSON="{\"rule_id\":\"$(python3 -c 'import uuid;print(uuid.uuid4())')\",\"version\":1,\"source_hex\":\"${BAD_HEX}\",\"allow_fields\":[2]}"
RESP=$(curl -sS -w "\n%{http_code}" -X POST "${BASE}/rules" -H "content-type: application/json" -d "${BODY_JSON}")
BODY=$(sed '$d' <<<"${RESP}")
CODE=$(tail -n 1 <<<"${RESP}")
assert_status "POST /rules no_exit" 422 "${CODE}" "${BODY}"
assert_body_contains "POST /rules no_exit" '"error_code":"verifier_reject"' "${BODY}"

# ===== 5. POST /rules 字段白名单外 → 422 field_not_allowed =====
echo "[5] POST /rules field outside allowlist"
BODY_JSON="{\"rule_id\":\"$(python3 -c 'import uuid;print(uuid.uuid4())')\",\"version\":1,\"source_hex\":\"${VALID_HEX}\",\"allow_fields\":[3,4]}"
RESP=$(curl -sS -w "\n%{http_code}" -X POST "${BASE}/rules" -H "content-type: application/json" -d "${BODY_JSON}")
BODY=$(sed '$d' <<<"${RESP}")
CODE=$(tail -n 1 <<<"${RESP}")
assert_status "POST /rules field_outside" 422 "${CODE}" "${BODY}"
assert_body_contains "POST /rules field_outside" '"error_code":"field_not_allowed"' "${BODY}"

# ===== 6. POST /rules/{RID}/dryrun → 200 =====
echo "[6] POST /dryrun"
BODY_JSON="{\"version\":1,\"context\":{\"kind\":\"charge\",\"visit_id\":70001,\"item_code\":1001,\"price_version\":7,\"insurance_category\":1,\"prepayment\":50000},\"allow_fields\":[2,3,4]}"
RESP=$(curl -sS -w "\n%{http_code}" -X POST "${BASE}/rules/${RID}/dryrun" -H "content-type: application/json" -d "${BODY_JSON}")
BODY=$(sed '$d' <<<"${RESP}")
CODE=$(tail -n 1 <<<"${RESP}")
assert_status "POST /dryrun" 200 "${CODE}" "${BODY}"
assert_body_contains "POST /dryrun" '"status":"DryRun"' "${BODY}"

# ===== 7. POST /rules/{unknown}/dryrun → 404 =====
echo "[7] POST /dryrun unknown rule"
UNK_RID=$(python3 -c 'import uuid;print(uuid.uuid4())')
RESP=$(curl -sS -w "\n%{http_code}" -X POST "${BASE}/rules/${UNK_RID}/dryrun" -H "content-type: application/json" -d "${BODY_JSON}")
BODY=$(sed '$d' <<<"${RESP}")
CODE=$(tail -n 1 <<<"${RESP}")
assert_status "POST /dryrun unknown" 404 "${CODE}" "${BODY}"
assert_body_contains "POST /dryrun unknown" '"error_code":"not_found"' "${BODY}"

# ===== 8. POST /dryrun repeat → 409 version_conflict =====
echo "[8] POST /dryrun repeat (already DryRun)"
RESP=$(curl -sS -w "\n%{http_code}" -X POST "${BASE}/rules/${RID}/dryrun" -H "content-type: application/json" -d "${BODY_JSON}")
BODY=$(sed '$d' <<<"${RESP}")
CODE=$(tail -n 1 <<<"${RESP}")
assert_status "POST /dryrun repeat" 409 "${CODE}" "${BODY}"
assert_body_contains "POST /dryrun repeat" '"error_code":"version_conflict"' "${BODY}"

# ===== 9. POST /rules 重复 (rule_id, version) → 409 =====
echo "[9] POST /rules duplicate (rule_id, version)"
BODY_JSON="{\"rule_id\":\"${RID}\",\"version\":1,\"source_hex\":\"${VALID_HEX}\",\"allow_fields\":[2,3,4]}"
RESP=$(curl -sS -w "\n%{http_code}" -X POST "${BASE}/rules" -H "content-type: application/json" -d "${BODY_JSON}")
BODY=$(sed '$d' <<<"${RESP}")
CODE=$(tail -n 1 <<<"${RESP}")
assert_status "POST /rules duplicate" 409 "${CODE}" "${BODY}"
assert_body_contains "POST /rules duplicate" '"error_code":"version_conflict"' "${BODY}"

echo
echo "================================================="
echo "PASS=${PASS}  FAIL=${FAIL}"
echo "日志: ${LOG_FILE}"
echo "================================================="

if [[ "${FAIL}" -gt 0 ]]; then
  exit 1
fi
echo "✅ smoke: 全通过"