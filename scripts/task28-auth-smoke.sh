#!/usr/bin/env bash
# task 28 鉴权端到端冒烟测试：
# - 启动 serve 后端
# - /healthz 无 token → 200
# - /rules 无 token → 401
# - /rules 错 token → 401
# - /rules 正 token → 4xx/5xx 但 NOT 401（业务路径）

set -euo pipefail

BIND="${BIND_ADDR:-127.0.0.1:18128}"
TOKEN="${INTERNAL_TOKEN:-smoke-token-1234}"
WRONG_TOKEN="wrong-token-9999"
LOG_DIR="$(dirname "$0")/../logs"
mkdir -p "$LOG_DIR"
LOG_FILE="$LOG_DIR/task28-auth-smoke.log"

export PATH="$HOME/.cargo/bin:$PATH"

cd "$(dirname "$0")/.."

echo "[task28-auth-smoke] BIND=$BIND  TOKEN=$TOKEN" | tee "$LOG_FILE"

# 启动 serve（后台），token 由环境注入
INTERNAL_TOKEN="$TOKEN" \
BIND_ADDR="$BIND" \
DB_PATH="./data/task28-smoke.db" \
HELPER_TIMEOUT_MS=200 \
MAX_INSNS=1000000 \
MAX_CALL_DEPTH=8 \
RUST_LOG=info \
cargo run --quiet -- serve >>"$LOG_FILE" 2>&1 &
SERVER_PID=$!

cleanup() {
    if kill -0 "$SERVER_PID" 2>/dev/null; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -f ./data/task28-smoke.db ./data/task28-smoke.db-wal ./data/task28-smoke.db-shm
}
trap cleanup EXIT

# 等服务就绪（最多 30 秒）
for i in $(seq 1 60); do
    if curl -sS -o /dev/null "http://$BIND/healthz" 2>/dev/null; then
        echo "[task28-auth-smoke] 服务就绪（第 $i 次轮询）" | tee -a "$LOG_FILE"
        break
    fi
    sleep 0.5
done

if ! curl -sS -o /dev/null "http://$BIND/healthz" 2>/dev/null; then
    echo "[task28-auth-smoke] 启动超时" | tee -a "$LOG_FILE"
    cat "$LOG_FILE"
    exit 1
fi

pass=0
fail=0

check_status() {
    local label="$1"
    local expected="$2"
    local actual="$3"
    if [ "$actual" = "$expected" ]; then
        echo "  [OK] $label → HTTP $actual" | tee -a "$LOG_FILE"
        pass=$((pass + 1))
    else
        echo "  [FAIL] $label → HTTP $actual (期望 $expected)" | tee -a "$LOG_FILE"
        fail=$((fail + 1))
    fi
}

# 1) /healthz 不需要 token
status=$(curl -sS -o /dev/null -w '%{http_code}' "http://$BIND/healthz" || true)
check_status "/healthz 无 token" "200" "$status"

# 2) /rules 无 token → 401
status=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "http://$BIND/rules" \
    -H 'Content-Type: application/json' \
    -d '{"rule_id":"r1","version":1,"source_hex":"","allow_fields":[]}' || true)
check_status "/rules 无 token" "401" "$status"

# 3) /rules 错 token → 401
status=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "http://$BIND/rules" \
    -H 'Content-Type: application/json' \
    -H "X-Internal-Token: $WRONG_TOKEN" \
    -d '{"rule_id":"r1","version":1,"source_hex":"","allow_fields":[]}' || true)
check_status "/rules 错 token" "401" "$status"

# 4) /rules 正 token + 空字节码 → 业务层拒收（非 401）
status=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "http://$BIND/rules" \
    -H 'Content-Type: application/json' \
    -H "X-Internal-Token: $TOKEN" \
    -d '{"rule_id":"r1","version":1,"source_hex":"","allow_fields":[]}' || true)
case "$status" in
    4[0-9][0-9]|5[0-9][0-9])
        echo "  [OK] /rules 正 token 业务拒收 → HTTP $status（非 401）" | tee -a "$LOG_FILE"
        pass=$((pass + 1))
        ;;
    *)
        echo "  [FAIL] /rules 正 token → HTTP $status（期望业务拒收）" | tee -a "$LOG_FILE"
        fail=$((fail + 1))
        ;;
esac

echo "" | tee -a "$LOG_FILE"
echo "[task28-auth-smoke] pass=$pass  fail=$fail" | tee -a "$LOG_FILE"
if [ "$fail" -gt 0 ]; then
    exit 1
fi