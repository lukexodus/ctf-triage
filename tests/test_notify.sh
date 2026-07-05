#!/usr/bin/env bash
# tests/test_notify.sh
# Verification suite for TASK-CORE-006 notify library.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Ensure notify.sh is executable
chmod +x "${PROJECT_ROOT}/lib/notify.sh"

echo "=== Running Notify Tests ==="

# 1. Test notify.sh directly with WEBHOOK_URL unset
echo "1. Testing notify.sh with unset WEBHOOK_URL (exits cleanly, no webhook sent)"
unset WEBHOOK_URL
bash "${PROJECT_ROOT}/lib/notify.sh" "info" "Test message with unset WEBHOOK_URL"
echo "[OK] Clean exit"

# 2. Test notify.sh with mock webhook server to verify payload format
echo ""
echo "2. Testing notify.sh with a local mock webhook server to verify payload format"
MOCK_PORT=18080
WEBHOOK_URL="http://127.0.0.1:${MOCK_PORT}/webhook"
export WEBHOOK_URL

# Start a simple netcat listener in the background to capture the POST request
NC_OUT=$(mktemp)
# nc -l -p PORT -q 1 (exit after 1s of EOF) or timeout nc
# We use a timeout to avoid hangs
timeout 5 nc -l -p "$MOCK_PORT" > "$NC_OUT" 2>/dev/null &
NC_PID=$!
sleep 0.5 # wait for nc to start

# Fire the notification
bash "${PROJECT_ROOT}/lib/notify.sh" "flag" "FLAG{mock_test_flag}"

# Wait for netcat to finish
wait $NC_PID || true

echo "Captured webhook HTTP request:"
cat "$NC_OUT"

# Verify content format: {"content": "**CTF Triage [flag]**: FLAG{mock_test_flag}"}
if grep -q '"content": "\*\*CTF Triage \[flag\]\*\*: FLAG{mock_test_flag}"' "$NC_OUT"; then
    echo "[OK] Webhook payload format matches Discord standard exactly"
else
    echo "[FAIL] Webhook payload format mismatch"
    exit 1
fi
rm -f "$NC_OUT"

# 3. Test notify.sh loading config file
echo ""
echo "3. Testing notify.sh loading configuration from config/notify.conf"
# Backup existing notify.conf if any
CONF_FILE="${PROJECT_ROOT}/config/notify.conf"
CONF_BAK="${PROJECT_ROOT}/config/notify.conf.bak"
if [[ -f "$CONF_FILE" ]]; then
    mv "$CONF_FILE" "$CONF_BAK"
fi

# Write a temporary notify.conf with mock WEBHOOK_URL
cat > "$CONF_FILE" <<CONF
# Mock configuration for testing
WEBHOOK_URL="http://127.0.0.1:${MOCK_PORT}/conf-webhook"
CONF

# Unset WEBHOOK_URL from environment so it has to load it from notify.conf
unset WEBHOOK_URL

NC_OUT=$(mktemp)
timeout 5 nc -l -p "$MOCK_PORT" > "$NC_OUT" 2>/dev/null &
NC_PID=$!
sleep 0.5

# Fire notification (should read from conf file)
bash "${PROJECT_ROOT}/lib/notify.sh" "error" "Mock error loading config"

wait $NC_PID || true

echo "Captured config-based webhook HTTP request:"
cat "$NC_OUT"

if grep -q '/conf-webhook' "$NC_OUT"; then
    echo "[OK] notify.sh successfully loaded WEBHOOK_URL from config/notify.conf"
else
    echo "[FAIL] notify.sh failed to load config/notify.conf"
    # Restore config
    if [[ -f "$CONF_BAK" ]]; then
        mv "$CONF_BAK" "$CONF_FILE"
    fi
    exit 1
fi

# Restore config
if [[ -f "$CONF_BAK" ]]; then
    mv "$CONF_BAK" "$CONF_FILE"
else
    rm -f "$CONF_FILE"
fi
rm -f "$NC_OUT"

# 4. Test integration: runner.sh triggering notify.sh on exit 1
echo ""
echo "4. Testing runner.sh triggering notify.sh on exit 1"
# Create a dummy module that exits 1
DUMMY_MOD="${PROJECT_ROOT}/lib/dummy_error_mod.sh"
cat > "$DUMMY_MOD" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
chmod +x "$DUMMY_MOD"

# Set up mock webhook
MOCK_PORT=18080
export WEBHOOK_URL="http://127.0.0.1:${MOCK_PORT}/runner-webhook"

NC_OUT=$(mktemp)
timeout 5 nc -l -p "$MOCK_PORT" > "$NC_OUT" 2>/dev/null &
NC_PID=$!
sleep 0.5

# Run dummy module through runner.sh (Simple Dispatch mode)
echo "Running runner.sh on dummy module..."
bash "${PROJECT_ROOT}/lib/runner.sh" "$DUMMY_MOD" "test-challenge" "/tmp/test-loot" || true

wait $NC_PID || true

echo "Captured runner error webhook HTTP request:"
cat "$NC_OUT"

if grep -q 'Module dummy_error_mod failed' "$NC_OUT"; then
    echo "[OK] runner.sh correctly triggered notify.sh on exit 1"
else
    echo "[FAIL] runner.sh failed to trigger notify.sh on exit 1"
    rm -f "$DUMMY_MOD"
    rm -f "$NC_OUT"
    exit 1
fi

rm -f "$DUMMY_MOD"
rm -f "$NC_OUT"

echo "=== All notify tests passed successfully! ==="
