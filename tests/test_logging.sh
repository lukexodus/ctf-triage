#!/usr/bin/env bash
# tests/test_logging.sh
# Verification suite for TASK-CORE-004 logging library.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

source "${PROJECT_ROOT}/lib/logging.sh"

echo "=== Running Logging Tests ==="

# Temporary loot directory
LOOT_DIR="/tmp/ctf_triage_logging_test"
rm -rf "$LOOT_DIR"
mkdir -p "$LOOT_DIR"

# 1. Start Session
log_session_start "$LOOT_DIR"

# 2. Log message tests (different levels)
log_info "This is an info message"
log_warn "This is a warning message"
log_error "This is an error message"
log_success "This is a success message"

# 3. Tool tracking logs
log_tool_start "binwalk" "--entropy" "/tmp/dummy"
sleep 0.1
log_tool_end "binwalk" 0

log_tool_start "rsactftool" "--attack"
sleep 0.15
log_tool_end "rsactftool" 1 # exited with failure

# 4. Source override test
LOG_SOURCE="override_tag" log_info "This message has an overridden source tag"

# Check output logs
echo ""
echo "=== Generated session.log ==="
cat "${LOOT_DIR}/session.log"

echo ""
echo "=== Checking greppability of session.log ==="
# Test if stable format allows grepping for tool starts/ends and errors
echo "Lines containing tool start/ends:"
grep -E '→|←' "${LOOT_DIR}/session.log"

echo ""
echo "Lines containing errors:"
grep 'ERROR' "${LOOT_DIR}/session.log"

echo ""
echo "Lines containing source override:"
grep 'override_tag' "${LOOT_DIR}/session.log"
