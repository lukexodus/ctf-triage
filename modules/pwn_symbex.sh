#!/usr/bin/env bash
# modules/pwn_symbex.sh — TASK-PWN-004
#
# angr symbolic-execution reachability report.
#
# Runs lib/symbex.py against a binary, guarded by the same runnability
# checks as TASK-REV-003 and TASK-REV-004. Hard-caps exploration by
# time and state count (CONTRACT.md §9).
#
# Usage:
#   pwn_symbex.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 target(s) found | 1 no targets reached | 2 skipped/unavailable

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"

CHALLENGE_ABS="$(realpath "$CHALLENGE")"
PACKER_OUT="${LOOT_DIR}/packer_id.out"
TRACE_SKIP="${LOOT_DIR}/trace_skip_reason.txt"
SYMBEX_PY="${SCRIPT_DIR}/../lib/symbex.py"
REPORT_OUT="${LOOT_DIR}/symbex_report.out"

# Configurable budget (override via env before invocation)
SYMBEX_TIME_LIMIT="${SYMBEX_TIME_LIMIT:-120}"    # seconds
SYMBEX_STATE_LIMIT="${SYMBEX_STATE_LIMIT:-500}"  # active states

# ── Pre-flight checks ──────────────────────────────────────────────────────────

# 1. Must have run rev_triage.sh first (provides packer_id.out)
if [[ ! -f "$PACKER_OUT" ]]; then
    log_warn "pwn_symbex.sh: packer_id.out missing — run rev_triage.sh first"
    exit 2
fi

# 2. Skip non-native bytecode (PyInstaller, Java, .NET) — angr can't meaningfully load them
if grep -iqE "\[!\] (PyInstaller|Java|.*NET Assembly)" "$PACKER_OUT"; then
    log_warn "pwn_symbex.sh: binary is non-native bytecode — skipping angr"
    exit 2
fi

# 3. Skip if TASK-REV-003 determined the binary isn't locally runnable
if [[ -f "$TRACE_SKIP" ]]; then
    log_warn "pwn_symbex.sh: binary not locally runnable (see trace_skip_reason.txt) — skipping angr"
    exit 2
fi

# 4. Confirm angr is importable (graceful skip if not installed)
if ! python3 -c "import angr" 2>/dev/null; then
    log_warn "pwn_symbex.sh: angr not installed — skipping (install: pip install angr)"
    printf '[SKIPPED] angr not installed. Install with: pip install angr\n' > "$REPORT_OUT"
    exit 2
fi

# ── Execute ────────────────────────────────────────────────────────────────────
log_info "pwn_symbex.sh: starting symbolic execution (time=${SYMBEX_TIME_LIMIT}s, states=${SYMBEX_STATE_LIMIT})"
log_info "pwn_symbex.sh: binary = $CHALLENGE_ABS"

ec=0
python3 "$SYMBEX_PY" \
    "$CHALLENGE_ABS" \
    "$LOOT_DIR" \
    --time-limit  "$SYMBEX_TIME_LIMIT" \
    --state-limit "$SYMBEX_STATE_LIMIT" \
    || ec=$?

case "$ec" in
    0) log_success "pwn_symbex.sh: symbex complete — target state(s) reached. See ${REPORT_OUT}" ;;
    1) log_info    "pwn_symbex.sh: symbex complete — no target states reached within budget." ;;
    2) log_warn    "pwn_symbex.sh: symbex skipped/error (exit 2)." ;;
    *) log_error   "pwn_symbex.sh: symbex.py exited $ec" ;;
esac

exit "$ec"
