#!/usr/bin/env bash
# modules/pwn_gadgets.sh — TASK-PWN-002
#
# one_gadget enumeration pass.
#
# Usage:
#   pwn_gadgets.sh <challenge> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"

mkdir -p "$LOOT_DIR"
CHALLENGE_ABS="$(realpath -- "$CHALLENGE")"
CHAL_DIR="$(dirname "$CHALLENGE_ABS")"

ONE_GADGET_OUT="${LOOT_DIR}/one_gadget.out"

# Find libc*.so* in the same directory as the challenge
LIBC_FILE="$(find "$CHAL_DIR" -maxdepth 1 -type f -name 'libc*.so*' -print -quit 2>/dev/null || true)"

if [[ -z "$LIBC_FILE" || ! -f "$LIBC_FILE" ]]; then
    log_info "pwn_gadgets.sh: No libc provided alongside the binary. Skipping one_gadget enumeration."
    exit 2
fi

log_info "pwn_gadgets.sh: Running one_gadget enumeration (TASK-PWN-002)..."

if command -v one_gadget &> /dev/null; then
    echo "=== TASK-PWN-002: one_gadget offsets and constraints ===" > "$ONE_GADGET_OUT"
    echo "Target: $LIBC_FILE" >> "$ONE_GADGET_OUT"
    echo "------------------------------------------------------" >> "$ONE_GADGET_OUT"
    
    GADGET_TIMEOUT="${ONE_GADGET_TIMEOUT:-45}"
    set +e
    timeout --kill-after=5 "$GADGET_TIMEOUT" one_gadget "$LIBC_FILE" >> "$ONE_GADGET_OUT" 2>&1
    TOOL_EXIT=$?
    set -e

    if [[ $TOOL_EXIT -eq 0 ]]; then
        log_success "pwn_gadgets.sh: one_gadget enumeration complete. Output: ${ONE_GADGET_OUT}"
    elif [[ $TOOL_EXIT -eq 124 ]]; then
        echo "[runner] TIMED OUT after ${GADGET_TIMEOUT}s" >> "$ONE_GADGET_OUT"
        log_warn "pwn_gadgets.sh: one_gadget timed out after ${GADGET_TIMEOUT}s on ${LIBC_FILE}."
    else
        log_warn "pwn_gadgets.sh: one_gadget returned an error (exit $TOOL_EXIT). See output."
    fi
else
    log_warn "pwn_gadgets.sh: one_gadget not found in PATH. Skipping (exit 2)."
    echo "Error: one_gadget not installed." > "$ONE_GADGET_OUT"
    exit 2
fi

exit 0
