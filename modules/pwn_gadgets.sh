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
CHALLENGE_ABS="$(realpath "$CHALLENGE")"
CHAL_DIR="$(dirname "$CHALLENGE_ABS")"

ONE_GADGET_OUT="${LOOT_DIR}/one_gadget.out"

# Find libc*.so* in the same directory as the challenge
LIBC_FILE=""
if ls "$CHAL_DIR"/libc*.so* 1> /dev/null 2>&1; then
    LIBC_FILE=$(ls "$CHAL_DIR"/libc*.so* | head -n 1)
fi

if [[ -z "$LIBC_FILE" || ! -f "$LIBC_FILE" ]]; then
    log_info "pwn_gadgets.sh: No libc provided alongside the binary. Skipping one_gadget enumeration."
    exit 2
fi

log_info "pwn_gadgets.sh: Running one_gadget enumeration (TASK-PWN-002)..."

if command -v one_gadget &> /dev/null; then
    echo "=== TASK-PWN-002: one_gadget offsets and constraints ===" > "$ONE_GADGET_OUT"
    echo "Target: $LIBC_FILE" >> "$ONE_GADGET_OUT"
    echo "------------------------------------------------------" >> "$ONE_GADGET_OUT"
    
    set +e
    one_gadget "$LIBC_FILE" >> "$ONE_GADGET_OUT" 2>&1
    TOOL_EXIT=$?
    set -e
    
    if [[ $TOOL_EXIT -eq 0 ]]; then
        log_success "pwn_gadgets.sh: one_gadget enumeration complete. Output: ${ONE_GADGET_OUT}"
    else
        log_warn "pwn_gadgets.sh: one_gadget returned an error (exit $TOOL_EXIT). See output."
    fi
else
    log_warn "pwn_gadgets.sh: one_gadget not found in PATH. Skipping."
    echo "Error: one_gadget not installed." > "$ONE_GADGET_OUT"
fi

exit 0
