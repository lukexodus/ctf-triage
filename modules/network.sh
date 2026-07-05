#!/usr/bin/env bash
# modules/network.sh — TASK-NETWORK-001..003 [STUB]
#
# tshark protocol stats, object/credential carving, zeek structured logs
# Full implementation: TASK-NETWORK-001..003
#
# Usage (per CONTRACT.md §2):
#   network.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 error | 2 skipped

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

mkdir -p "$LOOT_DIR"

# ── Sub-module dispatcher ────────────────────────────────────────────────
batch_exit=0

_run() {
    local label="$1"
    local priority="$2"
    local script="$3"
    local ec=0
    
    if [[ ! -x "$script" ]]; then
        # Stub logic if not yet implemented
        STUB_OUT="${LOOT_DIR}/network_stub.out"
        {
            printf '[STUB] %s — not yet implemented\n' "$label"
            printf 'challenge  : %s\n' "$CHALLENGE"
            printf 'loot_dir   : %s\n' "$LOOT_DIR"
            printf 'timestamp  : %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        } >> "$STUB_OUT"
        log_warn "[stub] network.sh — $label not yet implemented. Output: ${STUB_OUT}"
        return 0
    fi
    
    bash "$script" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || ec=$?
    case "$ec" in
        0|2) : ;;   # ok or skipped — continue
        *)
            log_error "network.sh: $label exited $ec"
            [[ "$priority" == "must" ]] && batch_exit=1
            ;;
    esac
    return 0
}

log_info "network.sh: starting network triage on $CHALLENGE"

# TASK-NETWORK-001..003 not yet implemented, will fall through to stub
_run "TASK-NETWORK-001..003 Ethernet pcaps" stretch "${SCRIPT_DIR}/network_eth.sh"

# TASK-NETWORK-004
_run "TASK-NETWORK-004 USB Keystrokes" stretch "${SCRIPT_DIR}/network_usb_hid.sh"

log_info "network.sh: done — exit ${batch_exit}"
exit "$batch_exit"
