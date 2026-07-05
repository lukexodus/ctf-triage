#!/usr/bin/env bash
# modules/osint.sh — TASK-OSINT-001..004
#
# exiftool metadata+GPS (osint_triage.sh), whois/dig/crt.sh (osint_infra.sh),
# username correlation (osint_username.sh), Wayback snapshots (osint_wayback.sh)
#
# Usage (per CONTRACT.md §2):
#   osint.sh <challenge> <loot_dir> [flag_prefix]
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
        STUB_OUT="${LOOT_DIR}/osint_stub.out"
        {
            printf '[STUB] %s — not yet implemented\n' "$label"
            printf 'challenge  : %s\n' "$CHALLENGE"
            printf 'loot_dir   : %s\n' "$LOOT_DIR"
            printf 'timestamp  : %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        } >> "$STUB_OUT"
        log_warn "[stub] osint.sh — $label not yet implemented. Output: ${STUB_OUT}"
        return 0
    fi
    
    bash "$script" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || ec=$?
    case "$ec" in
        0|2) : ;;   # ok or skipped — continue
        *)
            log_error "osint.sh: $label exited $ec"
            [[ "$priority" == "must" ]] && batch_exit=1
            ;;
    esac
    return 0
}

log_info "osint.sh: starting OSINT triage on $CHALLENGE"

# TASK-OSINT-001
_run "TASK-OSINT-001 exiftool + reverse image search" stretch "${SCRIPT_DIR}/osint_triage.sh"

# TASK-OSINT-002
_run "TASK-OSINT-002 domain/infra lookups" stretch "${SCRIPT_DIR}/osint_infra.sh"

# TASK-OSINT-003
_run "TASK-OSINT-003 username correlation" stretch "${SCRIPT_DIR}/osint_username.sh"

# TASK-OSINT-004
_run "TASK-OSINT-004 Wayback snapshots" stretch "${SCRIPT_DIR}/osint_wayback.sh"

log_info "osint.sh: done — exit ${batch_exit}"
exit "$batch_exit"
