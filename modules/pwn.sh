#!/usr/bin/env bash
# modules/pwn.sh — TASK-PWN-001..004
#
# Binary-exploitation triage dispatcher.
# Sub-modules run sequentially because each depends on the previous
# (checksec → one_gadget → scaffold → symbex).
#
# Usage (per CONTRACT.md §2):
#   pwn.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 must-tool failed | 2 all skipped

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

mkdir -p "$LOOT_DIR"

log_info "pwn.sh: starting binary-exploitation triage on $(basename "$CHALLENGE")"

batch_exit=0

_run() {
    local label="$1"
    local priority="$2"
    local script="$3"
    shift 3
    local ec=0
    bash "$script" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" "$@" || ec=$?
    case "$ec" in
        0|2) : ;;   # ok or skipped — continue
        *)
            log_error "pwn.sh: $label exited $ec"
            [[ "$priority" == "must" ]] && batch_exit=1
            ;;
    esac
    return "$ec"
}

_run "TASK-PWN-001 checksec+libc"    must    "${SCRIPT_DIR}/pwn_setup.sh"   || true
_run "TASK-PWN-002 one_gadget"       should  "${SCRIPT_DIR}/pwn_gadgets.sh" || true
_run "TASK-PWN-003 pwntools scaffold" stretch "${SCRIPT_DIR}/pwn_scaffold.sh" || true
_run "TASK-PWN-004 angr symbex"      should  "${SCRIPT_DIR}/pwn_symbex.sh"  || true
_run "TASK-PWN-005 fmtstr heuristic" should  "${SCRIPT_DIR}/pwn_fmtstr.sh" || true

log_info "pwn.sh: done — exit ${batch_exit}"
exit "$batch_exit"
