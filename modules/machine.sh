#!/usr/bin/env bash
# modules/machine.sh — TASK-MACHINE-001..003
#
# Machine-exploitation triage dispatcher.
# Sub-modules are run sequentially because TASK-MACHINE-002 and -003 both
# depend on nmap output from TASK-MACHINE-001.
#
# Usage (per CONTRACT.md §2):
#   machine.sh <host_or_host:port> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 must-tool failed | 2 all skipped

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

TARGET="${1:?Usage: $0 <host_or_host:port> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <host_or_host:port> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

mkdir -p "$LOOT_DIR"

log_info "machine.sh: starting machine-exploitation triage on $TARGET"

batch_exit=0

_run() {
    local label="$1"
    local priority="$2"
    local script="$3"
    local ec=0
    bash "$script" "$TARGET" "$LOOT_DIR" "$FLAG_PREFIX" || ec=$?
    case "$ec" in
        0|2) : ;;   # ok or skipped — continue
        *)
            log_error "machine.sh: $label exited $ec"
            [[ "$priority" == "must" ]] && batch_exit=1
            ;;
    esac
    return 0    # don't let _run itself fail — errors tracked in batch_exit
}

_run "TASK-MACHINE-001 nmap scan"         should  "${SCRIPT_DIR}/machine_scan.sh"
_run "TASK-MACHINE-002 searchsploit CVE"  should  "${SCRIPT_DIR}/machine_cve.sh"   2>/dev/null || true
_run "TASK-MACHINE-003 default creds"     stretch "${SCRIPT_DIR}/machine_creds.sh" 2>/dev/null || true
_run "TASK-MACHINE-004 smb/nfs enum"      stretch "${SCRIPT_DIR}/machine_smb_nfs.sh" 2>/dev/null || true

log_info "machine.sh: done — exit ${batch_exit}"
exit "$batch_exit"
