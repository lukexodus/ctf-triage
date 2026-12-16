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
LOOT_DIR="$(realpath -- "$LOOT_DIR")"
RUNNER_LOGS="${LOOT_DIR}/.runner_logs"
mkdir -p "$RUNNER_LOGS"
FOCUS="${CTF_FOCUS:-all}"

log_info "machine.sh: starting machine-exploitation triage on $TARGET (focus=${FOCUS})"

JOBS1=$(mktemp)
JOBS2=$(mktemp)
trap 'rm -f "$JOBS1" "$JOBS2"' EXIT

pass1_exit=2
if [[ "$FOCUS" == "all" || "$FOCUS" == "scan" ]]; then
    printf '180\tshould\t%s/machine_scan.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/machine_scan.sh" "$TARGET" "$LOOT_DIR" "$FLAG_PREFIX" > "$JOBS1"
    pass1_exit=0
    bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS1" || pass1_exit=$?
fi

: > "$JOBS2"
if [[ "$FOCUS" == "all" || "$FOCUS" == "cve" ]]; then
    printf '90\tshould\t%s/machine_cve.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/machine_cve.sh" "$TARGET" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS2"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "creds" ]]; then
    printf '120\tstretch\t%s/machine_creds.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/machine_creds.sh" "$TARGET" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS2"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "smb_nfs" ]]; then
    printf '120\tstretch\t%s/machine_smb_nfs.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/machine_smb_nfs.sh" "$TARGET" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS2"
fi

pass2_exit=2
if [[ -s "$JOBS2" ]]; then
    pass2_exit=0
    bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS2" || pass2_exit=$?
fi

if [[ "$pass1_exit" -eq 1 || "$pass2_exit" -eq 1 ]]; then
    batch_exit=1
elif [[ "$pass1_exit" -eq 0 || "$pass2_exit" -eq 0 ]]; then
    batch_exit=0
else
    batch_exit=2
fi

log_info "machine.sh: done — exit ${batch_exit}"
exit "$batch_exit"
