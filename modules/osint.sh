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
LOOT_DIR="$(realpath -- "$LOOT_DIR")"
RUNNER_LOGS="${LOOT_DIR}/.runner_logs"
mkdir -p "$RUNNER_LOGS"
FOCUS="${CTF_FOCUS:-all}"

log_info "osint.sh: starting OSINT triage on $CHALLENGE (focus=${FOCUS})"

JOBS=$(mktemp)
trap 'rm -f "$JOBS"' EXIT
: > "$JOBS"

if [[ "$FOCUS" == "all" || "$FOCUS" == "triage" ]]; then
    printf '60\tshould\t%s/osint_triage.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/osint_triage.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "infra" ]]; then
    printf '90\tshould\t%s/osint_infra.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/osint_infra.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "username" ]]; then
    printf '90\tstretch\t%s/osint_username.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/osint_username.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "wayback" ]]; then
    printf '45\tshould\t%s/osint_wayback.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/osint_wayback.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi

batch_exit=0
bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS" || batch_exit=$?

log_info "osint.sh: done — exit ${batch_exit}"
exit "$batch_exit"
