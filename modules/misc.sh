#!/usr/bin/env bash
# modules/misc.sh — TASK-MISC-001..003
#
# Encoding fallback, .git/backup checklist, zbarimg QR/esolang heuristic
# Full implementation: TASK-MISC-001, TASK-MISC-002, TASK-MISC-003
#
# Usage (per CONTRACT.md §2):
#   misc.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 error | 2 skipped

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"
FOCUS="${CTF_FOCUS:-all}"

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "misc.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi

CHALLENGE="$(realpath -- "$CHALLENGE")"
mkdir -p "$LOOT_DIR"
LOOT_DIR="$(realpath -- "$LOOT_DIR")"
RUNNER_LOGS="${LOOT_DIR}/.runner_logs"
mkdir -p "$RUNNER_LOGS"

log_info "Starting MISC triage on $(basename -- "$CHALLENGE") (focus=${FOCUS})"

JOBS=$(mktemp)
trap 'rm -f "$JOBS"' EXIT
: > "$JOBS"

if [[ "$FOCUS" == "all" || "$FOCUS" == "kitchen" ]]; then
    printf '120\tmust\t%s/misc_kitchen.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/misc_kitchen.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "hidden" ]]; then
    printf '60\tshould\t%s/misc_hidden.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/misc_hidden.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "esoteric" ]]; then
    printf '60\tstretch\t%s/misc_esoteric.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/misc_esoteric.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi

bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS"
exit $?
