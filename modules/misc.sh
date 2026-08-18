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

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "misc.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi

mkdir -p "$LOOT_DIR"

log_info "Starting MISC triage on $(basename "$CHALLENGE")"

# Job format: TIMEOUT<TAB>PRIORITY<TAB>OUTFILE<TAB>COMMAND_STRING
cat <<EOF | "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" -
120	must	${LOOT_DIR}/misc_kitchen_job.out	"${SCRIPT_DIR}/misc_kitchen.sh" "$(printf '%q' "$CHALLENGE")" "$(printf '%q' "$LOOT_DIR")"
60	should	${LOOT_DIR}/misc_hidden_job.out	"${SCRIPT_DIR}/misc_hidden.sh" "$(printf '%q' "$CHALLENGE")" "$(printf '%q' "$LOOT_DIR")"
60	stretch	${LOOT_DIR}/misc_esoteric_job.out	"${SCRIPT_DIR}/misc_esoteric.sh" "$(printf '%q' "$CHALLENGE")" "$(printf '%q' "$LOOT_DIR")"
EOF

exit $?
