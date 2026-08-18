#!/usr/bin/env bash
# modules/stego_trailing.sh — TASK-STEGO-004
#
# Trailing data interpretation pass
#
# Usage:
#   stego_trailing.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 error | 2 skipped (precondition binwalk.out missing)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: stego_trailing.sh <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: stego_trailing.sh <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-flag\\{.*?\\}}"

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "stego_trailing.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi

BINWALK_OUT="${LOOT_DIR}/binwalk.out"

if [[ ! -f "$BINWALK_OUT" ]]; then
    log_warn "stego_trailing.sh: binwalk.out missing in ${LOOT_DIR}. Trailing-data analysis requires binwalk output!"
    log_warn "stego_trailing.sh: REMINDER: Please run Forensics (TASK-FORENSICS-001) on this challenge first to generate binwalk.out, then rerun Stego. Skipping for now (exit 2)."
    exit 2
fi

log_info "stego_trailing.sh: Interpreting binwalk output for appended/trailing stego data."
EXIT_CODE=0
python3 "${SCRIPT_DIR}/../lib/stego_trailing.py" "$CHALLENGE" "$BINWALK_OUT" "${LOOT_DIR}/trailing_data.out" "$FLAG_PREFIX" || EXIT_CODE=$?

if [[ $EXIT_CODE -eq 0 ]]; then
    log_success "stego_trailing.sh: Trailing data interpretation complete. Output saved to ${LOOT_DIR}/trailing_data.out"
else
    log_error "stego_trailing.sh: Failed to interpret trailing data (exit ${EXIT_CODE})"
fi

exit "$EXIT_CODE"
