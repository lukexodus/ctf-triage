#!/usr/bin/env bash
# modules/lead_score.sh — TASK-CORE-007
#
# Thin bash wrapper around lib/lead_scoring.py.
# Runs against whichever of r2_analysis.out / fuzz_summary.out / symbex_report.out
# are present in the loot directory — does not require all three.
#
# Usage (per CONTRACT.md §2):
#   lead_score.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 report written | 1 no input files present | 2 I/O error

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"

SCORER="${SCRIPT_DIR}/../lib/lead_scoring.py"

if [[ ! -f "$SCORER" ]]; then
    log_error "lead_score.sh: lib/lead_scoring.py not found at $SCORER"
    exit 1
fi

if ! command -v python3 &>/dev/null; then
    log_error "lead_score.sh: python3 not found in PATH"
    exit 1
fi

log_info "lead_score.sh: running cross-category lead scoring for $CHALLENGE"

ec=0
python3 "$SCORER" "$LOOT_DIR" || ec=$?

case "$ec" in
    0)
        log_success "lead_score.sh: leads_ranked.out written — see ${LOOT_DIR}/leads_ranked.out"
        ;;
    1)
        log_warn "lead_score.sh: no input files found in $LOOT_DIR — nothing to score"
        ;;
    2)
        log_error "lead_score.sh: I/O error writing leads_ranked.out"
        ;;
    *)
        log_error "lead_score.sh: lead_scoring.py exited $ec"
        ;;
esac

exit "$ec"
