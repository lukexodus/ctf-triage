#!/usr/bin/env bash
# lib/rev_triage_worker.sh — runner.sh job worker for TASK-REV-001
#
# Runs a single rev_triage.sh sub-tool (strings or checksec) as an
# independent, self-contained unit dispatchable via lib/runner.sh.
# Each job's stdout is captured by runner.sh into OUTFILE directly, so this
# script only needs to print the tool's own output to stdout — it does not
# write to a file itself.
#
# Usage:
#   rev_triage_worker.sh strings  <challenge_abs>
#   rev_triage_worker.sh checksec <challenge_abs>

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/logging.sh"

TOOL="${1:?Usage: $0 <strings|checksec> <challenge_abs>}"
CHALLENGE_ABS="${2:?Usage: $0 <strings|checksec> <challenge_abs>}"

case "$TOOL" in
    strings)
        log_info "rev_triage_worker.sh: Extracting strings..."
        strings -n 8 "$CHALLENGE_ABS" || true
        ;;
    checksec)
        log_info "rev_triage_worker.sh: Running checksec..."
        if command -v checksec &> /dev/null; then
            if checksec --help 2>&1 | grep -q -- "--file"; then
                checksec --file="$CHALLENGE_ABS" 2>&1 || true
            else
                checksec file "$CHALLENGE_ABS" 2>&1 || true
            fi
        else
            echo "checksec not found in PATH."
        fi
        ;;
    *)
        log_error "rev_triage_worker.sh: unknown tool '${TOOL}' (expected strings|checksec)"
        exit 1
        ;;
esac
