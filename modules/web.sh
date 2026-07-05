#!/usr/bin/env bash
# modules/web.sh — TASK-WEB-001..005
#
# Web-challenge triage dispatcher.
# Sub-modules run sequentially: fingerprint first, then scanners that
# build on what the fingerprint found.
#
# Usage (per CONTRACT.md §2):
#   web.sh <url> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 must-tool failed | 2 all skipped

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

URL="${1:?Usage: $0 <url> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <url> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

mkdir -p "$LOOT_DIR"

log_info "web.sh: starting web triage on $URL"

batch_exit=0

_run() {
    local label="$1"
    local priority="$2"
    local script="$3"
    local ec=0
    bash "$script" "$URL" "$LOOT_DIR" "$FLAG_PREFIX" || ec=$?
    case "$ec" in
        0|2) : ;;   # ok or skipped — continue
        *)
            log_error "web.sh: $label exited $ec"
            [[ "$priority" == "must" ]] && batch_exit=1
            ;;
    esac
    return 0
}

_run "TASK-WEB-001 fingerprint+headers" should  "${SCRIPT_DIR}/web_fingerprint.sh"
# TASK-WEB-002..006 stubs — dispatched here once implemented
for stub in web_fuzz web_vuln web_hidden web_params web_graphql; do
    [[ -x "${SCRIPT_DIR}/${stub}.sh" ]] && \
        _run "$stub" stretch "${SCRIPT_DIR}/${stub}.sh" || true
done

log_info "web.sh: done — exit ${batch_exit}"
exit "$batch_exit"
