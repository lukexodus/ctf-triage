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

_run "TASK-WEB-001 fingerprint+headers" must  "${SCRIPT_DIR}/web_fingerprint.sh"
# TASK-WEB-002..006 — dispatched individually, priority matches each
# task's declared tier in docs/MASTER-TASKLIST.md Phase 8.
[[ -x "${SCRIPT_DIR}/web_fuzz.sh" ]] && \
    _run "TASK-WEB-002 content discovery" must "${SCRIPT_DIR}/web_fuzz.sh" || true
[[ -x "${SCRIPT_DIR}/web_vuln.sh" ]] && \
    _run "TASK-WEB-003 known-vuln scan" should "${SCRIPT_DIR}/web_vuln.sh" || true
[[ -x "${SCRIPT_DIR}/web_hidden.sh" ]] && \
    _run "TASK-WEB-004 source/config disclosure" must "${SCRIPT_DIR}/web_hidden.sh" || true
[[ -x "${SCRIPT_DIR}/web_params.sh" ]] && \
    _run "TASK-WEB-005 parameter report" should "${SCRIPT_DIR}/web_params.sh" || true
[[ -x "${SCRIPT_DIR}/web_graphql.sh" ]] && \
    _run "TASK-WEB-006 GraphQL introspection" stretch "${SCRIPT_DIR}/web_graphql.sh" || true

log_info "web.sh: done — exit ${batch_exit}"
exit "$batch_exit"
