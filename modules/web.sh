#!/usr/bin/env bash
# modules/web.sh — TASK-WEB-001..006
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
LOOT_DIR="$(realpath -- "$LOOT_DIR")"
RUNNER_LOGS="${LOOT_DIR}/.runner_logs"
mkdir -p "$RUNNER_LOGS"
FOCUS="${CTF_FOCUS:-all}"

log_info "web.sh: starting web triage on $URL (focus=${FOCUS})"

JOBS1=$(mktemp)
JOBS2=$(mktemp)
trap 'rm -f "$JOBS1" "$JOBS2"' EXIT

pass1_exit=2
if [[ "$FOCUS" == "all" || "$FOCUS" == "fingerprint" ]]; then
    printf '90\tmust\t%s/web_fingerprint.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/web_fingerprint.sh" "$URL" "$LOOT_DIR" "$FLAG_PREFIX" > "$JOBS1"
    pass1_exit=0
    bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS1" || pass1_exit=$?
fi

: > "$JOBS2"
if [[ "$FOCUS" == "all" || "$FOCUS" == "fuzz" ]]; then
    printf '180\tmust\t%s/web_fuzz.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/web_fuzz.sh" "$URL" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS2"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "vuln" ]]; then
    printf '180\tshould\t%s/web_vuln.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/web_vuln.sh" "$URL" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS2"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "hidden" ]]; then
    printf '120\tmust\t%s/web_hidden.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/web_hidden.sh" "$URL" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS2"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "params" ]]; then
    printf '90\tshould\t%s/web_params.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/web_params.sh" "$URL" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS2"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "graphql" ]]; then
    printf '60\tshould\t%s/web_graphql.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/web_graphql.sh" "$URL" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS2"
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

log_info "web.sh: done — exit ${batch_exit}"
exit "$batch_exit"
