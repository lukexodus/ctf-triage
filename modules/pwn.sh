#!/usr/bin/env bash
# modules/pwn.sh — TASK-PWN-001..004
#
# Binary-exploitation triage dispatcher.
# Sub-modules run sequentially because each depends on the previous
# (checksec → one_gadget → scaffold → symbex).
#
# Usage (per CONTRACT.md §2):
#   pwn.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 must-tool failed | 2 all skipped

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

mkdir -p "$LOOT_DIR"
LOOT_DIR="$(realpath -- "$LOOT_DIR")"
[[ -f "$CHALLENGE" ]] && CHALLENGE="$(realpath -- "$CHALLENGE")"
RUNNER_LOGS="${LOOT_DIR}/.runner_logs"
mkdir -p "$RUNNER_LOGS"
FOCUS="${CTF_FOCUS:-all}"

log_info "pwn.sh: starting binary-exploitation triage on $(basename -- "$CHALLENGE") (focus=${FOCUS})"

JOBS1=$(mktemp)
JOBS2=$(mktemp)
JOBS3=$(mktemp)
trap 'rm -f "$JOBS1" "$JOBS2" "$JOBS3"' EXIT

pass1_exit=2
if [[ "$FOCUS" == "all" || "$FOCUS" == "setup" ]]; then
    printf '90\tmust\t%s/pwn_setup.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/pwn_setup.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" > "$JOBS1"
    pass1_exit=0
    bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS1" || pass1_exit=$?
fi

: > "$JOBS2"
if [[ "$FOCUS" == "all" || "$FOCUS" == "gadgets" ]]; then
    printf '90\tshould\t%s/pwn_gadgets.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/pwn_gadgets.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS2"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "scaffold" ]]; then
    printf '60\tstretch\t%s/pwn_scaffold.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/pwn_scaffold.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS2"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "symbex" ]]; then
    printf '180\tshould\t%s/pwn_symbex.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/pwn_symbex.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS2"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "fmtstr" ]]; then
    printf '120\tshould\t%s/pwn_fmtstr.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/pwn_fmtstr.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS2"
fi

pass2_exit=2
if [[ -s "$JOBS2" ]]; then
    pass2_exit=0
    bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS2" || pass2_exit=$?
fi

# Pass 3: Cross-category lead scoring (TASK-CORE-007) — non-fatal if skipped
pass3_exit=2
if [[ "$FOCUS" == "all" || "$FOCUS" == "score" ]]; then
    printf '30\tstretch\t%s/lead_score.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/lead_score.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" > "$JOBS3"
    pass3_exit=0
    bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS3" || pass3_exit=$?
fi

if [[ "$pass1_exit" -eq 1 || "$pass2_exit" -eq 1 ]]; then
    batch_exit=1
elif [[ "$pass1_exit" -eq 0 || "$pass2_exit" -eq 0 || "$pass3_exit" -eq 0 ]]; then
    batch_exit=0
else
    batch_exit=2
fi

log_info "pwn.sh: done — exit ${batch_exit}"
exit "$batch_exit"
