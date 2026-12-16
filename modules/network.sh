#!/usr/bin/env bash
# modules/network.sh — TASK-NETWORK-001..004
#
# tshark protocol stats (network_stats.sh), object/credential carving
# (network_extract.sh), zeek structured logs (network_zeek.sh),
# USB HID keystroke reconstruction (network_usb_hid.sh)
#
# Usage (per CONTRACT.md §2):
#   network.sh <challenge> <loot_dir> [flag_prefix]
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

log_info "network.sh: starting network triage on $CHALLENGE (focus=${FOCUS})"

JOBS=$(mktemp)
trap 'rm -f "$JOBS"' EXIT
: > "$JOBS"

if [[ "$FOCUS" == "all" || "$FOCUS" == "stats" ]]; then
    printf '120\tmust\t%s/network_stats.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/network_stats.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "extract" ]]; then
    printf '120\tmust\t%s/network_extract.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/network_extract.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "zeek" ]]; then
    printf '120\tstretch\t%s/network_zeek.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/network_zeek.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "usb_hid" ]]; then
    printf '90\tstretch\t%s/network_usb_hid.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/network_usb_hid.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi

batch_exit=0
bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS" || batch_exit=$?

log_info "network.sh: done — exit ${batch_exit}"
exit "$batch_exit"
