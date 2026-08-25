#!/usr/bin/env bash
# modules/network_zeek.sh — TASK-NETWORK-003
#
# Zeek structured-log generation from pcap.
#
# Usage:
#   network_zeek.sh <challenge> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"

mkdir -p "$LOOT_DIR"
CHALLENGE_ABS="$(realpath "$CHALLENGE")"

ZEEK_DIR="${LOOT_DIR}/zeek"

# 1. Check if zeek is installed
if ! command -v zeek &> /dev/null; then
    log_warn "network_zeek.sh: zeek not found in PATH. Skipping."
    exit 2
fi

# 2. Check if the input is a valid pcap/pcapng
if [[ ! -e "$CHALLENGE_ABS" ]]; then
    log_warn "network_zeek.sh: target file does not exist: ${CHALLENGE_ABS}. Skipping."
    exit 2
fi

if ! file "$CHALLENGE_ABS" | grep -iqE "pcap|capture"; then
    log_warn "network_zeek.sh: Target is not a recognized pcap/pcapng file. Skipping."
    exit 2
fi

log_info "network_zeek.sh: Running Zeek parser (TASK-NETWORK-003)..."
mkdir -p "$ZEEK_DIR"

set +e
(
    cd "$ZEEK_DIR"
    # Redirect stderr to suppress standard zeek warnings/logs in stdout
    zeek -r "$CHALLENGE_ABS" 2>/dev/null
)
ZEEK_EXIT=$?
set -e

if [[ $ZEEK_EXIT -eq 0 ]]; then
    log_success "network_zeek.sh: Zeek parsing complete. Logs outputted to: ${ZEEK_DIR}/"
    exit 0
else
    log_error "network_zeek.sh: Zeek exited with non-zero status ($ZEEK_EXIT). Some logs may be missing or corrupted."
    exit 1
fi

