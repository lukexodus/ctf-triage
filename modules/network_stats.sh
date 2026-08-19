#!/usr/bin/env bash
# modules/network_stats.sh — TASK-NETWORK-001
#
# tshark protocol hierarchy and conversation statistics dump.
#
# Usage:
#   network_stats.sh <challenge> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"

mkdir -p "$LOOT_DIR"
CHALLENGE_ABS="$(realpath "$CHALLENGE")"

TSHARK_OUT="${LOOT_DIR}/tshark_stats.out"

if ! command -v tshark &> /dev/null; then
    log_warn "network_stats.sh: tshark not found in PATH. Skipping."
    echo "Error: tshark not installed." > "$TSHARK_OUT"
    exit 2
fi

# Ensure it is a pcap/pcapng
if [[ ! -e "$CHALLENGE_ABS" ]]; then
    log_warn "network_stats.sh: target file does not exist: ${CHALLENGE_ABS}. Skipping."
    exit 2
fi

if ! file "$CHALLENGE_ABS" | grep -iqE "pcap|capture"; then
    log_warn "network_stats.sh: Target is not a recognized pcap/pcapng file. Skipping."
    exit 2
fi

log_info "network_stats.sh: Generating protocol hierarchy and conversation stats (TASK-NETWORK-001)..."

echo "=== TASK-NETWORK-001: Protocol & Conversation Stats ===" > "$TSHARK_OUT"

# 1. Uncommon / Low-Volume Protocols
echo -e "\n--- Uncommon / Low-Volume Protocols (Bottom 15 by Frame Count) ---" >> "$TSHARK_OUT"
tshark -r "$CHALLENGE_ABS" -q -z io,phs 2>/dev/null > "${TSHARK_OUT}.phs" || true

if [[ -s "${TSHARK_OUT}.phs" ]]; then
    grep "frames:" "${TSHARK_OUT}.phs" | awk '{
        for(i=1;i<=NF;i++) {
            if($i ~ /^frames:/) frames=substr($i,8);
            if($i ~ /^bytes:/) bytes=substr($i,7);
        }
        proto="";
        for(i=1;i<=NF;i++) {
            if($i ~ /^frames:/) break;
            proto = proto " " $i;
        }
        print frames, bytes, proto
    }' | sort -n | head -n 15 | awk '{printf "  - %s (Frames: %s, Bytes: %s)\n", substr($0, length($1)+length($2)+3), $1, $2}' >> "$TSHARK_OUT"
else
    echo "  (No protocol hierarchy extracted)" >> "$TSHARK_OUT"
fi

# 2. IP Conversation Stats (Top Talkers)
echo -e "\n--- Top IP Conversations ---" >> "$TSHARK_OUT"
tshark -r "$CHALLENGE_ABS" -q -z conv,ip 2>/dev/null >> "$TSHARK_OUT" || true

# 3. TCP Conversation Stats
echo -e "\n--- Top TCP Conversations ---" >> "$TSHARK_OUT"
tshark -r "$CHALLENGE_ABS" -q -z conv,tcp 2>/dev/null >> "$TSHARK_OUT" || true

# 4. UDP Conversation Stats
echo -e "\n--- Top UDP Conversations ---" >> "$TSHARK_OUT"
tshark -r "$CHALLENGE_ABS" -q -z conv,udp 2>/dev/null >> "$TSHARK_OUT" || true

# Append full protocol hierarchy at the end
echo -e "\n--- Full Protocol Hierarchy ---" >> "$TSHARK_OUT"
cat "${TSHARK_OUT}.phs" >> "$TSHARK_OUT"
rm -f "${TSHARK_OUT}.phs"

log_success "network_stats.sh: Stats generated. Output: ${TSHARK_OUT}"
exit 0
