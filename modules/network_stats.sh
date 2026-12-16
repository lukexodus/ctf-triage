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
CHALLENGE_ABS="$(realpath -- "$CHALLENGE")"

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

# 5. TCP Open Ports (SYN-ACK responses — surfaces port-scan/service-discovery results immediately)
echo -e "\n--- Open TCP Ports (SYN-ACK) ---" >> "$TSHARK_OUT"
SYNACK_PORTS=$(tshark -r "$CHALLENGE_ABS" -Y "tcp.flags.syn == 1 && tcp.flags.ack == 1" -T fields -e ip.src -e tcp.srcport 2>/dev/null \
    | awk -F'\t' 'NF>=2 && $1!="" && $2!="" {print $1 ":" $2}' \
    | sort -u -t: -k1,1 -k2,2n || true)
if [[ -n "$SYNACK_PORTS" ]]; then
    printf '%s\n' "$SYNACK_PORTS" | sed 's/^/  /' >> "$TSHARK_OUT"
else
    echo "  (No TCP SYN-ACK responses observed)" >> "$TSHARK_OUT"
fi

# 6. DNS Query & Subdomain Anomaly Summary (surfaces DNS exfiltration / DGA leads)
DNS_OUT="${LOOT_DIR}/dns_queries.out"
DNS_RAW=$(tshark -r "$CHALLENGE_ABS" -Y "dns.qry.name" -T fields -e dns.qry.name 2>/dev/null | grep -v '^$' || true)
if [[ -n "$DNS_RAW" ]]; then
    printf '%s\n' "$DNS_RAW" | sort -u > "$DNS_OUT"
    echo -e "\n--- DNS Query & Subdomain Summary (full list: dns_queries.out) ---" >> "$TSHARK_OUT"
    python3 - "$DNS_OUT" <<'PYEOF' >> "$TSHARK_OUT" 2>/dev/null || true
import collections, pathlib, sys
lines = [l.strip().lower() for l in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip()]
print(f"  Unique queried names: {len(lines)}")
base_counts = collections.Counter()
for name in lines:
    parts = [p for p in name.rstrip(".").split(".") if p]
    if len(parts) >= 2:
        base_counts[".".join(parts[-2:])] += 1
if base_counts:
    print("  Top base domains by unique subdomain count:")
    for dom, cnt in base_counts.most_common(10):
        print(f"    {cnt:5d}  {dom}")
longest = sorted(lines, key=len, reverse=True)[:10]
if longest:
    print("  Longest queried names:")
    for q in longest:
        print(f"    ({len(q):3d}) {q[:120]}")
PYEOF
fi

# Append full protocol hierarchy at the end
echo -e "\n--- Full Protocol Hierarchy ---" >> "$TSHARK_OUT"
cat "${TSHARK_OUT}.phs" >> "$TSHARK_OUT"
rm -f "${TSHARK_OUT}.phs"

log_success "network_stats.sh: Stats generated. Output: ${TSHARK_OUT}"
exit 0
