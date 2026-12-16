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

# Append Covert-Channel & Anomaly Heuristics (capped at first 50,000 packets)
echo -e "\n--- Covert-Channel & Anomaly Heuristics ---" >> "$TSHARK_OUT"
COV_TMP=$(mktemp)
tshark -r "$CHALLENGE_ABS" -c 50000 -T fields -e ip.ttl -e tcp.flags -e udp.dstport 2>/dev/null > "$COV_TMP" || true
python3 - "$COV_TMP" <<'PYEOF' >> "$TSHARK_OUT" 2>/dev/null || true
import collections, pathlib, sys

lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="ignore").splitlines()
ttls: list[int] = []
tcp_flags_counts: collections.Counter[str] = collections.Counter()
udp_ports: list[int] = []

for line in lines:
    parts = line.split("\t")
    if parts and parts[0].strip():
        try:
            ttls.append(int(parts[0].strip().split(",")[0]))
        except ValueError:
            pass
    if len(parts) > 1 and parts[1].strip():
        tcp_flags_counts[parts[1].strip()] += 1
    if len(parts) > 2 and parts[2].strip():
        try:
            udp_ports.append(int(parts[2].strip().split(",")[0]))
        except ValueError:
            pass

found = False
if ttls:
    ttl_counts = collections.Counter(ttls)
    distinct = sorted(ttl_counts.keys())
    # Printable ASCII TTL exfil heuristic
    ascii_ttls = [t for t in ttls if 32 <= t <= 126]
    if len(distinct) >= 8 and len(ascii_ttls) >= max(10, int(0.8 * len(ttls))):
        found = True
        preview = "".join(chr(t) for t in ascii_ttls[:160])
        print(f"  [!] IP TTL ASCII-range anomaly ({len(distinct)} distinct TTLs in ASCII range): {preview}")
    elif len(distinct) == 2 and all(t in (63, 64, 112, 127, 128, 255) for t in distinct) and len(ttls) >= 16:
        lo, hi = distinct[0], distinct[1]
        bits = [1 if t == hi else 0 for t in ttls if t in (lo, hi)]
        if len(bits) >= 24:
            for bit_name, flip in (("1=high/0=low", False), ("1=low/0=high", True)):
                decoded_chars = []
                for i in range(0, len(bits) - 7, 8):
                    val = 0
                    for b in bits[i : i + 8]:
                        val = (val << 1) | ((1 - b) if flip else b)
                    if 32 <= val <= 126 or val in (9, 10, 13):
                        decoded_chars.append(chr(val))
                if len(decoded_chars) >= max(8, (len(bits) // 8) // 2):
                    found = True
                    print(f"  [!] IP TTL bimodal ({lo}/{hi}) bit-stream ({bit_name}): {''.join(decoded_chars[:160])}")

unusual_flags: list[tuple[str, int]] = []
for fhex, cnt in tcp_flags_counts.items():
    try:
        v = int(fhex, 16) if fhex.startswith("0x") else int(fhex)
    except ValueError:
        continue
    # Flag SYN+FIN, NULL, XMAS, or URG/reserved combinations outside common handshake/data masks
    is_syn_fin = (v & 0x03) == 0x03
    is_null = v == 0
    is_urg_or_res = bool(v & 0xE20) or ((v & 0x20) and v not in (0x20,))
    if is_syn_fin or is_null or is_urg_or_res:
        unusual_flags.append((f"{fhex} (0b{v:08b})", cnt))
if unusual_flags:
    found = True
    print("  [!] Unusual TCP flag masks detected (possible flag-bit covert channel / scan):")
    for label, cnt in unusual_flags[:12]:
        print(f"      {cnt:6d} pkts  flags={label}")

if len(udp_ports) >= 8:
    # Check sequential ASCII offset in destination UDP ports (e.g., 5000+ascii or raw 32..126)
    base_candidates = (0, 5000, 1000, 10000, 30000)
    for base in base_candidates:
        vals = [p - base for p in udp_ports if base + 32 <= p <= base + 126]
        if len(vals) >= max(8, int(0.6 * len(udp_ports))) and len(set(vals)) >= 6:
            found = True
            print(f"  [!] UDP dstport ASCII offset (base={base}) preview: {''.join(chr(v) for v in vals[:160])}")
            break

if not found:
    print("  (No obvious TTL/TCP-flag/UDP-port covert channel anomalies detected)")
PYEOF
rm -f "$COV_TMP"

# Append full protocol hierarchy at the end
echo -e "\n--- Full Protocol Hierarchy ---" >> "$TSHARK_OUT"
cat "${TSHARK_OUT}.phs" >> "$TSHARK_OUT"
rm -f "${TSHARK_OUT}.phs"

log_success "network_stats.sh: Stats generated. Output: ${TSHARK_OUT}"
exit 0
