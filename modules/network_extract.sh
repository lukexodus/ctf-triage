#!/usr/bin/env bash
# modules/network_extract.sh — TASK-NETWORK-002
#
# Object and credential carving from pcap.
#
# Usage:
#   network_extract.sh <challenge> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"

mkdir -p "$LOOT_DIR"
CHALLENGE_ABS="$(realpath -- "$CHALLENGE")"

EXTRACT_DIR="${LOOT_DIR}/extracted"
CREDS_OUT="${LOOT_DIR}/credentials.out"
mkdir -p "$EXTRACT_DIR"

if ! command -v tshark &> /dev/null; then
    log_warn "network_extract.sh: tshark not found in PATH. Skipping."
    exit 2
fi

if [[ ! -e "$CHALLENGE_ABS" ]]; then
    log_warn "network_extract.sh: target file does not exist: ${CHALLENGE_ABS}. Skipping."
    exit 2
fi

if ! file "$CHALLENGE_ABS" | grep -iqE "pcap|capture"; then
    log_warn "network_extract.sh: Target is not a recognized pcap/pcapng file. Skipping."
    exit 2
fi

log_info "network_extract.sh: Running object extraction and credential carving (TASK-NETWORK-002)..."

# 1. Carve Objects dynamically — only export protocols actually present in capture
SUPPORTED_PROTOS=$(tshark --export-objects help,help 2>&1 | grep '^     ' | tr -d ' ' || true)
PRESENT_PROTOS=$(tshark -r "$CHALLENGE_ABS" -q -z io,phs 2>/dev/null | awk '/frames:/ {print $1}' | sort -u || true)
for proto in $SUPPORTED_PROTOS; do
    if printf '%s\n' "$PRESENT_PROTOS" | grep -qxF "$proto" || [[ "$proto" == "http" && $(printf '%s\n' "$PRESENT_PROTOS" | grep -cE '^http$|^http2$' || true) -gt 0 ]]; then
        log_info "network_extract.sh: Exporting $proto objects..."
        tshark -r "$CHALLENGE_ABS" -q --export-objects "$proto,$EXTRACT_DIR" 2>/dev/null || true
    fi
done

# Recursively identify unique carved objects (deduplicated + capped + length-safe dirs)
if [[ -d "$EXTRACT_DIR" && -n "$(ls -A "$EXTRACT_DIR" 2>/dev/null)" ]]; then
    CARVED_SUMMARY="${EXTRACT_DIR}/carved_objects_summary.out"
    MAX_CARVED_IDENTIFY="${MAX_CARVED_IDENTIFY:-10}"
    log_info "network_extract.sh: Analyzing carved objects (dedup + cap=${MAX_CARVED_IDENTIFY})..."
    UNIQUE_OBJS=$(python3 - "$EXTRACT_DIR" "$CARVED_SUMMARY" "$MAX_CARVED_IDENTIFY" <<'PYEOF'
import hashlib, pathlib, subprocess, sys

edir = pathlib.Path(sys.argv[1])
summary_path = pathlib.Path(sys.argv[2])
max_ident = int(sys.argv[3])

seen = {}
for p in sorted(edir.iterdir()):
    if not p.is_file() or p.name == summary_path.name:
        continue
    try:
        h = hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        continue
    if h not in seen:
        seen[h] = [p, 1]
    else:
        seen[h][1] += 1
        p.unlink(missing_ok=True)

def _file_desc(p: pathlib.Path) -> str:
    try:
        r = subprocess.run(["file", "-b", "--", str(p)], capture_output=True, text=True, timeout=5, check=False)
        return r.stdout.strip() or "unknown"
    except Exception:
        return "unknown"

rows = []
for h, (p, count) in seen.items():
    desc = _file_desc(p)
    rows.append((h, count, p, desc))

with open(summary_path, "w", encoding="utf-8") as fh:
    fh.write("=== TASK-NETWORK-002: Unique Carved Objects Summary ===\n")
    fh.write(f"Total unique objects: {len(rows)}\n\n")
    for h, count, p, desc in rows:
        fh.write(f"  [{count}x] {p.stat().st_size:>8d}B  sha256={h[:12]}  {p.name[:80]}  ({desc})\n")

# Prioritize non-HTML/plain-text binaries/archives/images/PDFs first for full identify.sh
def _prio(item: tuple) -> tuple:
    _h, _c, p, desc = item
    dl = desc.lower()
    interesting = any(k in dl for k in ("zip", "archive", "image", "png", "jpeg", "pdf", "elf", "executable", "pcap", "data", "gzip", "7-zip"))
    return (0 if interesting else 1, -p.stat().st_size, p.name)

rows_sorted = sorted(rows, key=_prio)
for h, _count, p, _desc in rows_sorted[:max_ident]:
    safe_prefix = "".join(c if c.isalnum() or c in "-_." else "_" for c in p.name)[:48] or "obj"
    print(f"{p}\t{h[:10]}_{safe_prefix}_loot")
PYEOF
    ) || true

    if [[ -n "$UNIQUE_OBJS" ]]; then
        while IFS=$'\t' read -r obj loot_sub; do
            [[ -f "$obj" ]] || continue
            obj_loot="${EXTRACT_DIR}/${loot_sub}"
            "${SCRIPT_DIR}/identify.sh" "$obj" "$obj_loot" || true
        done <<< "$UNIQUE_OBJS"
    fi
else
    log_info "network_extract.sh: No objects exported."
fi

# 2. Extract Credentials
echo "=== TASK-NETWORK-002: Credentials Grep ===" > "$CREDS_OUT"

# A. HTTP Basic Auth
set +e
AUTH_B64=$(tshark -r "$CHALLENGE_ABS" -Y "http.authbasic" -T fields -e http.authbasic 2>/dev/null | sort -u)
set -e

if [[ -n "$AUTH_B64" ]]; then
    for b64 in $AUTH_B64; do
        echo "[HTTP Basic Auth] Credential: $b64" >> "$CREDS_OUT"
    done
fi

# B. Reassembled streams for cleartext / forms
set +e
STREAMS=$(tshark -r "$CHALLENGE_ABS" -Y "http.request.method == POST || ftp || telnet || pop || imap || smtp" -T fields -e tcp.stream 2>/dev/null | sort -nu)
set -e

for stream in $STREAMS; do
    STREAM_DATA=$(tshark -r "$CHALLENGE_ABS" -q -z "follow,tcp,ascii,$stream" 2>/dev/null || true)
    
    # Forms and HTTP bodies
    set +e
    FORM_MATCH=$(echo "$STREAM_DATA" | grep -iaE "(password=|passwd=|pwd=|pass=|login=|user=)")
    set -e
    if [[ -n "$FORM_MATCH" ]]; then
        echo -e "\n[Stream $stream - Possible Form/Cleartext Creds]" >> "$CREDS_OUT"
        echo "$FORM_MATCH" | sed 's/^/  /g' >> "$CREDS_OUT"
    fi
    
    # FTP/Telnet/POP/IMAP common sequences
    set +e
    CMD_MATCH=$(echo "$STREAM_DATA" | grep -iaE "^(USER|PASS|LOGIN) ")
    set -e
    if [[ -n "$CMD_MATCH" ]]; then
        echo -e "\n[Stream $stream - FTP/POP/IMAP/Telnet Creds]" >> "$CREDS_OUT"
        echo "$CMD_MATCH" | sed 's/^/  /g' >> "$CREDS_OUT"
    fi

    # Telnet prompt-response cleartext sequences
    set +e
    TELNET_MATCH=$(echo "$STREAM_DATA" | awk '
/^(==|Follow:|Filter:|Node |[0-9]+$|\t[0-9]+$)/ { next }
{
    line = $0
    sub(/^[ \t]+/, "", line)
    sub(/[ \t]+$/, "", line)
}
tolower(line) ~ /^([a-z0-9_-]*login|password|passwd|pwd|user|username):[ \t]*$/ {
    prompt = line
    response = ""
    got_next = 0
    while ((status = getline) > 0) {
        if ($0 ~ /^(==|Follow:|Filter:|Node |[0-9]+$|\t[0-9]+$)/) continue
        nxt = $0
        sub(/^[ \t]+/, "", nxt)
        sub(/[ \t]+$/, "", nxt)
        if (nxt == "") continue
        if (tolower(nxt) ~ /^([a-z0-9_-]*login|password|passwd|pwd|user|username):[ \t]*$/) {
            print prompt " [empty/incomplete response]"
            prompt = nxt
            continue
        }
        response = nxt
        got_next = 1
        break
    }
    if (got_next && response != "") {
        print prompt " " response
    } else {
        print prompt " [empty/incomplete response]"
    }
}')
    set -e
    if [[ -n "$TELNET_MATCH" ]]; then
        echo -e "\n[Stream $stream - Telnet Cleartext Creds]" >> "$CREDS_OUT"
        echo "$TELNET_MATCH" | sed 's/^/  /g' >> "$CREDS_OUT"
    fi
done

if [[ $(wc -l < "$CREDS_OUT") -le 1 ]]; then
    echo "No cleartext credentials or forms found." >> "$CREDS_OUT"
fi

# 3. Carve ICMP data payloads (surfaces ICMP tunneling / exfiltration flags)
ICMP_OUT="${LOOT_DIR}/icmp_payloads.out"
ICMP_RAW=$(tshark -r "$CHALLENGE_ABS" -Y "icmp && data.data" -T fields -e frame.number -e ip.src -e ip.dst -e icmp.type -e icmp.ident -e data.data 2>/dev/null || true)
if [[ -n "$ICMP_RAW" ]]; then
    log_info "network_extract.sh: ICMP data payloads detected — reconstructing to ${ICMP_OUT}"
    ICMP_TMP=$(mktemp)
    printf '%s\n' "$ICMP_RAW" > "$ICMP_TMP"
    python3 - "$ICMP_OUT" "$ICMP_TMP" <<'PYEOF' 2>/dev/null || true
import collections, sys

out_path, raw_path = sys.argv[1], sys.argv[2]
rows = []
with open(raw_path, "r", encoding="utf-8", errors="ignore") as fh:
    for line in fh:
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) < 6 or not parts[5]:
            continue
        fnum, src, dst, itype, ident, hexdata = (
            parts[0], parts[1], parts[2], parts[3], parts[4] or "-", parts[5].replace(":", "")
        )
        try:
            raw = bytes.fromhex(hexdata)
        except ValueError:
            continue
        text = "".join(chr(b) if (32 <= b <= 126 or b in (9, 10, 13)) else "." for b in raw)
        rows.append((fnum, src, dst, itype, ident, text))

if rows:
    echo_req = [r for r in rows if r[3] == "8"]
    stream_rows = echo_req if echo_req else rows

    # Deduplicated ordered echo-request payloads (removes request/reply & repeat clutter)
    unique_payloads = []
    seen_text = set()
    for r in stream_rows:
        if r[5] not in seen_text:
            seen_text.add(r[5])
            unique_payloads.append(r)

    # Per-flow concatenation grouped by (src, dst, icmp.ident)
    flows = collections.OrderedDict()
    for r in stream_rows:
        key = (r[1], r[2], r[4])
        flows.setdefault(key, []).append(r[5])

    with open(out_path, "w", encoding="utf-8") as out:
        out.write("=== TASK-NETWORK-002: ICMP Data Payloads ===\n")
        out.write(f"Packets with ICMP data: {len(rows)} (echo requests: {len(echo_req)})\n\n")
        out.write("--- ICMP Echo-Request Payloads (type=8, deduplicated) ---\n")
        for fnum, src, dst, _itype, ident, text in unique_payloads:
            out.write(f"  frame={fnum:<5s} ident={ident:<6s} {src} -> {dst} : {text}\n")
        out.write("\n--- Reconstructed Streams by Flow (src -> dst, ident) ---\n")
        for (src, dst, ident), chunks in flows.items():
            out.write(f"[flow {src} -> {dst} ident={ident}]\n")
            out.write("".join(chunks) + "\n\n")
        out.write("--- All ICMP Data Packets ---\n")
        for fnum, src, dst, itype, ident, text in rows:
            out.write(f"  frame={fnum:<5s} type={itype:<2s} ident={ident:<6s} {src} -> {dst} : {text}\n")
PYEOF
    rm -f "$ICMP_TMP"
fi

log_success "network_extract.sh: Extraction complete. Objects in ${EXTRACT_DIR}, creds in ${CREDS_OUT}."
exit 0
