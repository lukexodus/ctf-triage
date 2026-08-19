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
CHALLENGE_ABS="$(realpath "$CHALLENGE")"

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

# 1. Carve Objects dynamically based on supported protocols
PROTOCOLS=$(tshark -r "$CHALLENGE_ABS" --export-objects help,help 2>&1 | grep '^     ' | tr -d ' ' || true)
for proto in $PROTOCOLS; do
    log_info "network_extract.sh: Exporting $proto objects..."
    tshark -r "$CHALLENGE_ABS" -q --export-objects "$proto,$EXTRACT_DIR" 2>/dev/null || true
done

# Recursively identify carved objects
if [[ -d "$EXTRACT_DIR" && "$(ls -A "$EXTRACT_DIR" 2>/dev/null)" ]]; then
    log_info "network_extract.sh: Objects carved! Routing back through identify.sh..."
    for obj in "$EXTRACT_DIR"/*; do
        if [[ -f "$obj" ]]; then
            obj_name=$(basename "$obj")
            obj_loot="${EXTRACT_DIR}/${obj_name}_loot"
            "${SCRIPT_DIR}/identify.sh" "$obj" "$obj_loot" || true
        fi
    done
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
    STREAM_DATA=$(tshark -r "$CHALLENGE_ABS" -q -z follow,tcp,ascii,$stream 2>/dev/null || true)
    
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

log_success "network_extract.sh: Extraction complete. Objects in ${EXTRACT_DIR}, creds in ${CREDS_OUT}."
exit 0
