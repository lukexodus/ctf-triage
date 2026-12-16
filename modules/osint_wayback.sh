#!/usr/bin/env bash
# modules/osint_wayback.sh — TASK-OSINT-004
#
# Wayback Machine CDX API query for archived snapshots of a domain.
#
# Usage:
#   osint_wayback.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 error | 2 skipped (no valid domain found / offline)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"
OUT_FILE="${LOOT_DIR}/wayback_snapshots.out"

DOMAIN=""

is_domain() {
    local val="$1"
    local val_lc="${val,,}"
    # Reject file extensions that look like TLDs
    if [[ "$val_lc" =~ \.(jpg|jpeg|png|gif|bmp|zip|rar|7z|tar|gz|pcap|pcapng|py|sh|txt|pdf|out|log|json|so|elf|exe|bin|wav|mp4)$ ]]; then
        return 1
    fi
    # Simple regex for domain (at least one dot, not matching pure IPv4/IPv6 or local/invalid)
    if [[ "$val" =~ ^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]] && ! [[ "$val" =~ ^[0-9.]+$ ]] && [[ "$val_lc" != "localhost" ]]; then
        return 0
    fi
    return 1
}

# Try extracting from file contents if challenge is a text file
if [[ -f "$CHALLENGE" ]]; then
    if [[ "$(file -b --mime-encoding -- "$CHALLENGE" 2>/dev/null || true)" == "binary" ]]; then
        log_info "osint_wayback.sh: binary file input detected — skipping Wayback lookup (exit 2)."
        exit 2
    fi
    # Search text file for domain-like strings (supporting defanged [.] notation)
    while IFS= read -r line; do
        cleaned=$(echo "$line" | sed 's/\[\.\]/./g' | tr -d '\r\n[:space:]')
        if is_domain "$cleaned"; then
            DOMAIN="$cleaned"
            break
        fi
    done < "$CHALLENGE"
else
    # Fallback: Parse domain from non-file CHALLENGE string
    tmp="${CHALLENGE#*://}"
    tmp="${tmp%%/*}"
    tmp="${tmp%%:*}"
    if is_domain "$tmp"; then
        DOMAIN="$tmp"
    fi
fi

if [[ -z "$DOMAIN" ]]; then
    log_info "osint_wayback.sh: No valid domain found in input. Skipping."
    exit 2
fi

log_info "osint_wayback.sh: Target domain identified: $DOMAIN"
log_info "osint_wayback.sh: Querying Wayback Machine CDX API..."

echo "=== TASK-OSINT-004: Wayback Machine Historical Snapshots ===" > "$OUT_FILE"
echo "Target Domain: $DOMAIN" >> "$OUT_FILE"
echo "Timestamp: $(date -u '+%Y-%m-%dT%H:%M:%SZ')" >> "$OUT_FILE"
echo "------------------------------------------------------------" >> "$OUT_FILE"

set +e
# Query the CDX API with collapse=digest to de-duplicate adjacent identical content
CDX_URL="https://web.archive.org/cdx/search/cdx?url=${DOMAIN}&matchType=prefix&output=json&collapse=digest"
RESPONSE=$(curl -s -m 15 "$CDX_URL")
curl_ec=$?
set -e

if [[ $curl_ec -ne 0 ]]; then
    log_warn "osint_wayback.sh: Failed to query Wayback Machine CDX API (exit $curl_ec)."
    echo "[!] Wayback Machine CDX API request failed (network timeout or offline)." >> "$OUT_FILE"
    exit 2
fi

if [[ -z "$RESPONSE" || "$RESPONSE" == "[]" ]]; then
    log_info "osint_wayback.sh: No archived snapshots found for domain: $DOMAIN"
    echo "No snapshots found for domain: $DOMAIN" >> "$OUT_FILE"
    exit 0
fi

# Format output using Python
python3 -c "
import sys
import json
from datetime import datetime

try:
    data = json.load(sys.stdin)
except Exception as e:
    print(f'Error parsing JSON response: {e}')
    sys.exit(1)

if not data or len(data) < 2:
    print('No snapshots found.')
    sys.exit(0)

header = data[0]
rows = data[1:]

col_map = {name: idx for idx, name in enumerate(header)}

print('Archived Snapshots (Chronological, deduplicated by digest):')
print('-' * 80)

# Sort rows chronologically by timestamp
try:
    rows.sort(key=lambda r: r[col_map['timestamp']])
except Exception:
    pass

for row in rows:
    try:
        timestamp = row[col_map['timestamp']]
        original = row[col_map['original']]
        digest = row[col_map['digest']]
        statuscode = row[col_map['statuscode']]
        mimetype = row[col_map['mimetype']]
    except KeyError:
        continue
    
    try:
        dt = datetime.strptime(timestamp, '%Y%m%d%H%M%S')
        date_str = dt.strftime('%Y-%m-%d %H:%M:%S')
    except Exception:
        date_str = timestamp
        
    wayback_url = f'https://web.archive.org/web/{timestamp}/{original}'
    print(f'[{date_str}] Status: {statuscode} | MIME: {mimetype} | Digest: {digest}')
    print(f'  URL: {wayback_url}')
    print()
" <<< "$RESPONSE" >> "$OUT_FILE" 2>/dev/null || {
    log_warn "osint_wayback.sh: Python formatter failed, dumping raw response."
    echo "$RESPONSE" >> "$OUT_FILE"
}

log_success "osint_wayback.sh: Historical snapshots recorded. See $OUT_FILE"
exit 0
