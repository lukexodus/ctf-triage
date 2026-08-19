#!/usr/bin/env bash
# modules/web_graphql.sh — TASK-WEB-006
#
# GraphQL introspection check.
# Attempts to find GraphQL endpoints (via previous recon or common paths)
# and send a standard introspection query.
#
# Usage:
#   web_graphql.sh <url> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 error | 2 skipped (no endpoint or introspection disabled)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

BASE_URL="${1:?Usage: $0 <url> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <url> <loot_dir> [flag_prefix]}"
mkdir -p "$LOOT_DIR"
OUT_FILE="${LOOT_DIR}/graphql_schema.out"

URL="$BASE_URL"

_reject() {
    local reason="$1"
    {
        echo "[URL REFUSED] $reason"
        echo "URL given  : $URL"
    } > "$OUT_FILE"
    log_warn "web_graphql.sh: URL rejected — $reason"
    exit 2
}

if ! [[ "$URL" =~ ^https?:// ]]; then
    _reject "URL must begin with http:// or https:// (got: ${URL%%:*}://...)"
fi

stripped="${URL#http*://}"

if [[ "$stripped" == *@* ]]; then
    stripped="${stripped##*@}"
fi

host_port="${stripped%%/*}"
host_port="${host_port%%\?*}"
host_port="${host_port%%\#*}"
host_port="${host_port%%;*}"

[[ -z "$host_port" ]] && _reject "no host found in URL"

if [[ "$host_port" =~ [^]a-zA-Z0-9._:[-] ]]; then
    _reject "host portion '$host_port' contains unexpected characters"
fi

host_only="$host_port"
if [[ "$host_port" =~ ^\[([^\]]+)\](:[0-9]+)?$ ]]; then
    host_only="${BASH_REMATCH[1]}"
elif [[ "$host_port" =~ : ]]; then
    host_only="${host_port%%:*}"
fi

is_ipv4=0
if [[ "$host_only" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
    is_ipv4=1
fi

is_ipv6=0
if [[ "$host_only" =~ : ]]; then
    is_ipv6=1
fi

if [[ $is_ipv4 -eq 1 || $is_ipv6 -eq 1 ]]; then
    suffix="${stripped:${#host_port}}"
    if [[ "$suffix" =~ ^/([0-9]{1,3})([/\?#;]|$) ]]; then
        _reject "CIDR notation in host is not accepted"
    fi
fi

# Strip trailing slash from BASE_URL
BASE_URL="${BASE_URL%/}"

# 1. Gather potential GraphQL endpoints
# Start with base URL, and some common paths.
# If previous tools (like ffuf) found paths with "graphql", we add them.
ENDPOINTS=()

if grep -iq "graphql" "${LOOT_DIR}/whatweb.out" 2>/dev/null; then
    ENDPOINTS+=("$BASE_URL")
fi

# Add common paths
for path in "/graphql" "/api/graphql" "/v1/graphql" "/v2/graphql" "/graphql/v1" "/api"; do
    ENDPOINTS+=("${BASE_URL}${path}")
done

if [[ -f "${LOOT_DIR}/ffuf.out" ]]; then
    while read -r line; do
        if [[ "$line" =~ (/[^[:space:]]*graphql[^[:space:]]*) ]]; then
            ENDPOINTS+=("${BASE_URL}${BASH_REMATCH[1]}")
        fi
    done < <(grep -i "graphql" "${LOOT_DIR}/ffuf.out" || true)
fi

# Deduplicate endpoints
mapfile -t ENDPOINTS < <(printf "%s\n" "${ENDPOINTS[@]}" | sort -u)

# Introspection query (Types and their fields)
INTROSPECTION_QUERY='{"query":"query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { name description fields { name } } } }"}'

if ! command -v jq &> /dev/null; then
    log_warn "web_graphql.sh: jq is required but not installed."
    exit 2
fi

FOUND_SCHEMA=0

for endpoint in "${ENDPOINTS[@]}"; do
    log_info "web_graphql.sh: testing GraphQL endpoint: $endpoint"
    set +e
    # Time boxed curl, POST the query
    RESPONSE=$(curl -s -m 5 -X POST "$endpoint" \
        -H "Content-Type: application/json" \
        -H "Accept: application/json" \
        -d "$INTROSPECTION_QUERY")
    curl_ec=$?
    set -e
    
    if [[ $curl_ec -eq 0 && "$RESPONSE" == *"__schema"* ]]; then
        FOUND_SCHEMA=1
        log_success "web_graphql.sh: GraphQL Introspection succeeded at $endpoint!"
        
        echo "=== TASK-WEB-006: GraphQL Introspection ===" > "$OUT_FILE"
        echo "Endpoint: $endpoint" >> "$OUT_FILE"
        echo "Timestamp: $(date -u '+%Y-%m-%dT%H:%M:%SZ')" >> "$OUT_FILE"
        echo "-------------------------------------------" >> "$OUT_FILE"
        
        # Extract sensitive looking types
        echo "[!] SENSITIVE / INTERESTING TYPES FOUND:" >> "$OUT_FILE"
        echo "$RESPONSE" | jq -r '
            .data.__schema.types[] 
            | select(.name | test("(?i)(admin|secret|internal|debug|hidden|flag|token|password|auth|user)")) 
            | "- Type: \(.name)\n  Fields: \([.fields[]?.name] | join(", "))"' >> "$OUT_FILE" 2>/dev/null || true
            
        echo "-------------------------------------------" >> "$OUT_FILE"
        echo "[*] FULL RAW SCHEMA DUMP (Formatted):" >> "$OUT_FILE"
        echo "$RESPONSE" | jq '.' >> "$OUT_FILE" 2>/dev/null || echo "$RESPONSE" >> "$OUT_FILE"
        
        break
    fi
done

if [[ $FOUND_SCHEMA -eq 1 ]]; then
    log_success "web_graphql.sh: Introspection complete. See $OUT_FILE"
    exit 0
else
    log_info "web_graphql.sh: no GraphQL endpoint found, or introspection is disabled. (skipped)"
    exit 2
fi
