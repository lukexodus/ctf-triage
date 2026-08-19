#!/usr/bin/env bash
# modules/web_params.sh — TASK-WEB-005
#
# Manual-testing parameter report.
# Passively fetches the base URL and discovered paths (from ffuf.out) to
# enumerate query parameters and form inputs. Organises findings by injection
# candidate type (LFI, SQLi, SSRF, etc.).
#
# ── Scope rule ───────────────────────────────────────────────────────────────
#   • Refuses (exit 2) if $1 is not a well-formed http/https URL.
#   • Strictly passive: fetches pages to parse HTML, but sends NO payloads.
#
# Usage:
#   web_params.sh <url> <loot_dir> [flag_prefix]
#
# Outputs:
#   $2/parameters.out
#
# Exit: 0 ok | 1 tool error | 2 skipped (bad URL)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

URL="${1:?Usage: $0 <url> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <url> <loot_dir> [flag_prefix]}"

PARAMS_OUT="${LOOT_DIR}/parameters.out"
FFUF_OUT="${LOOT_DIR}/ffuf.out"

mkdir -p "$LOOT_DIR"

# ── 1. URL validation ─────────────────────────────────────────────────────────

_reject() {
    local reason="$1"
    {
        echo "[URL REFUSED] $reason"
        echo "URL given  : $URL"
    } >&2
    log_warn "web_params.sh: URL rejected — $reason"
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

if [[ "${URL: -1}" != "/" ]]; then
    URL="${URL}/"
fi

log_info "web_params.sh: URL validated — $URL"

# ── 2. Gather URLs to analyze ─────────────────────────────────────────────────

# We start with the base URL
TARGETS=("$URL")

# Add successful hits from ffuf (if available)
if [[ -f "$FFUF_OUT" ]]; then
    # ffuf outputs hits in formats like:
    # admin                   [Status: 200, Size: 1234, Words: 45, Lines: 6]
    # We grep for lines with Status: 200|301|302 and extract the first word.
    while read -r line; do
        # Extract the path from the ffuf standard output line
        if [[ "$line" =~ \[Status:\ (200|301|302) ]]; then
            path=$(echo "$line" | awk '{print $1}')
            # Avoid obvious binaries / images
            if ! [[ "$path" =~ \.(jpg|png|gif|css|js|woff|ttf|ico|svg|pdf)$ ]]; then
                TARGETS+=("${URL}${path}")
            fi
        fi
    done < <(grep -E '\[Status: (200|301|302)' "$FFUF_OUT" 2>/dev/null || true)
fi

# Unique targets, max 20 to avoid deep crawling
readarray -t UNIQUE_TARGETS < <(printf '%s\n' "${TARGETS[@]}" | sort -u | head -n 20)

# ── 3. Passively fetch and parse parameters ───────────────────────────────────

log_info "web_params.sh: passively gathering parameters from ${#UNIQUE_TARGETS[@]} endpoints..."

declare -A LFI_PARAMS=()
declare -A SQLI_PARAMS=()
declare -A SSRF_PARAMS=()
declare -A XSS_PARAMS=()
declare -A OTHER_PARAMS=()

_classify_and_store() {
    local endpoint="$1"
    local param="$2"
    local p_lower="${param,,}"
    
    # Heuristic classification for triage prioritization
    if [[ "$p_lower" =~ ^(file|path|dir|page|include|template|doc|folder|root|load)$ ]]; then
        LFI_PARAMS["$endpoint|$param"]="Filename/Path (LFI/RFI Candidate)"
    elif [[ "$p_lower" =~ (id|^no$|^num$|^uid$|pid|user_id) ]]; then
        SQLI_PARAMS["$endpoint|$param"]="Numeric ID (SQLi/IDOR Candidate)"
    elif [[ "$p_lower" =~ ^(url|uri|redirect|next|link|site|dest|target|go|return)$ ]]; then
        SSRF_PARAMS["$endpoint|$param"]="URL/Redirect (SSRF/OpenRedirect Candidate)"
    elif [[ "$p_lower" =~ ^(q|query|search|keyword|name|msg|message|text)$ ]]; then
        XSS_PARAMS["$endpoint|$param"]="Search/Input String (XSS Candidate)"
    else
        OTHER_PARAMS["$endpoint|$param"]="Generic Parameter"
    fi
}

for target in "${UNIQUE_TARGETS[@]}"; do
    # Fetch HTML silently
    html=$(curl --silent --max-time 5 --insecure -L --max-redirs 1 "$target" 2>/dev/null) || true
    [[ -z "$html" ]] && continue
    
    # 1. Parse <input name="X">, <select name="X">, <textarea name="X">
    # Note: Bash regex and grep -oP are used to extract parameter names safely.
    inputs=$(echo "$html" | grep -ioP '<(?:input|select|textarea)[^>]+name=["'\'']?\K([^"'\'' >]+)' || true)
    for param in $inputs; do
        [[ -n "$param" ]] && _classify_and_store "$target" "$param"
    done
    
    # 2. Parse query parameters from href="..." or action="..."
    # e.g., action="login.php?user=1" -> user
    urls=$(echo "$html" | grep -ioP '(?:href|action)=["'\'']?\K([^"'\'' >]+)' || true)
    for href in $urls; do
        if [[ "$href" == *"?"* ]]; then
            query_string="${href#*\?}"
            # Split by &
            IFS='&' read -ra pairs <<< "$query_string"
            for pair in "${pairs[@]}"; do
                param="${pair%%=*}"
                [[ -n "$param" ]] && _classify_and_store "$target" "$param"
            done
        fi
    done
done

# ── 4. Generate Report ────────────────────────────────────────────────────────

{
    echo "=== TASK-WEB-005: Manual-Testing Parameter Report ==="
    echo "Base URL : $URL"
    echo "Endpoints: ${#UNIQUE_TARGETS[@]} passively analysed"
    echo "Started  : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "NOTE     : This report flags likely injection points for manual testing."
    echo "           No payloads were sent."
    echo "---"
} > "$PARAMS_OUT"

_print_category() {
    local title="$1"
    declare -n dict="$2"
    
    if [[ ${#dict[@]} -gt 0 ]]; then
        echo "" >> "$PARAMS_OUT"
        echo "[ $title ]" >> "$PARAMS_OUT"
        for key in $(printf '%s\n' "${!dict[@]}" | sort); do
            local endpoint="${key%|*}"
            local param="${key#*|}"
            local desc="${dict[$key]}"
            printf "  %-15s : %-40s -> %s\n" "$param" "$endpoint" "$desc" >> "$PARAMS_OUT"
        done
    fi
}

_print_category "HIGH PRIORITY: Local File Inclusion (LFI) / Path Traversal" LFI_PARAMS
_print_category "HIGH PRIORITY: SQL Injection (SQLi) / IDOR" SQLI_PARAMS
_print_category "HIGH PRIORITY: Server-Side Request Forgery (SSRF) / Open Redirect" SSRF_PARAMS
_print_category "MEDIUM PRIORITY: Cross-Site Scripting (XSS)" XSS_PARAMS
_print_category "LOWER PRIORITY: Unclassified Parameters" OTHER_PARAMS

if [[ ${#LFI_PARAMS[@]} -eq 0 && ${#SQLI_PARAMS[@]} -eq 0 && ${#SSRF_PARAMS[@]} -eq 0 && ${#XSS_PARAMS[@]} -eq 0 && ${#OTHER_PARAMS[@]} -eq 0 ]]; then
    echo "" >> "$PARAMS_OUT"
    echo "[-] No obvious parameters or forms discovered across analysed endpoints." >> "$PARAMS_OUT"
    log_info "web_params.sh: no parameters discovered."
else
    total=$(( ${#LFI_PARAMS[@]} + ${#SQLI_PARAMS[@]} + ${#SSRF_PARAMS[@]} + ${#XSS_PARAMS[@]} + ${#OTHER_PARAMS[@]} ))
    log_success "web_params.sh: parameter enumeration complete. $total unique parameters classified. See $PARAMS_OUT"
fi

exit 0
