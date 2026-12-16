#!/usr/bin/env bash
# modules/machine_cve.sh — TASK-MACHINE-002
#
# Cross-reference TASK-MACHINE-001's fingerprinted service versions against
# searchsploit's local exploit-db mirror.
#
# Usage:
#   machine_cve.sh <target> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

TARGET="${1:?Usage: $0 <target> <loot_dir>}"
: "$TARGET"
LOOT_DIR="${2:?Usage: $0 <target> <loot_dir>}"

NMAP_OUT="${LOOT_DIR}/nmap.out"
SEARCH_OUT="${LOOT_DIR}/searchsploit.out"

if [[ ! -f "$NMAP_OUT" ]]; then
    log_warn "machine_cve.sh: nmap.out not found in $LOOT_DIR — run machine_scan.sh first"
    exit 2
fi

if ! command -v searchsploit &>/dev/null; then
    log_warn "machine_cve.sh: searchsploit not found in PATH (install: exploitdb)"
    echo "[SKIPPED] searchsploit not installed." > "$SEARCH_OUT"
    exit 2
fi

echo "=== TASK-MACHINE-002: searchsploit CVE correlation ===" > "$SEARCH_OUT"
echo "Timestamp: $(date -u '+%Y-%m-%dT%H:%M:%SZ')" >> "$SEARCH_OUT"
echo "---" >> "$SEARCH_OUT"

found_cve=0

# Extract lines from nmap.out that look like open ports with version info
# Format: PORT/tcp open SERVICE VERSION
# Example: 22/tcp open ssh OpenSSH 8.2p1 Ubuntu 4ubuntu0.11
while read -r port _ service desc; do
    if [[ -z "${desc:-}" ]]; then continue; fi
    
    # Strip everything in parentheses (OS guesses, etc.)
    desc_clean=$(echo "$desc" | sed 's/([^)]*)//g')
    
    # Extract product (words before first digit) and version (first word with digit)
    read -r -a words <<< "$desc_clean"
    product=""
    version=""
    for w in "${words[@]}"; do
        if [[ "$w" =~ [0-9] ]]; then
            version="$w"
            break
        else
            product="$product $w"
        fi
    done
    product=$(echo "$product" | xargs) # trim leading/trailing space
    
    if [[ -z "$product" ]]; then continue; fi
    
    echo "[*] Service: $port ($service) -> Product: '$product', Version: '${version:-<none>}'" >> "$SEARCH_OUT"
    
    if [[ -n "$version" ]]; then
        # 1. Exact Version Match
        echo "  [Exact Version Match] Query: searchsploit -t \"$product\" \"$version\"" >> "$SEARCH_OUT"
        set +e
        res_exact=$(searchsploit --disable-colour -t "$product" "$version" 2>/dev/null | grep -v "Exploits: No Results")
        set -e
        
        if [[ -n "$res_exact" && ! "$res_exact" =~ "No Results" ]]; then
            echo "$res_exact" | sed 's/^/    /' >> "$SEARCH_OUT"
            found_cve=1
        else
            echo "    No exact version matches found." >> "$SEARCH_OUT"
        fi
        echo "" >> "$SEARCH_OUT"
        
        # 2. Product Near Match (Different/Unknown Version)
        echo "  [Product Near Match] Query: searchsploit -t \"$product\"" >> "$SEARCH_OUT"
        set +e
        res_prod=$(searchsploit --disable-colour -t "$product" 2>/dev/null | grep -v "Exploits: No Results")
        set -e
        
        if [[ -n "$res_prod" && ! "$res_prod" =~ "No Results" ]]; then
            # Show only top 15 results for near matches to avoid flooding the report
            echo "$res_prod" | head -n 15 | sed 's/^/    /' >> "$SEARCH_OUT"
            if [[ $(echo "$res_prod" | wc -l) -gt 15 ]]; then
                echo "    ... (truncated, see \`searchsploit -t \"$product\"\` for full list)" >> "$SEARCH_OUT"
            fi
            found_cve=1
        else
            echo "    No product matches found." >> "$SEARCH_OUT"
        fi
        
    else
        # No version detected, just product match
        echo "  [Product Match] Query: searchsploit -t \"$product\"" >> "$SEARCH_OUT"
        set +e
        res_prod=$(searchsploit --disable-colour -t "$product" 2>/dev/null | grep -v "Exploits: No Results")
        set -e
        
        if [[ -n "$res_prod" && ! "$res_prod" =~ "No Results" ]]; then
            echo "$res_prod" | head -n 15 | sed 's/^/    /' >> "$SEARCH_OUT"
            if [[ $(echo "$res_prod" | wc -l) -gt 15 ]]; then
                echo "    ... (truncated, see \`searchsploit -t \"$product\"\` for full list)" >> "$SEARCH_OUT"
            fi
            found_cve=1
        else
            echo "    No product matches found." >> "$SEARCH_OUT"
        fi
    fi
    echo "---" >> "$SEARCH_OUT"
done < <(grep -E '^[0-9]+/[a-z]+\s+open\s+' "$NMAP_OUT")

if [[ $found_cve -eq 1 ]]; then
    log_success "machine_cve.sh: searchsploit complete — potential CVEs found. See $SEARCH_OUT"
else
    log_info "machine_cve.sh: searchsploit complete — no results found."
fi

exit 0
