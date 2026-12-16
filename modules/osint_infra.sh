#!/usr/bin/env bash
# modules/osint_infra.sh — TASK-OSINT-002
#
# Domain/infrastructure lookups (whois, dig, crt.sh).
#
# Usage:
#   osint_infra.sh <challenge> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-flag{}"

mkdir -p "$LOOT_DIR"

WHOIS_OUT="${LOOT_DIR}/whois.out"
DIG_OUT="${LOOT_DIR}/dig.out"
CRTSH_OUT="${LOOT_DIR}/crtsh.out"

DOMAINS=()

# 1. Determine if input is a local file vs. a bare domain string
if [[ -f "$CHALLENGE" ]]; then
    # Never scan binary files (JPEG/PNG/ZIP/PCAP/ELF) for fake domain matches
    if [[ "$(file -b --mime-encoding -- "$CHALLENGE" 2>/dev/null || true)" == "binary" ]]; then
        log_info "osint_infra.sh: binary file input detected — skipping domain lookups (exit 2)."
        exit 2
    fi
    # Extract domain-like strings (normalizing defanged [.] notation too)
    set +e
    EXTRACTED=$(sed 's/\[\.\]/./g' "$CHALLENGE" | grep -oE '\b[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}\b' | sort -u)
    set -e
    for d in $EXTRACTED; do
        DOMAINS+=("$d")
    done
elif [[ "$CHALLENGE" =~ ^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]]; then
    DOMAINS+=("$CHALLENGE")
fi

# Filter out common noise domains and file-extension false positives
FILTERED_DOMAINS=()
for dom in "${DOMAINS[@]:-}"; do
    if [[ -z "$dom" ]]; then
        continue
    fi
    dom_lc="${dom,,}"
    if [[ "$dom_lc" =~ ^(google\.com|github\.com|example\.com|w3\.org|localhost|schema\.org|xmlsoap\.org|openxmlformats\.org)$ ]]; then
        continue
    fi
    if [[ "$dom_lc" =~ \.(jpg|jpeg|png|gif|bmp|webp|svg|zip|rar|7z|tar|gz|pcap|pcapng|py|sh|txt|pdf|out|log|json|xml|html|css|js|so|elf|exe|dll|bin|img|wav|mp3|mp4|avi|doc|docx|xls|xlsx)$ ]]; then
        continue
    fi
    FILTERED_DOMAINS+=("$dom")
    if [[ ${#FILTERED_DOMAINS[@]} -ge 10 ]]; then
        log_warn "osint_infra.sh: capping lookups at 10 unique domains to prevent competition stall."
        break
    fi
done

if [[ ${#FILTERED_DOMAINS[@]} -eq 0 ]]; then
    log_info "osint_infra.sh: No domains found to look up. Skipping."
    exit 2
fi

log_info "osint_infra.sh: Running lookups on domains: ${FILTERED_DOMAINS[*]} (TASK-OSINT-002)..."

echo "=== TASK-OSINT-002: Domain & Infrastructure Lookups ===" > "$DIG_OUT"
echo "=== TASK-OSINT-002: Whois Information ===" > "$WHOIS_OUT"
echo "=== TASK-OSINT-002: Certificate Transparency (crt.sh) ===" > "$CRTSH_OUT"

for dom in "${FILTERED_DOMAINS[@]}"; do
    log_info "osint_infra.sh: Processing $dom..."
    
    # A. dig (A, MX, TXT, NS records)
    if command -v dig &> /dev/null; then
        echo -e "\n------------------------------------------------------" >> "$DIG_OUT"
        echo "Domain: $dom" >> "$DIG_OUT"
        echo "------------------------------------------------------" >> "$DIG_OUT"
        
        echo -e "\n[A Records]" >> "$DIG_OUT"
        timeout 15 dig +short "$dom" A >> "$DIG_OUT" || true
        
        echo -e "\n[MX Records]" >> "$DIG_OUT"
        timeout 15 dig +short "$dom" MX >> "$DIG_OUT" || true
        
        echo -e "\n[NS Records]" >> "$DIG_OUT"
        timeout 15 dig +short "$dom" NS >> "$DIG_OUT" || true
        
        echo -e "\n[TXT Records]" >> "$DIG_OUT"
        TXT_RECS=$(timeout 15 dig +short "$dom" TXT || true)
        echo "$TXT_RECS" >> "$DIG_OUT"
        
        # Check TXT records specifically for flag-shaped content
        if [[ -n "$TXT_RECS" ]]; then
            set +e
            FLAG_MATCH=$(echo "$TXT_RECS" | grep -iE "$FLAG_PREFIX")
            set -e
            if [[ -n "$FLAG_MATCH" ]]; then
                log_success "osint_infra.sh: Flag-shaped content detected in TXT records for $dom!"
                echo -e "\n[!] CRITICAL: Flag-shaped content detected in TXT records:" >> "$DIG_OUT"
                echo "$FLAG_MATCH" >> "$DIG_OUT"
            fi
        fi
    else
        log_warn "osint_infra.sh: dig not found in PATH."
    fi
    
    # B. whois
    if command -v whois &> /dev/null; then
        echo -e "\n------------------------------------------------------" >> "$WHOIS_OUT"
        echo "Domain: $dom" >> "$WHOIS_OUT"
        echo "------------------------------------------------------" >> "$WHOIS_OUT"
        timeout 20 whois "$dom" >> "$WHOIS_OUT" 2>/dev/null || true
    else
        log_warn "osint_infra.sh: whois not found in PATH."
    fi
    
    # C. crt.sh query
    echo -e "\n------------------------------------------------------" >> "$CRTSH_OUT"
    echo "Domain: $dom" >> "$CRTSH_OUT"
    echo "------------------------------------------------------" >> "$CRTSH_OUT"
    
    set +e
    CRTSH_RESP=$(timeout 20 curl -s "https://crt.sh/?q=${dom}&output=json")
    CRTSH_STATUS=$?
    set -e
    
    if [[ $CRTSH_STATUS -eq 0 ]] && [[ -n "$CRTSH_RESP" ]] && ! echo "$CRTSH_RESP" | grep -q "Invalid numeric literal"; then
        # Parse, split common/alternative names, deduplicate, and sort
        echo "$CRTSH_RESP" | jq -r '.[].name_value' 2>/dev/null | tr '\n' ' ' | tr ' ' '\n' | sort -u >> "$CRTSH_OUT" || true
    else
        log_warn "osint_infra.sh: crt.sh query failed or rate-limited for $dom."
        echo "crt.sh query failed or rate-limited." >> "$CRTSH_OUT"
    fi
done

log_success "osint_infra.sh: Lookups complete. Output in: $LOOT_DIR"
exit 0
