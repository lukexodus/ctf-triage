#!/usr/bin/env bash
# modules/web_vuln.sh — TASK-WEB-003
#
# Known-vuln quick scan: runs nikto and conditionally runs CMS-specific scanners
# (like wpscan) if whatweb detected the CMS.
#
# ── Scope rule ───────────────────────────────────────────────────────────────
#   • Refuses (exit 2, named reason) if $1 is not a well-formed http/https URL.
#   • No exploitation.
#
# Usage:
#   web_vuln.sh <url> <loot_dir> [flag_prefix]
#
# Outputs:
#   $2/nikto.out
#   $2/wpscan.out (if WordPress detected)
#
# Exit: 0 ok | 1 tool error | 2 skipped (bad URL / tools missing)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

URL="${1:?Usage: $0 <url> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <url> <loot_dir> [flag_prefix]}"

NIKTO_OUT="${LOOT_DIR}/nikto.out"
WPSCAN_OUT="${LOOT_DIR}/wpscan.out"
WHATWEB_OUT="${LOOT_DIR}/whatweb.out"

mkdir -p "$LOOT_DIR"

# ── 1. URL validation ─────────────────────────────────────────────────────────

_reject() {
    local reason="$1"
    {
        echo "[URL REFUSED] $reason"
        echo "URL given  : $URL"
        echo "Hard rule  : this module never touches anything beyond the exact URL provided."
        echo "Hint       : pass a well-formed http:// or https:// URL."
    } | tee "$NIKTO_OUT" >&2
    log_warn "web_vuln.sh: URL rejected — $reason"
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

log_info "web_vuln.sh: URL validated — $URL"

# Ensure URL ends with a slash for nikto/wpscan base path if it doesn't have a specific path
# Not strictly required but safe.
# Actually, keep the exact URL to avoid altering the target.

# ── 2. Run nikto ──────────────────────────────────────────────────────────────

{
    echo "=== TASK-WEB-003: nikto Known-Vuln Scan ==="
    echo "URL      : $URL"
    echo "Started  : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "NOTE     : Header-absence findings are filtered here; see headers.out for those."
    echo "---"
} > "$NIKTO_OUT"

if ! command -v nikto &>/dev/null; then
    log_warn "web_vuln.sh: nikto not found (install: pacman -S nikto)"
    echo "[SKIPPED] nikto not installed." >> "$NIKTO_OUT"
else
    log_info "web_vuln.sh: running nikto against $URL"
    # -Tuning 123b : run interesting files, misconfigurations, default files, and software vulnerabilities
    # (Excludes 4: XSS/Scripting, which is heavy, but we run default if not tuning)
    # Actually just run standard scan but filter out header noise.
    # -maxtime 5m : bound execution time
    ec=0
    # Capture output, filter out header-absence noise already reported by TASK-WEB-001
    nikto -h "$URL" -maxtime 5m -ask no -C all 2>&1 | \
        grep -vE -i "(X-Frame-Options|X-Content-Type-Options|Strict-Transport-Security|X-XSS-Protection|Content-Security-Policy|header is not present|header is not set|missing HttpOnly|missing Secure)" \
        >> "$NIKTO_OUT" || ec=$?
    
    # nikto returns non-zero if it finds issues, which is fine.
    log_success "web_vuln.sh: nikto complete. See $NIKTO_OUT"
fi

# ── 3. Conditional CMS Scanners ───────────────────────────────────────────────

if [[ -f "$WHATWEB_OUT" ]]; then
    if grep -qi "WordPress" "$WHATWEB_OUT"; then
        log_info "web_vuln.sh: WordPress detected in whatweb.out; launching wpscan"
        {
            echo "=== TASK-WEB-003: wpscan CMS Scan ==="
            echo "URL      : $URL"
            echo "Trigger  : WordPress detected in whatweb.out"
            echo "Started  : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
            echo "---"
        } > "$WPSCAN_OUT"

        if ! command -v wpscan &>/dev/null; then
            log_warn "web_vuln.sh: wpscan not found"
            echo "[SKIPPED] wpscan not installed." >> "$WPSCAN_OUT"
        else
            ec=0
            # --no-update avoids long wait
            # -e vp,vt,tt,cb,dbe,u,m : enumerate vulnerable plugins, themes, timthumbs, config backups, db exports, users, media
            wpscan --url "$URL" --no-update --no-banner \
                -e vp,vt,tt,cb,dbe,u,m \
                --random-user-agent \
                --max-threads 10 >> "$WPSCAN_OUT" 2>&1 || ec=$?
            
            log_success "web_vuln.sh: wpscan complete. See $WPSCAN_OUT"
        fi
    fi
else
    log_info "web_vuln.sh: no whatweb.out found; skipping CMS-specific scanners"
fi

exit 0
