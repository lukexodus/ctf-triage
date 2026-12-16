#!/usr/bin/env bash
# modules/web_fuzz.sh — TASK-WEB-002
#
# Scoped content discovery using ffuf.
# Starts with a small, fast wordlist. Escalates to a larger wordlist only if
# manually requested. Uses ffuf's auto-calibration to filter out wildcard 404s.
#
# ── Scope rule ───────────────────────────────────────────────────────────────
#   • Refuses (exit 2, named reason) if $1 is not a well-formed http/https URL.
#   • Never requests any URL beyond the exact base URL provided + wordlist payload.
#
# Usage:
#   web_fuzz.sh <url> <loot_dir> [flag_prefix]
#
# Outputs:
#   $2/ffuf.out
#
# Exit: 0 ok | 1 tool error | 2 skipped (bad URL / tools missing)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

URL="${1:?Usage: $0 <url> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <url> <loot_dir> [flag_prefix]}"

FFUF_OUT="${LOOT_DIR}/ffuf.out"
FFUF_FULL="${FFUF_FULL:-0}"

mkdir -p "$LOOT_DIR"

# ── 1. URL validation ─────────────────────────────────────────────────────────

_reject() {
    local reason="$1"
    {
        echo "[URL REFUSED] $reason"
        echo "URL given  : $URL"
        echo "Hard rule  : this module never touches anything beyond the exact URL provided."
        echo "Hint       : pass a well-formed http:// or https:// URL."
    } | tee "$FFUF_OUT" >&2
    log_warn "web_fuzz.sh: URL rejected — $reason"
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

log_info "web_fuzz.sh: URL validated — $URL"

# Ensure URL ends with a slash for appending FUZZ
if [[ "${URL: -1}" != "/" ]]; then
    URL="${URL}/"
fi

# ── 2. Tool availability ──────────────────────────────────────────────────────

if ! command -v ffuf &>/dev/null; then
    log_warn "web_fuzz.sh: ffuf not found (install: apt install ffuf / pacman -S ffuf)"
    echo "[SKIPPED] ffuf not installed." > "$FFUF_OUT"
    exit 2
fi

# ── 3. Wordlist selection ─────────────────────────────────────────────────────

WORDLIST="${SCRIPT_DIR}/../config/wordlists/web_small.txt"
if [[ "$FFUF_FULL" == "1" ]]; then
    # In a real environment, this could point to SecLists (e.g. raft-small-words.txt)
    # We will use common.txt if it exists, otherwise fallback to web_small.txt
    if [[ -f "/usr/share/wordlists/dirb/common.txt" ]]; then
        WORDLIST="/usr/share/wordlists/dirb/common.txt"
        log_info "web_fuzz.sh: FFUF_FULL=1 — escalating to dirb/common.txt"
    else
        log_warn "web_fuzz.sh: FFUF_FULL=1 but no large wordlist found on system. Using web_small.txt."
    fi
else
    log_info "web_fuzz.sh: phase-1 scan — small curated wordlist"
fi

if [[ ! -f "$WORDLIST" ]]; then
    log_warn "web_fuzz.sh: wordlist $WORDLIST not found"
    echo "[SKIPPED] Wordlist not found: $WORDLIST" > "$FFUF_OUT"
    exit 2
fi

# ── 4. Run ffuf ───────────────────────────────────────────────────────────────

{
    echo "=== TASK-WEB-002: ffuf Content Discovery ==="
    echo "URL      : ${URL}FUZZ"
    echo "Wordlist : $WORDLIST"
    echo "Started  : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    if [[ "$FFUF_FULL" == "0" ]]; then
        echo "# Phase 1 scan (fast, small wordlist). To escalate to a larger list:"
        echo "#   FFUF_FULL=1 modules/web_fuzz.sh '$URL' '$LOOT_DIR'"
    fi
    echo "---"
} > "$FFUF_OUT"

log_info "web_fuzz.sh: running ffuf against ${URL}FUZZ"

ec=0
# -ac : Auto-calibration to filter out wildcard 404s
# -w  : Wordlist
# -u  : Target URL
# -noninteractive : Do not ask for input
# (ffuf's -c flag is a bare boolean "colorize output" switch, default off —
#  it takes no value and there is no -c=false form. Omitting -c entirely
#  already gives uncolored output, which is what this script wants for its
#  plain-text .out file.)
ffuf -ac -w "$WORDLIST" -u "${URL}FUZZ" -noninteractive >> "$FFUF_OUT" 2>&1 || ec=$?

# ffuf exits with 0 if it completes successfully, even if nothing was found.
if [[ $ec -eq 0 ]]; then
    log_success "web_fuzz.sh: ffuf complete. See $FFUF_OUT"
else
    log_warn "web_fuzz.sh: ffuf exited $ec — see $FFUF_OUT"
    exit 1
fi

exit 0
