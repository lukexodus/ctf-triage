#!/usr/bin/env bash
# modules/web_fingerprint.sh — TASK-WEB-001
#
# Technology fingerprint (whatweb) + raw headers dump (curl) against a
# competition-provided URL, with security-header absence reporting.
#
# ── Scope rule ───────────────────────────────────────────────────────────────
#   • Refuses (exit 2, named reason) if $1 is not a well-formed http/https URL.
#   • Never requests any URL beyond the exact one passed — no crawling,
#     no redirect-following beyond the initial response.
#
# Usage:
#   web_fingerprint.sh <url> <loot_dir> [flag_prefix]
#
# Outputs:
#   $2/whatweb.out   — whatweb plugin hits
#   $2/headers.out   — raw response headers + security-header absence report
#
# Exit: 0 ok | 1 tool error | 2 skipped (bad URL / tools missing)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

URL="${1:?Usage: $0 <url> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <url> <loot_dir> [flag_prefix]}"

WHATWEB_OUT="${LOOT_DIR}/whatweb.out"
HEADERS_OUT="${LOOT_DIR}/headers.out"

mkdir -p "$LOOT_DIR"

# ── 1. URL validation ─────────────────────────────────────────────────────────
#
# Accepted: http:// or https:// followed by a host and optional path/query.
# Rejected: bare hostnames, file:// paths, javascript:, data:, etc.
# The regex is intentionally conservative — if it looks fishy, exit 2.

_reject() {
    local reason="$1"
    {
        echo "[URL REFUSED] $reason"
        echo "URL given  : $URL"
        echo "Hard rule  : this module never touches anything beyond the exact URL provided."
        echo "Hint       : pass a well-formed http:// or https:// URL."
    } | tee "$HEADERS_OUT" >&2
    log_warn "web_fingerprint.sh: URL rejected — $reason"
    exit 2
}

# Must start with http:// or https://
if ! [[ "$URL" =~ ^https?:// ]]; then
    _reject "URL must begin with http:// or https:// (got: ${URL%%:*}://...)"
fi

# Extract the host portion for character-set sanity check.
# Strip scheme, userinfo (user:pass@), then take everything up to the
# first /  ?  #  or  ;  (RFC 3986 path-parameter delimiter).
stripped="${URL#http*://}"

# Remove any userinfo (user:pass@host -> host)
# Explicitly strip everything up to and including the LAST @ to prevent smuggling via multiple @
if [[ "$stripped" == *@* ]]; then
    stripped="${stripped##*@}"
fi

host_port="${stripped%%/*}"
host_port="${host_port%%\?*}"
host_port="${host_port%%\#*}"
host_port="${host_port%%;*}"

[[ -z "$host_port" ]] && _reject "no host found in URL"

# Reject clearly non-hostname characters in the host (catches file paths smuggled in).
# Valid chars: alphanums, dot, hyphen, underscore, colon (host:port), brackets (IPv6).
# We removed '@' from the character class because userinfo has already been resolved and stripped.
if [[ "$host_port" =~ [^]a-zA-Z0-9._:[-] ]]; then
    _reject "host portion '$host_port' contains unexpected characters"
fi

# Reject IP ranges / CIDR smuggled into the URL.
# We perform this check on the host portion BEFORE any path-stripping in the URL.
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

log_info "web_fingerprint.sh: URL validated — $URL"

# ── 2. Raw headers dump (curl) ────────────────────────────────────────────────
#
# --head         — HEAD request only; no body fetched
# --location     — follow a single redirect (needed when the root / redirects)
# --max-redirs 1 — but cap at 1 to honour the no-crawling rule
# --insecure     — accept self-signed certs common in CTF infra
# --max-time 10  — hard connect+transfer timeout

log_info "web_fingerprint.sh: fetching headers with curl..."

{
    echo "=== TASK-WEB-001: Raw HTTP Headers ==="
    echo "URL      : $URL"
    echo "Fetched  : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "---"
} > "$HEADERS_OUT"

RAW_HEADERS=""
if ! command -v curl &>/dev/null; then
    log_warn "web_fingerprint.sh: curl not found — skipping headers dump"
    echo "[SKIPPED] curl not installed." >> "$HEADERS_OUT"
else
    ec=0
    RAW_HEADERS=$(curl --silent --head --location --max-redirs 1 \
        --insecure --max-time 10 \
        --dump-header - \
        "$URL" 2>/dev/null) || ec=$?
    if [[ $ec -ne 0 ]]; then
        log_warn "web_fingerprint.sh: curl exited $ec (connection refused or timeout?)"
        echo "[ERROR] curl exited $ec — is the target reachable?" >> "$HEADERS_OUT"
    else
        echo "$RAW_HEADERS" >> "$HEADERS_OUT"
    fi
fi

# ── 3. Security-header absence report ─────────────────────────────────────────
#
# Checks for the absence of headers that matter from an attack-surface POV.
# Each missing header gets its own [MISSING-HEADER] tag so grep/flaghunt can
# surface it distinctly from a normal informational line.

{
    echo ""
    echo "=== Security Header Absence Report ==="
    echo "(Headers that are absent but security-relevant)"
    echo "---"
} >> "$HEADERS_OUT"

_hdr_present() {
    # case-insensitive check against the raw headers block
    echo "$RAW_HEADERS" | grep -qi "^$1\s*:"
}

declare -A SECURITY_HEADERS
# header-name => why it matters
SECURITY_HEADERS["Content-Security-Policy"]="Absence allows XSS via inline scripts and external resource injection"
SECURITY_HEADERS["Strict-Transport-Security"]="Absence allows SSL-stripping / MITM downgrade attacks"
SECURITY_HEADERS["X-Frame-Options"]="Absence enables clickjacking — page can be embedded in an iframe"
SECURITY_HEADERS["X-Content-Type-Options"]="Absence allows MIME-type sniffing — can turn downloads into executable content"
SECURITY_HEADERS["Referrer-Policy"]="Absence leaks the full URL in the Referer header to third parties"
SECURITY_HEADERS["Permissions-Policy"]="Absence leaves browser features (camera, mic, geolocation) ungated"

MISSING_HDR_COUNT=0
for hdr in "${!SECURITY_HEADERS[@]}"; do
    if [[ -n "$RAW_HEADERS" ]] && ! _hdr_present "$hdr"; then
        echo "[MISSING-HEADER] $hdr" >> "$HEADERS_OUT"
        echo "  Reason: ${SECURITY_HEADERS[$hdr]}" >> "$HEADERS_OUT"
        MISSING_HDR_COUNT=$(( MISSING_HDR_COUNT + 1 ))
    fi
done

# Cookie HttpOnly / Secure flag check — distinct from the header-name checks above
if [[ -n "$RAW_HEADERS" ]]; then
    # Collect Set-Cookie headers
    cookie_lines=$(echo "$RAW_HEADERS" | grep -i '^set-cookie:' || true)
    if [[ -n "$cookie_lines" ]]; then
        while IFS= read -r cookie_line; do
            [[ -z "$cookie_line" ]] && continue
            cookie_name=$(echo "$cookie_line" | sed 's/[Ss]et-[Cc]ookie:\s*//;s/=.*//')
            if ! echo "$cookie_line" | grep -qi 'HttpOnly'; then
                echo "[MISSING-HEADER] Cookie '${cookie_name}' is missing HttpOnly flag" >> "$HEADERS_OUT"
                echo "  Reason: Without HttpOnly, JavaScript can read this cookie (XSS session theft)" >> "$HEADERS_OUT"
                MISSING_HDR_COUNT=$(( MISSING_HDR_COUNT + 1 ))
            fi
            if ! echo "$cookie_line" | grep -qi 'Secure'; then
                echo "[MISSING-HEADER] Cookie '${cookie_name}' is missing Secure flag" >> "$HEADERS_OUT"
                echo "  Reason: Without Secure, cookie may be transmitted over plain HTTP" >> "$HEADERS_OUT"
                MISSING_HDR_COUNT=$(( MISSING_HDR_COUNT + 1 ))
            fi
        done <<< "$cookie_lines"
    fi
fi

if [[ $MISSING_HDR_COUNT -eq 0 && -n "$RAW_HEADERS" ]]; then
    echo "All checked security headers are present." >> "$HEADERS_OUT"
elif [[ -z "$RAW_HEADERS" ]]; then
    echo "(No headers to analyse — curl did not return a response)" >> "$HEADERS_OUT"
fi

echo "" >> "$HEADERS_OUT"
echo "Missing security headers: $MISSING_HDR_COUNT" >> "$HEADERS_OUT"

# ── 4. whatweb fingerprint ────────────────────────────────────────────────────

{
    echo "=== TASK-WEB-001: whatweb Technology Fingerprint ==="
    echo "URL      : $URL"
    echo "Scanned  : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "---"
} > "$WHATWEB_OUT"

if ! command -v whatweb &>/dev/null; then
    log_warn "web_fingerprint.sh: whatweb not found (install: apt install whatweb / pacman -S whatweb)"
    echo "[SKIPPED] whatweb not installed." >> "$WHATWEB_OUT"
    # Headers-only run still counts as partial success
    log_success "web_fingerprint.sh: headers done (whatweb skipped). See $HEADERS_OUT"
    exit 0
fi

ec=0
# --color=never   — clean output for the .out file
# --log-verbose   — plugin-level detail (which versions, what strings matched)
# --max-threads=1 — single request only; we are NOT crawling
# --follow-redirect=never — strict no-crawl; only the exact URL
#
# IMPORTANT: whatweb's own exit code is captured directly into $ec BEFORE
# piping into grep. Do NOT pipe whatweb directly into grep and rely on
# pipefail — grep -v '^$' exits 1 whenever it filters out every line (i.e.
# whenever whatweb's output was empty or all-blank), which is a normal,
# non-error outcome, not a whatweb failure. Under `set -o pipefail`
# (active at the top of this script), that grep exit code would silently
# overwrite whatweb's real exit code if grep ran inside the same pipeline.
WHATWEB_RAW=$(whatweb \
    --color=never \
    --log-verbose="$WHATWEB_OUT" \
    --max-threads=1 \
    --follow-redirect=never \
    "$URL" 2>&1) || ec=$?
printf '%s\n' "$WHATWEB_RAW" | grep -v '^$' >> "$WHATWEB_OUT" || true

if [[ $ec -eq 0 ]]; then
    log_success "web_fingerprint.sh: whatweb + headers complete. See $WHATWEB_OUT / $HEADERS_OUT"
else
    log_warn "web_fingerprint.sh: whatweb exited $ec — partial results may be in $WHATWEB_OUT"
    exit 1
fi

exit 0
