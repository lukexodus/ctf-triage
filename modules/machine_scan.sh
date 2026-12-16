#!/usr/bin/env bash
# modules/machine_scan.sh — TASK-MACHINE-001
#
# Scoped nmap service/version enumeration against a competition-provided
# host or host:port.
#
# ── Safety-first scope rules (hard operating rules, not preferences) ─────────
#   • Refuses to run if $1 does not parse as a hostname/IP (with optional port).
#   • Never resolves, expands, or CIDR-ranges the target — scans exactly what
#     is passed and nothing else.
#   • Filesystem paths, URLs with schemes, and anything with path components
#     are rejected outright.
#
# ── Scan strategy ────────────────────────────────────────────────────────────
#   Phase 1 (default, fast):  top-1000 ports  — SYN scan + version detection
#   Phase 2 (escalation):     full 65535 ports — run manually with NMAP_FULL=1
#
# Usage:
#   machine_scan.sh <host_or_host:port> <loot_dir> [flag_prefix]
#   NMAP_FULL=1 machine_scan.sh <target> <loot_dir>   # opt-in full scan
#
# Outputs: $2/nmap.out
# Exit:  0 ran ok | 1 nmap error | 2 skipped (bad target / nmap not found)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

TARGET="${1:?Usage: $0 <host_or_host:port> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <host_or_host:port> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"
: "$FLAG_PREFIX"

NMAP_OUT="${LOOT_DIR}/nmap.out"
NMAP_STDERR_OUT="${LOOT_DIR}/nmap_stderr.out"
NMAP_FULL="${NMAP_FULL:-0}"   # set to 1 externally to enable the full-port escalation

mkdir -p "$LOOT_DIR"

# ── 1. Target validation ──────────────────────────────────────────────────────
#
# Accepted forms:
#   hostname          e.g.  challenge.hack4gov.io
#   hostname:port     e.g.  challenge.hack4gov.io:8080
#   IPv4              e.g.  10.0.0.1
#   IPv4:port         e.g.  10.0.0.1:4444
#   [IPv6]            e.g.  [::1]
#   [IPv6]:port       e.g.  [::1]:8080
#
# Rejected:
#   /path/to/file          (filesystem path)
#   http://...             (URL with scheme)
#   192.168.1.0/24         (CIDR — would scan a range)
#   anything with spaces

_reject() {
    local reason="$1"
    {
        echo "[SCAN REFUSED] $reason"
        echo "Target given : $TARGET"
        echo "Hard rule    : this module never scans beyond the exact target provided."
        echo "Hint         : $1 — pass a bare hostname or IP (with optional :port)."
    } | tee "$NMAP_OUT" >&2
    log_warn "machine_scan.sh: target rejected — $reason"
    exit 2
}

# No spaces
[[ "$TARGET" =~ [[:space:]] ]] && _reject "target contains whitespace"

# Reject anything starting with / or ~ (filesystem path)
[[ "$TARGET" =~ ^[/~] ]] && _reject "looks like a filesystem path, not a host"

# Reject schemes (http://, https://, ftp://, etc.)
[[ "$TARGET" =~ ^[a-zA-Z][a-zA-Z0-9+\-]*:// ]] && _reject "URL schemes are not accepted; strip the scheme and any path"

# Reject CIDR notation — would scope-creep onto an entire subnet
[[ "$TARGET" =~ /[0-9]{1,3}$ ]] && _reject "CIDR notation rejected — scans exactly one host only"

# Parse host and optional port
HOST=""
PORT=""

if [[ "$TARGET" =~ ^\[([^\]]+)\](:([0-9]{1,5}))?$ ]]; then
    # IPv6 bracketed form: [::1] or [::1]:8080
    HOST="${BASH_REMATCH[1]}"
    PORT="${BASH_REMATCH[3]:-}"
elif [[ "$TARGET" =~ ^([^:]+):([0-9]{1,5})$ ]]; then
    # hostname:port or IPv4:port
    HOST="${BASH_REMATCH[1]}"
    PORT="${BASH_REMATCH[2]}"
else
    # Bare hostname or IPv4
    HOST="$TARGET"
    PORT=""
fi

# Hostname must not be empty
[[ -z "$HOST" ]] && _reject "could not extract a host from the target string"

# Validate hostname/IP characters (RFC 952 / RFC 1123 + IPv4/IPv6 hex chars only)
# Rejects things like "../etc/passwd" that slipped past the path check above
if ! [[ "$HOST" =~ ^[a-zA-Z0-9._:\-]+$ ]]; then
    _reject "host contains characters not valid in a hostname or IP address"
fi

# Port range check (if supplied)
if [[ -n "$PORT" ]] && { [[ "$PORT" -lt 1 ]] || [[ "$PORT" -gt 65535 ]]; }; then
    _reject "port $PORT is outside the valid range 1-65535"
fi

log_info "machine_scan.sh: target validated — host='$HOST' port='${PORT:-<any>}'"

# ── 2. nmap availability ──────────────────────────────────────────────────────
if ! command -v nmap &>/dev/null; then
    log_warn "machine_scan.sh: nmap not found in PATH (install: apt install nmap / pacman -S nmap)"
    echo "[SKIPPED] nmap not installed." > "$NMAP_OUT"
    exit 2
fi

# ── 3. Build nmap argument list ───────────────────────────────────────────────
#
# Core flags (always):
#   -sV          version detection
#   -sC          default scripts (equivalent to --script=default)
#   -oN FILE     normal output format (human-readable, also greppable)
#   --open       only report open ports (reduces noise)
#   -T4          aggressive timing — safe on a CTF infra; adjust if needed
#
# Port selection:
#   Phase 1 (default):  --top-ports 1000  (fast triage — covers ~90% of common services)
#   Phase 2 (NMAP_FULL=1): -p-            (all 65535 ports — slower, run if time allows)
#
# If a specific port was extracted from host:port, pin to just that port (-p PORT).

NMAP_ARGS=(-sV -sC --open -T4 -oN "$NMAP_OUT")

if [[ -n "$PORT" ]]; then
    NMAP_ARGS+=(-p "$PORT")
    log_info "machine_scan.sh: single-port mode — scanning port $PORT only"
elif [[ "$NMAP_FULL" == "1" ]]; then
    NMAP_ARGS+=(-p-)
    log_info "machine_scan.sh: NMAP_FULL=1 — full 65535-port scan (this will be slow)"
    echo "# To run the faster top-1000-port scan instead: unset NMAP_FULL" >> "$NMAP_OUT"
else
    NMAP_ARGS+=(--top-ports 1000)
    log_info "machine_scan.sh: phase-1 scan — top-1000 ports"
    echo "# Phase 1 scan (top-1000 ports). To escalate to all ports:" >> "$NMAP_OUT"
    echo "#   NMAP_FULL=1 modules/machine_scan.sh '$TARGET' '$LOOT_DIR'" >> "$NMAP_OUT"
fi

# ── 4. Run nmap ───────────────────────────────────────────────────────────────
log_info "machine_scan.sh: running: nmap ${NMAP_ARGS[*]} $HOST"

{
    echo "=== TASK-MACHINE-001: nmap scan ==="
    echo "Target    : $HOST${PORT:+:$PORT}"
    echo "Timestamp : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "Command   : nmap ${NMAP_ARGS[*]} $HOST"
    echo "---"
} >> "$NMAP_OUT"

# NOTE: nmap's own stdout/stderr is captured separately (NMAP_STDERR_OUT)
# rather than appended to $NMAP_OUT, to avoid two independent write
# mechanisms (-oN's own file write, plus a shell stdout redirect)
# targeting the same file. Whether the ORIGINAL combined-write pattern
# actually caused duplicate port-table entries in $NMAP_OUT (and
# therefore duplicate searchsploit/credential-probe rounds in
# machine_cve.sh / machine_creds.sh, which both grep $NMAP_OUT for open
# ports) was never confirmed against a real nmap run — this fix removes
# the structural risk without confirming whether the original issue was
# actually triggering. If stale duplicate-port symptoms are still
# observed in machine_cve.sh/machine_creds.sh output after this fix,
# that would indicate a different root cause and needs its own
# investigation.
ec=0
nmap "${NMAP_ARGS[@]}" "$HOST" >> "$NMAP_STDERR_OUT" 2>&1 || ec=$?

if [[ $ec -eq 0 ]]; then
    log_success "machine_scan.sh: nmap complete — see ${NMAP_OUT}"
else
    log_error "machine_scan.sh: nmap exited $ec — see ${NMAP_OUT}"
    exit 1
fi

exit 0
