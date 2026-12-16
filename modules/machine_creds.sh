#!/usr/bin/env bash
# modules/machine_creds.sh — TASK-MACHINE-003
#
# Curated default-credential check against services identified by TASK-MACHINE-001.
#
# ── Scope & safety rules ─────────────────────────────────────────────────────
#   • Hard-caps: MAX_CREDS_PER_SERVICE attempts per service (default 10).
#   • Rate-limit: CRED_DELAY seconds between attempts (default 1s).
#   • This is a factory-defaults detector, NOT a bruteforce tool.
#   • Every attempt is logged with a timestamp and full target before being made,
#     so there is always a clear audit trail of what was tried against shared infra.
#
# Usage:
#   machine_creds.sh <target> <loot_dir> [flag_prefix]
#
# Outputs: $2/default_creds.out
# Exit:  0 hit(s) found | 1 no hits | 2 skipped (no nmap.out / tools missing)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

TARGET="${1:?Usage: $0 <target> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <target> <loot_dir>}"

NMAP_OUT="${LOOT_DIR}/nmap.out"
CREDS_OUT="${LOOT_DIR}/default_creds.out"
CREDS_FILE="${SCRIPT_DIR}/../config/wordlists/default_creds.txt"

# ── Tuneable limits (override via env) ────────────────────────────────────────
MAX_CREDS_PER_SERVICE="${MAX_CREDS_PER_SERVICE:-10}"  # hard cap per service
CRED_DELAY="${CRED_DELAY:-1}"                         # seconds between attempts

# ── Pre-flight ────────────────────────────────────────────────────────────────
if [[ ! -f "$NMAP_OUT" ]]; then
    log_warn "machine_creds.sh: nmap.out not found — run machine_scan.sh first"
    exit 2
fi

if [[ ! -f "$CREDS_FILE" ]]; then
    log_warn "machine_creds.sh: credential list not found: $CREDS_FILE"
    exit 2
fi

mkdir -p "$LOOT_DIR"

{
    echo "=== TASK-MACHINE-003: Default Credential Check ==="
    echo "Target   : $TARGET"
    echo "CredList : $CREDS_FILE"
    echo "Cap      : ${MAX_CREDS_PER_SERVICE} attempts/service, ${CRED_DELAY}s delay"
    echo "Started  : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "NOTE: Every attempt is logged BEFORE being made — full audit trail."
    echo "---"
} > "$CREDS_OUT"

HIT_COUNT=0

# ── Credential loader (skips comments and blank lines) ────────────────────────
# Reads up to MAX_CREDS_PER_SERVICE non-comment pairs
_load_creds() {
    grep -v '^\s*#' "$CREDS_FILE" | grep -v '^\s*$' | head -n "$MAX_CREDS_PER_SERVICE"
}

# ── Per-attempt logger ────────────────────────────────────────────────────────
_log_attempt() {
    local proto="$1" host="$2" port="$3" user="$4" pass="$5"
    printf '[ATTEMPT] %s  %s://%s:%s  user="%s" pass="%s"\n' \
        "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$proto" "$host" "$port" "$user" "$pass" \
        >> "$CREDS_OUT"
}

_log_hit() {
    local proto="$1" host="$2" port="$3" user="$4" pass="$5"
    printf '[HIT]     %s  %s://%s:%s  user="%s" pass="%s"\n' \
        "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$proto" "$host" "$port" "$user" "$pass" \
        >> "$CREDS_OUT"
    log_success "machine_creds.sh: HIT — $proto $host:$port user=$user"
    HIT_COUNT=$(( HIT_COUNT + 1 ))
}

_log_miss() {
    printf '[MISS]    %s  %s://%s:%s  user="%s"\n' \
        "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$1" "$2" "$3" "$4" \
        >> "$CREDS_OUT"
}

# ── Service probers ───────────────────────────────────────────────────────────

# SSH: use ssh -o BatchMode=no with a PTY-free forced-command check
# We use sshpass if available; otherwise skip (no interactive TTY tricks).
_try_ssh() {
    local host="$1" port="$2"
    if ! command -v sshpass &>/dev/null; then
        echo "[SKIP-SSH] sshpass not installed — cannot probe SSH without TTY" >> "$CREDS_OUT"
        log_warn "machine_creds.sh: sshpass missing — skipping SSH checks"
        return
    fi
    echo "[SERVICE] SSH $host:$port" >> "$CREDS_OUT"
    local count=0
    while IFS=: read -r user pass; do
        [[ $count -ge $MAX_CREDS_PER_SERVICE ]] && break
        _log_attempt ssh "$host" "$port" "$user" "$pass"
        local ec=0
        sshpass -p "$pass" ssh \
            -o StrictHostKeyChecking=no \
            -o ConnectTimeout=5 \
            -o BatchMode=no \
            -o NumberOfPasswordPrompts=1 \
            -p "$port" \
            "${user}@${host}" \
            "exit 0" 2>/dev/null || ec=$?
        if [[ $ec -eq 0 ]]; then
            _log_hit ssh "$host" "$port" "$user" "$pass"
        else
            _log_miss ssh "$host" "$port" "$user"
        fi
        count=$(( count + 1 ))
        sleep "$CRED_DELAY"
    done < <(_load_creds)
}

# FTP: curl's built-in FTP auth is the cleanest way without scripting an expect session
_try_ftp() {
    local host="$1" port="$2"
    if ! command -v curl &>/dev/null; then
        echo "[SKIP-FTP] curl not installed" >> "$CREDS_OUT"
        return
    fi
    echo "[SERVICE] FTP $host:$port" >> "$CREDS_OUT"
    local count=0
    while IFS=: read -r user pass; do
        [[ $count -ge $MAX_CREDS_PER_SERVICE ]] && break
        _log_attempt ftp "$host" "$port" "$user" "$pass"
        local ec=0
        curl --silent --max-time 5 \
            "ftp://${host}:${port}/" \
            --user "${user}:${pass}" \
            --list-only 2>/dev/null || ec=$?
        if [[ $ec -eq 0 ]]; then
            _log_hit ftp "$host" "$port" "$user" "$pass"
        else
            _log_miss ftp "$host" "$port" "$user"
        fi
        count=$(( count + 1 ))
        sleep "$CRED_DELAY"
    done < <(_load_creds)
}

# HTTP Basic Auth: curl with -u user:pass; expects HTTP 200 or non-401
_try_http_basic() {
    local proto="$1" host="$2" port="$3"
    if ! command -v curl &>/dev/null; then
        echo "[SKIP-HTTP-BASIC] curl not installed" >> "$CREDS_OUT"
        return
    fi
    echo "[SERVICE] HTTP-BASIC $proto://$host:$port" >> "$CREDS_OUT"
    local count=0
    while IFS=: read -r user pass; do
        [[ $count -ge $MAX_CREDS_PER_SERVICE ]] && break
        _log_attempt "${proto}-basic" "$host" "$port" "$user" "$pass"
        local ec=0
        # -w "%{http_code}" to get the status code without the body
        http_code=$(curl --silent --max-time 5 --insecure \
            -o /dev/null -w "%{http_code}" \
            -u "${user}:${pass}" \
            "${proto}://${host}:${port}/" 2>/dev/null) || ec=$?
        if [[ "$http_code" =~ ^(200|201|301|302|303|307|308)$ ]]; then
            _log_hit "${proto}-basic" "$host" "$port" "$user" "$pass"
        else
            _log_miss "${proto}-basic" "$host" "$port" "$user"
        fi
        count=$(( count + 1 ))
        sleep "$CRED_DELAY"
    done < <(_load_creds)
}

# HTTP Form Login: POST to /login with common field names.
# Only fires if a /login (or /admin or /wp-login.php) endpoint responds 200 first.
_try_http_form() {
    local proto="$1" host="$2" port="$3"
    if ! command -v curl &>/dev/null; then return; fi

    # Common CTF login endpoint paths to probe
    local login_paths=("/login" "/admin" "/admin/login" "/wp-login.php" "/user/login")
    local login_url=""

    for path in "${login_paths[@]}"; do
        local url="${proto}://${host}:${port}${path}"
        local code
        code=$(curl --silent --max-time 5 --insecure -o /dev/null -w "%{http_code}" "$url" 2>/dev/null) || true
        if [[ "$code" =~ ^(200|401|403)$ ]]; then
            login_url="$url"
            break
        fi
    done

    [[ -z "$login_url" ]] && return

    echo "[SERVICE] HTTP-FORM $login_url" >> "$CREDS_OUT"
    local cookie_jar
    cookie_jar=$(mktemp)
    local count=0
    while IFS=: read -r user pass; do
        [[ $count -ge $MAX_CREDS_PER_SERVICE ]] && break
        _log_attempt "${proto}-form" "$host" "$port" "$user" "$pass"
        # Try the most common field-name conventions for CTF login forms
        local ec=0
        http_code=$(curl --silent --max-time 5 --insecure \
            -o /dev/null -w "%{http_code}" \
            -c "$cookie_jar" \
            -L \
            -d "username=${user}&password=${pass}" \
            "$login_url" 2>/dev/null) || ec=$?
        # A redirect away from /login usually signals success
        if [[ "$http_code" =~ ^(200|302)$ ]]; then
            # Check if we were redirected to a dashboard/success indicator
            final_body=$(curl --silent --max-time 5 --insecure \
                -b "$cookie_jar" \
                "${proto}://${host}:${port}/" 2>/dev/null | head -c 2000) || true
            if echo "$final_body" | grep -iqE "(dashboard|logout|welcome|profile|flag)"; then
                _log_hit "${proto}-form" "$host" "$port" "$user" "$pass"
            else
                _log_miss "${proto}-form" "$host" "$port" "$user"
            fi
        else
            _log_miss "${proto}-form" "$host" "$port" "$user"
        fi
        : > "$cookie_jar"
        count=$(( count + 1 ))
        sleep "$CRED_DELAY"
    done < <(_load_creds)
    rm -f "$cookie_jar"
}

# MySQL: attempt a connection and run SELECT 1
_try_mysql() {
    local host="$1" port="$2"
    if ! command -v mysql &>/dev/null; then
        echo "[SKIP-MYSQL] mysql client not installed" >> "$CREDS_OUT"
        return
    fi
    echo "[SERVICE] MySQL $host:$port" >> "$CREDS_OUT"
    local count=0
    while IFS=: read -r user pass; do
        [[ $count -ge $MAX_CREDS_PER_SERVICE ]] && break
        _log_attempt mysql "$host" "$port" "$user" "$pass"
        local ec=0
        mysql --host="$host" --port="$port" \
            --user="$user" --password="$pass" \
            --connect-timeout=5 \
            -e "SELECT 1;" 2>/dev/null || ec=$?
        if [[ $ec -eq 0 ]]; then
            _log_hit mysql "$host" "$port" "$user" "$pass"
        else
            _log_miss mysql "$host" "$port" "$user"
        fi
        count=$(( count + 1 ))
        sleep "$CRED_DELAY"
    done < <(_load_creds)
}

# PostgreSQL: attempt a connection and run SELECT 1
_try_postgres() {
    local host="$1" port="$2"
    if ! command -v psql &>/dev/null; then
        echo "[SKIP-PGSQL] psql client not installed" >> "$CREDS_OUT"
        return
    fi
    echo "[SERVICE] PostgreSQL $host:$port" >> "$CREDS_OUT"
    local count=0
    while IFS=: read -r user pass; do
        [[ $count -ge $MAX_CREDS_PER_SERVICE ]] && break
        _log_attempt pgsql "$host" "$port" "$user" "$pass"
        local ec=0
        PGPASSWORD="$pass" psql \
            -h "$host" -p "$port" -U "$user" \
            -c "SELECT 1;" 2>/dev/null || ec=$?
        if [[ $ec -eq 0 ]]; then
            _log_hit pgsql "$host" "$port" "$user" "$pass"
        else
            _log_miss pgsql "$host" "$port" "$user"
        fi
        count=$(( count + 1 ))
        sleep "$CRED_DELAY"
    done < <(_load_creds)
}

# ── Dispatch from nmap.out ────────────────────────────────────────────────────
#
# Reads open-port lines from nmap.out and routes each to the matching prober.
# Unrecognised services are skipped (logged) — no blind probing.

log_info "machine_creds.sh: dispatching credential checks from $NMAP_OUT"

DISPATCHED=0

while read -r port_proto _ service rest; do
    port="${port_proto%%/*}"   # e.g. "22" from "22/tcp"
    svc_lower="${service,,}"   # lowercase service name

    case "$svc_lower" in
        ssh)
            _try_ssh "$TARGET" "$port"
            DISPATCHED=$(( DISPATCHED + 1 ))
            ;;
        ftp)
            _try_ftp "$TARGET" "$port"
            DISPATCHED=$(( DISPATCHED + 1 ))
            ;;
        http)
            _try_http_basic http "$TARGET" "$port"
            _try_http_form  http "$TARGET" "$port"
            DISPATCHED=$(( DISPATCHED + 1 ))
            ;;
        https|ssl*)
            _try_http_basic https "$TARGET" "$port"
            _try_http_form  https "$TARGET" "$port"
            DISPATCHED=$(( DISPATCHED + 1 ))
            ;;
        mysql)
            _try_mysql "$TARGET" "$port"
            DISPATCHED=$(( DISPATCHED + 1 ))
            ;;
        postgresql|postgres)
            _try_postgres "$TARGET" "$port"
            DISPATCHED=$(( DISPATCHED + 1 ))
            ;;
        *)
            echo "[SKIP] $port_proto ($service) — no default-cred prober for this service type" >> "$CREDS_OUT"
            ;;
    esac

done < <(grep -E '^[0-9]+/[a-z]+\s+open\s+' "$NMAP_OUT")

{
    echo "---"
    echo "Finished  : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "Services probed : $DISPATCHED"
    echo "Hits found      : $HIT_COUNT"
} >> "$CREDS_OUT"

if [[ $DISPATCHED -eq 0 ]]; then
    log_warn "machine_creds.sh: no recognised services found in nmap.out — nothing to probe"
    exit 2
fi

if [[ $HIT_COUNT -gt 0 ]]; then
    log_success "machine_creds.sh: $HIT_COUNT default-credential hit(s) found! See $CREDS_OUT"
    exit 0
else
    log_info "machine_creds.sh: no default-credential hits found."
    exit 1
fi
