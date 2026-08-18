#!/usr/bin/env bash
# modules/web_hidden.sh — TASK-WEB-004
#
# Source/config disclosure checks: .git (with auto-dumping), .env, and
# curated backup-filename patterns.
#
# ── Scope rule ───────────────────────────────────────────────────────────────
#   • Refuses (exit 2) if $1 is not a well-formed http/https URL.
#   • .git exposure check is a single lightweight request before dumping.
#
# Usage:
#   web_hidden.sh <url> <loot_dir> [flag_prefix]
#
# Outputs:
#   $2/git_check.out
#   $2/extracted/<host>_git_dump/
#   $2/backup_files.out
#
# Exit: 0 ok | 1 tool error | 2 skipped (bad URL)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

URL="${1:?Usage: $0 <url> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <url> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

GIT_OUT="${LOOT_DIR}/git_check.out"
BAK_OUT="${LOOT_DIR}/backup_files.out"
EXTRACT_DIR="${LOOT_DIR}/extracted"

mkdir -p "$LOOT_DIR" "$EXTRACT_DIR"

# ── 1. URL validation ─────────────────────────────────────────────────────────

_reject() {
    local reason="$1"
    {
        echo "[URL REFUSED] $reason"
        echo "URL given  : $URL"
        echo "Hint       : pass a well-formed http:// or https:// URL."
    } | tee -a "$GIT_OUT" "$BAK_OUT" >&2
    log_warn "web_hidden.sh: URL rejected — $reason"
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

# Ensure URL ends with a slash for appending paths safely
if [[ "${URL: -1}" != "/" ]]; then
    URL="${URL}/"
fi

# Sanitize host for directory name
HOST_SAFE=$(echo "$host_port" | tr -C 'a-zA-Z0-9._-' '_')
GIT_DUMP_DIR="${EXTRACT_DIR}/${HOST_SAFE}_git_dump"

log_info "web_hidden.sh: URL validated — $URL"

# ── 2. .git Exposure Check ────────────────────────────────────────────────────

{
    echo "=== TASK-WEB-004: .git Exposure Check ==="
    echo "URL      : ${URL}.git/config"
    echo "Started  : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "---"
} > "$GIT_OUT"

git_config_url="${URL}.git/config"

ec=0
# Fetch the first 500 bytes of .git/config to verify it's a real git config,
# not just a wildcard 200 OK page.
git_resp=$(curl --silent --max-time 5 --insecure -r 0-500 "$git_config_url" 2>/dev/null) || ec=$?

if [[ $ec -ne 0 ]]; then
    echo "[!] Could not reach $git_config_url (curl exit $ec) — .git exposure status UNKNOWN, not confirmed absent" >> "$GIT_OUT"
    log_warn "web_hidden.sh: .git config request failed (curl exit $ec) for $git_config_url — treating as unknown, not as confirmed-absent"
fi

if [[ "$git_resp" =~ \[core\] ]] && [[ "$git_resp" =~ repositoryformatversion ]]; then
    echo "[!] .git/config found and validated!" >> "$GIT_OUT"
    log_warn "web_hidden.sh: .git exposure detected at $git_config_url"
    
    if ! command -v git-dumper &>/dev/null; then
        log_warn "web_hidden.sh: git-dumper not installed (install via pipx). Skipping dump."
        echo "[SKIPPED] git-dumper is not installed." >> "$GIT_OUT"
    else
        log_info "web_hidden.sh: launching git-dumper into $GIT_DUMP_DIR"
        echo "[*] Launching git-dumper..." >> "$GIT_OUT"
        
        # git-dumper is noisy; capture its output into the check file
        dump_ec=0
        git-dumper "${URL}.git/" "$GIT_DUMP_DIR" >> "$GIT_OUT" 2>&1 || dump_ec=$?
        
        if [[ $dump_ec -eq 0 && -d "$GIT_DUMP_DIR" ]]; then
            echo "[SUCCESS] Dumped repository to $GIT_DUMP_DIR" >> "$GIT_OUT"
            
            # Check for flag pattern in the git history
            if [[ -n "$FLAG_PREFIX" ]]; then
                log_info "web_hidden.sh: searching dumped git history for flag pattern '$FLAG_PREFIX'"
                echo "[*] Searching git history for flag prefix '${FLAG_PREFIX}'..." >> "$GIT_OUT"
                
                # Use git log -S to search for the string, or just grep through files.
                # Since we dumped it, it's a valid local repo.
                pushd "$GIT_DUMP_DIR" >/dev/null
                flag_hits=$(git log -p | grep -a -F "$FLAG_PREFIX" || true)
                popd >/dev/null
                
                if [[ -n "$flag_hits" ]]; then
                    echo "[!] FLAG FOUND IN GIT HISTORY:" >> "$GIT_OUT"
                    echo "$flag_hits" | sed 's/^/  /' >> "$GIT_OUT"
                    log_success "web_hidden.sh: found flag pattern in dumped git history!"
                else
                    echo "[-] No flag pattern found in git history." >> "$GIT_OUT"
                fi
            fi
        else
            echo "[ERROR] git-dumper exited with $dump_ec" >> "$GIT_OUT"
        fi
    fi
else
    echo "[-] No .git exposure detected (does not look like a git config)." >> "$GIT_OUT"
fi

# ── 3. Common Backup / Config Patterns ────────────────────────────────────────

{
    echo "=== TASK-WEB-004: Backup & Config Disclosure ==="
    echo "URL      : $URL"
    echo "Started  : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "---"
} > "$BAK_OUT"

# Curated list of common backup and config patterns
# We only want lightweight checks here; ffuf handles the heavy lifting
PATTERNS=(
    ".env"
    ".env.backup"
    ".env.dev"
    ".env.example"
    ".svn/entries"
    "backup.zip"
    "backup.tar.gz"
    "backup.sql"
    "db.sqlite"
    "db.sqlite3"
    "index.php.bak"
    "index.php~"
    "config.php.bak"
    "wp-config.php.bak"
    "docker-compose.yml"
)

log_info "web_hidden.sh: checking for curated backup/config patterns..."

hits=0
for pat in "${PATTERNS[@]}"; do
    target_url="${URL}${pat}"
    # Use HEAD request first. If 200, it's a hit.
    code=$(curl --silent --head --max-time 3 --insecure -o /dev/null -w "%{http_code}" "$target_url" 2>/dev/null) || true
    
    if [[ "$code" == "200" ]]; then
        # For .env files, we should do a sanity check to avoid wildcard 200s,
        # but a 200 on these specific extensions is highly suspicious regardless.
        echo "[!] Found exposed file: $target_url" >> "$BAK_OUT"
        hits=$(( hits + 1 ))
    fi
done

if [[ $hits -eq 0 ]]; then
    echo "[-] No common backup/config patterns found." >> "$BAK_OUT"
else
    log_success "web_hidden.sh: found $hits potential backup/config files! See $BAK_OUT"
fi

exit 0
