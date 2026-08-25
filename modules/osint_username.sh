#!/usr/bin/env bash
# modules/osint_username.sh — TASK-OSINT-003
#
# Sherlock-style username correlation leads.
#
# Usage:
#   osint_username.sh <challenge> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"

mkdir -p "$LOOT_DIR"
CHALLENGE_ABS="$(realpath "$CHALLENGE")"

USERNAME_OUT="${LOOT_DIR}/username_search.out"

if ! command -v sherlock &> /dev/null; then
    log_warn "osint_username.sh: sherlock not found in PATH. Skipping."
    exit 2
fi

USERNAMES=()

# 1. Determine if input is a username directly or a file containing usernames
if [[ ! -f "$CHALLENGE_ABS" ]] && [[ "$CHALLENGE" =~ ^[a-zA-Z0-9_-]+$ ]]; then
    USERNAMES+=("$CHALLENGE")
else
    if [[ -f "$CHALLENGE_ABS" ]]; then
        # Try to parse labels like "username: admin" or "user: admin"
        set +e
        # use -a to force text processing in case of binary files containing text
        EXTRACTED=$(grep -a -iE '\b(username|user|nick|handle|profile):\s*[a-zA-Z0-9_-]+' "$CHALLENGE_ABS" | awk -F: '{print $2}' | tr -d '[:space:]')
        set -e
        if [[ -n "$EXTRACTED" ]]; then
            for u in $EXTRACTED; do
                USERNAMES+=("$u")
            done
        else
            # Fallback: look for generic word tokens that look like usernames, but ONLY if it's a text file
            if file -b --mime-type "$CHALLENGE_ABS" | grep -q '^text/'; then
                set +e
                FALLBACKS=$(grep -oE '\b[a-zA-Z0-9_-]{3,20}\b' "$CHALLENGE_ABS" | sort -u)
                set -e
                for u in $FALLBACKS; do
                    # Ignore common words
                    if [[ "$u" =~ ^(the|and|for|file|flag|loot|test|user|username|target|host|port|challenge|path|hint)$ ]]; then
                        continue
                    fi
                    USERNAMES+=("$u")
                done
            fi
        fi
    fi
fi

# Limit to a maximum of 5 usernames to prevent extremely long execution times
if [[ ${#USERNAMES[@]} -gt 5 ]]; then
    log_warn "osint_username.sh: Found ${#USERNAMES[@]} usernames. Limiting to 5 to prevent indefinite execution."
    USERNAMES=("${USERNAMES[@]:0:5}")
fi

if [[ ${#USERNAMES[@]} -eq 0 ]]; then
    log_info "osint_username.sh: No usernames found to query. Skipping."
    exit 2
fi

log_info "osint_username.sh: Processing usernames: ${USERNAMES[*]} (TASK-OSINT-003)..."

echo "=== TASK-OSINT-003: Username Correlation (Sherlock) ===" > "$USERNAME_OUT"
echo -e "WARNING: The following matches are UNVERIFIED LEADS only." >> "$USERNAME_OUT"
echo -e "A username match on a platform is not proof of identity.\n" >> "$USERNAME_OUT"

for username in "${USERNAMES[@]}"; do
    log_info "osint_username.sh: Querying platforms for '$username'..."
    echo "------------------------------------------------------" >> "$USERNAME_OUT"
    echo "Username target: $username" >> "$USERNAME_OUT"
    echo "------------------------------------------------------" >> "$USERNAME_OUT"
    
    SHERLOCK_TMP=$(mktemp)
    
    set +e
    # Run sherlock with a strict timeout (5s) to avoid hanging, and print-found to keep output clean
    sherlock --timeout 5 --print-found --no-color -o "$SHERLOCK_TMP" "$username" > /dev/null 2>&1
    SHERLOCK_STATUS=$?
    set -e
    
    if [[ $SHERLOCK_STATUS -eq 0 ]] && [[ -f "$SHERLOCK_TMP" ]]; then
        cat "$SHERLOCK_TMP" >> "$USERNAME_OUT"
    else
        echo "No platforms matched or query rate-limited." >> "$USERNAME_OUT"
    fi
    
    rm -f "$SHERLOCK_TMP"
    echo -e "\n" >> "$USERNAME_OUT"
    
    # Sleep between username checks to rate limit and prevent blockages
    sleep 2
done

log_success "osint_username.sh: Username searches complete. Output: $USERNAME_OUT"
exit 0
