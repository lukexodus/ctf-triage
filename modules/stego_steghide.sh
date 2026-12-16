#!/usr/bin/env bash
# modules/stego_steghide.sh — TASK-STEGO-002
#
# Steghide/stegseek passphrase triage
#
# Usage:
#   stego_steghide.sh <challenge> <loot_dir>
#
# Exit: 0 ok | 1 error | 2 skipped (not applicable format)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: stego_steghide.sh <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: stego_steghide.sh <challenge> <loot_dir>}"

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "stego_steghide.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi

MIME=$(file -b -i "$CHALLENGE" | cut -d';' -f1 || true)
IS_STEGHIDE_TARGET=0

if [[ "$MIME" == "image/jpeg" || "$MIME" == "image/bmp" || "$MIME" == "image/x-ms-bmp" || "$MIME" == "audio/x-wav" || "$MIME" == "audio/basic" || "$MIME" == "audio/vnd.wave" ]]; then
    IS_STEGHIDE_TARGET=1
else
    FILE_SIG=$(file -b "$CHALLENGE" | tr '[:upper:]' '[:lower:]' || true)
    if [[ "$FILE_SIG" == *"jpeg image"* || "$FILE_SIG" == *"pc bitmap"* || "$FILE_SIG" == *"wave audio"* || "$FILE_SIG" == *"sun/next audio"* ]]; then
        IS_STEGHIDE_TARGET=1
    fi
fi

if [[ $IS_STEGHIDE_TARGET -eq 0 ]]; then
    log_info "stego_steghide.sh: file is not JPEG, BMP, WAV, or AU. Exiting 2 (skipped)."
    exit 2
fi

mkdir -p "$LOOT_DIR"
source "${SCRIPT_DIR}/../lib/wordlist_config.sh"
if [[ ! -f "$WORDLIST" ]]; then
    # Create the fast curated wordlist if it doesn't exist
    mkdir -p "$(dirname "$WORDLIST")"
    cat << 'EOF' > "$WORDLIST"
password
123456
12345678
qwerty
123456789
password123
admin
admin123
flag
stego
ctf
hidden
secret
1234
EOF
fi

STEGSEEK_OUT="${LOOT_DIR}/stegseek.out"
log_info "stego_steghide.sh: Detected steghide-compatible format. Testing empty passphrase and wordlist."

# Fast check: many CTF JPEG/WAV steghide challenges use an empty passphrase ("")
if command -v steghide >/dev/null 2>&1; then
    empty_ec=0
    timeout 10 steghide extract -sf "$CHALLENGE" -p "" -xf "$STEGSEEK_OUT" -f >/dev/null 2>&1 || empty_ec=$?
    if [[ "$empty_ec" -eq 0 && -s "$STEGSEEK_OUT" ]]; then
        log_success "stego_steghide.sh: 🚩 Steghide extracted payload with empty passphrase! Output saved to ${STEGSEEK_OUT}"
        exit 0
    fi
fi

# Try stegseek first since it's orders of magnitude faster
if command -v stegseek >/dev/null 2>&1; then
    log_info "stego_steghide.sh: Using stegseek with curated wordlist."
    # stegseek writes the extracted file to output.txt if successful
    stegseek_ec=0
    timeout "$CRACK_TIMEOUT" stegseek "$CHALLENGE" "$WORDLIST" "$STEGSEEK_OUT" > /dev/null 2>&1 || stegseek_ec=$?
    if [[ "$stegseek_ec" -eq 0 ]]; then
        log_success "stego_steghide.sh: 🚩 Stegseek found a valid passphrase! Output saved to ${STEGSEEK_OUT}"
    elif [[ "$stegseek_ec" -eq 124 ]]; then
        log_warn "stego_steghide.sh: Stegseek TIMED OUT after ${CRACK_TIMEOUT}s."
        echo "[stego_steghide] Stegseek TIMED OUT after ${CRACK_TIMEOUT}s (wordlist: ${WORDLIST})." > "${LOOT_DIR}/stegseek_failed.txt"
        echo "This means the tool was killed before finishing — NOT the same as 'no passphrase found'. Consider a longer manual run outside the competition-timing budget if this file remains a strong lead." >> "${LOOT_DIR}/stegseek_failed.txt"
    else
        log_info "stego_steghide.sh: Stegseek failed. NOTE: 'No passphrase found in wordlist' is distinct from 'not steghide-encoded at all'. The file might lack steghide data entirely, or requires a deeper brute force (e.g. stegseek --seed or a full rockyou run)."
        # Record the negative result
        echo "[stego_steghide] No passphrase found in wordlist (${WORDLIST})." > "${LOOT_DIR}/stegseek_failed.txt"
        echo "This means either the passphrase isn't in our curated list, or the file is NOT steghide-encoded at all." >> "${LOOT_DIR}/stegseek_failed.txt"
        echo "To brute force fully: stegseek \"$CHALLENGE\" /path/to/rockyou.txt" >> "${LOOT_DIR}/stegseek_failed.txt"
        echo "To verify if it's encoded at all: stegseek --seed \"$CHALLENGE\"" >> "${LOOT_DIR}/stegseek_failed.txt"
    fi
else
    log_info "stego_steghide.sh: stegseek not found, falling back to steghide bash loop."
    if ! command -v steghide >/dev/null 2>&1; then
        log_warn "stego_steghide.sh: neither stegseek nor steghide is installed. Skipping (exit 2)."
        exit 2
    fi
    FOUND=0
    LOOP_START_TS=$(date +%s)
    while IFS= read -r pass; do
        # Ignore empty lines or comments
        [[ -z "$pass" || "$pass" == \#* ]] && continue

        # Enforce the same CRACK_TIMEOUT budget across the WHOLE loop, not
        # per-attempt, since individual steghide calls are fast but the
        # loop as a whole has no other bound once stegseek is unavailable.
        NOW_TS=$(date +%s)
        if (( NOW_TS - LOOP_START_TS >= CRACK_TIMEOUT )); then
            log_warn "stego_steghide.sh: steghide loop TIMED OUT after ${CRACK_TIMEOUT}s (whole-loop budget, not per-attempt)."
            echo "[stego_steghide] steghide loop TIMED OUT after ${CRACK_TIMEOUT}s (wordlist: ${WORDLIST})." > "${LOOT_DIR}/stegseek_failed.txt"
            echo "This means the wordlist was not fully exhausted before the time budget expired — NOT the same as 'no passphrase found'." >> "${LOOT_DIR}/stegseek_failed.txt"
            break
        fi

        if steghide extract -sf "$CHALLENGE" -p "$pass" -xf "$STEGSEEK_OUT" -q 2>/dev/null; then
            log_success "stego_steghide.sh: 🚩 Steghide found passphrase: '${pass}'! Output saved to ${STEGSEEK_OUT}"
            FOUND=1
            echo "Passphrase: $pass" > "${LOOT_DIR}/steghide_password.txt"
            break
        fi
    done < "$WORDLIST"

    if [[ $FOUND -eq 0 && ! -f "${LOOT_DIR}/stegseek_failed.txt" ]]; then
        log_info "stego_steghide.sh: Steghide loop failed. NOTE: 'No passphrase found in wordlist' is distinct from 'not steghide-encoded at all'."
        echo "[stego_steghide] No passphrase found in wordlist (${WORDLIST})." > "${LOOT_DIR}/stegseek_failed.txt"
        echo "This means either the passphrase isn't in our curated list, or the file is NOT steghide-encoded at all." >> "${LOOT_DIR}/stegseek_failed.txt"
    fi
fi

exit 0
