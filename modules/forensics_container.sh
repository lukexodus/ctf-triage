#!/usr/bin/env bash
# modules/forensics_container.sh — TASK-FORENSICS-005
#
# Encrypted container identification + wordlist attempt.
# Identifies LUKS, VeraCrypt/TrueCrypt, and BitLocker volumes from identify.out.
# Converts headers to a crackable format and runs a time-boxed wordlist attack.
#
# Usage:
#   forensics_container.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 error | 2 skipped (no container signature found)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: forensics_container.sh <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: forensics_container.sh <challenge> <loot_dir>}"
FLAG_PREFIX="${3:-}"

IDENTIFY_OUT="${LOOT_DIR}/identify.out"
CONTAINER_OUT="${LOOT_DIR}/container_id.out"
CRACK_OUT="${LOOT_DIR}/crack_attempt.out"
WORDLIST="${SCRIPT_DIR}/../config/wordlists/fast_passwords.txt"
CRACK_TIMEOUT=120

if [[ ! -f "$IDENTIFY_OUT" ]]; then
    log_warn "forensics_container.sh: missing identify.out, run TASK-CORE-002 first"
    exit 2
fi

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    exit 2
fi

CONTAINER_TYPE="none"
if grep -iqE "LUKS encrypted file" "$IDENTIFY_OUT"; then
    CONTAINER_TYPE="luks"
elif grep -iqE "BitLocker" "$IDENTIFY_OUT"; then
    CONTAINER_TYPE="bitlocker"
elif grep -iqE "TrueCrypt|VeraCrypt" "$IDENTIFY_OUT"; then
    CONTAINER_TYPE="veracrypt"
fi

if [[ "$CONTAINER_TYPE" == "none" ]]; then
    exit 2
fi

log_info "forensics_container.sh: encrypted container identified (${CONTAINER_TYPE})"
echo "Container type identified: ${CONTAINER_TYPE}" > "$CONTAINER_OUT"

HASH_FILE="${LOOT_DIR}/container_hash.txt"
HAS_CRACK_PATH=0

case "$CONTAINER_TYPE" in
    luks)
        if command -v luks2john &>/dev/null; then
            luks2john "$CHALLENGE" > "$HASH_FILE" 2>/dev/null || true
            if [[ -s "$HASH_FILE" ]]; then
                HAS_CRACK_PATH=1
            fi
        fi
        ;;
    bitlocker)
        if command -v bitlocker2john &>/dev/null; then
            # bitlocker2john creates multiple hashes; grab the first valid one or use directly
            bitlocker2john -i "$CHALLENGE" > "$HASH_FILE" 2>/dev/null || bitlocker2john "$CHALLENGE" > "$HASH_FILE" 2>/dev/null || true
            if [[ -s "$HASH_FILE" ]]; then
                HAS_CRACK_PATH=1
            fi
        fi
        ;;
    veracrypt)
        # VeraCrypt/TrueCrypt usually requires truecrypt_volume2john or hashcat directly
        if command -v truecrypt_volume2john &>/dev/null; then
            truecrypt_volume2john "$CHALLENGE" > "$HASH_FILE" 2>/dev/null || true
            if [[ -s "$HASH_FILE" ]]; then
                HAS_CRACK_PATH=1
            fi
        elif command -v veracrypt2john &>/dev/null; then
            veracrypt2john "$CHALLENGE" > "$HASH_FILE" 2>/dev/null || true
            if [[ -s "$HASH_FILE" ]]; then
                HAS_CRACK_PATH=1
            fi
        fi
        ;;
esac

if [[ "$HAS_CRACK_PATH" -eq 0 ]]; then
    log_warn "forensics_container.sh: container identified (${CONTAINER_TYPE}), no automated cracking path available"
    echo "No extraction tool found (e.g. luks2john/bitlocker2john/truecrypt_volume2john). Automated cracking path not available." >> "$CONTAINER_OUT"
    exit 0
fi

if [[ ! -f "$WORDLIST" ]]; then
    log_warn "forensics_container.sh: wordlist missing (${WORDLIST})"
    exit 1
fi

log_info "forensics_container.sh: attempting time-boxed wordlist crack (${CRACK_TIMEOUT}s)..."

echo "=== TASK-FORENSICS-005: Container Wordlist Attempt ===" > "$CRACK_OUT"
echo "Target: ${CHALLENGE}" >> "$CRACK_OUT"
echo "Format: ${CONTAINER_TYPE}" >> "$CRACK_OUT"
echo "Wordlist: ${WORDLIST}" >> "$CRACK_OUT"
echo "Timeout: ${CRACK_TIMEOUT}s" >> "$CRACK_OUT"
echo "------------------------------------------------------" >> "$CRACK_OUT"

ec=0
# timeout the cracking attempt
if command -v john &>/dev/null; then
    timeout "$CRACK_TIMEOUT" john --wordlist="$WORDLIST" "$HASH_FILE" >> "$CRACK_OUT" 2>&1 || ec=$?
    if [[ "$ec" -eq 124 ]]; then
        echo "[runner] TIMED OUT after ${CRACK_TIMEOUT}s" >> "$CRACK_OUT"
    fi
    john --show "$HASH_FILE" >> "$CRACK_OUT" 2>&1 || true
else
    echo "John the Ripper not installed. Cracking attempt skipped." >> "$CRACK_OUT"
fi

if grep -q "1 password hash cracked" "$CRACK_OUT"; then
    log_success "forensics_container.sh: password cracked! See ${CRACK_OUT}"
else
    log_info "forensics_container.sh: container identified, wordlist attempt made and failed (no valid password in wordlist)"
fi

exit 0
