#!/usr/bin/env bash
# modules/crypto_archive.sh — TASK-CRYPTO-006
#
# Archive password cracking.
# Extracts crackable hashes from protected archives (zip/rar/7z) using *2john
# tools and attempts a time-boxed wordlist attack.
#
# Usage:
#   crypto_archive.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 error | 2 skipped (not an archive)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: crypto_archive.sh <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: crypto_archive.sh <challenge> <loot_dir>}"
FLAG_PREFIX="${3:-}"

IDENTIFY_OUT="${LOOT_DIR}/identify.out"
CRACK_OUT="${LOOT_DIR}/archive_crack.out"
WORDLIST="${SCRIPT_DIR}/../config/wordlists/fast_passwords.txt"
CRACK_TIMEOUT=120

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    exit 2
fi

if [[ ! -f "$IDENTIFY_OUT" ]]; then
    log_warn "crypto_archive.sh: missing identify.out, run TASK-CORE-002 first"
    exit 2
fi

ARCHIVE_TYPE="none"
if grep -iqE "Zip archive|application/zip|application/x-zip" "$IDENTIFY_OUT"; then
    ARCHIVE_TYPE="zip"
elif grep -iqE "RAR archive|application/x-rar" "$IDENTIFY_OUT"; then
    ARCHIVE_TYPE="rar"
elif grep -iqE "7-zip archive|application/x-7z" "$IDENTIFY_OUT"; then
    ARCHIVE_TYPE="7z"
fi

if [[ "$ARCHIVE_TYPE" == "none" ]]; then
    exit 2
fi

log_info "crypto_archive.sh: archive format detected (${ARCHIVE_TYPE})"
HASH_FILE="${LOOT_DIR}/archive_hash.txt"
HAS_CRACK_PATH=0
FCRACKZIP_USED=0

# Clean old outputs if any
rm -f "$HASH_FILE" "$CRACK_OUT"

echo "=== TASK-CRYPTO-006: Archive Wordlist Attempt ===" > "$CRACK_OUT"
echo "Target: ${CHALLENGE}" >> "$CRACK_OUT"
echo "Format: ${ARCHIVE_TYPE}" >> "$CRACK_OUT"
echo "Wordlist: ${WORDLIST}" >> "$CRACK_OUT"
echo "Timeout: ${CRACK_TIMEOUT}s" >> "$CRACK_OUT"
echo "------------------------------------------------------" >> "$CRACK_OUT"

if [[ ! -f "$WORDLIST" ]]; then
    log_warn "crypto_archive.sh: wordlist missing (${WORDLIST})"
    echo "[!] Wordlist missing. Cannot attempt cracking." >> "$CRACK_OUT"
    exit 2
fi

case "$ARCHIVE_TYPE" in
    zip)
        # Try fcrackzip first for legacy ZipCrypto speed (as requested by spec)
        if command -v fcrackzip &>/dev/null; then
            log_info "crypto_archive.sh: attempting fcrackzip for fast legacy zip cracking..."
            echo "--- Using fcrackzip ---" >> "$CRACK_OUT"
            ec=0
            timeout "$CRACK_TIMEOUT" fcrackzip -u -D -p "$WORDLIST" "$CHALLENGE" >> "$CRACK_OUT" 2>&1 || ec=$?
            if [[ "$ec" -eq 124 ]]; then
                echo "[runner] TIMED OUT after ${CRACK_TIMEOUT}s" >> "$CRACK_OUT"
            fi
            
            # If fcrackzip found the password, it says "PASSWORD FOUND!!!!: pw == "
            if grep -q "PASSWORD FOUND" "$CRACK_OUT"; then
                log_success "crypto_archive.sh: zip password cracked via fcrackzip! See ${CRACK_OUT}"
                exit 0
            fi
            FCRACKZIP_USED=1
        fi
        
        if command -v zip2john &>/dev/null; then
            zip2john "$CHALLENGE" > "$HASH_FILE" 2>/dev/null || true
            if [[ -s "$HASH_FILE" ]]; then
                HAS_CRACK_PATH=1
            fi
        fi
        ;;
    rar)
        if command -v rar2john &>/dev/null; then
            rar2john "$CHALLENGE" > "$HASH_FILE" 2>/dev/null || true
            if [[ -s "$HASH_FILE" ]]; then
                HAS_CRACK_PATH=1
            fi
        fi
        ;;
    7z)
        if command -v 7z2john &>/dev/null; then
            7z2john "$CHALLENGE" > "$HASH_FILE" 2>/dev/null || true
            if [[ -s "$HASH_FILE" ]]; then HAS_CRACK_PATH=1; fi
        elif command -v 7z2john.pl &>/dev/null; then
            7z2john.pl "$CHALLENGE" > "$HASH_FILE" 2>/dev/null || true
            if [[ -s "$HASH_FILE" ]]; then HAS_CRACK_PATH=1; fi
        fi
        ;;
esac

if [[ "$HAS_CRACK_PATH" -eq 0 ]]; then
    if [[ "$FCRACKZIP_USED" -eq 1 ]]; then
        log_info "crypto_archive.sh: fcrackzip attempted but failed, and zip2john not available for fallback."
    else
        log_warn "crypto_archive.sh: no automated cracking path available (missing *2john helpers)"
        echo "No *2john extraction tool found for ${ARCHIVE_TYPE}. Automated cracking path not available." >> "$CRACK_OUT"
    fi
    exit 0
fi

log_info "crypto_archive.sh: attempting time-boxed wordlist crack via john (${CRACK_TIMEOUT}s)..."
echo "--- Using John the Ripper ---" >> "$CRACK_OUT"

ec=0
if command -v john &>/dev/null; then
    timeout "$CRACK_TIMEOUT" john --wordlist="$WORDLIST" "$HASH_FILE" >> "$CRACK_OUT" 2>&1 || ec=$?
    if [[ "$ec" -eq 124 ]]; then
        echo "[runner] TIMED OUT after ${CRACK_TIMEOUT}s" >> "$CRACK_OUT"
    fi
    john --show "$HASH_FILE" >> "$CRACK_OUT" 2>&1 || true
else
    echo "John the Ripper not installed. Cracking attempt skipped." >> "$CRACK_OUT"
    exit 0
fi

if grep -q "1 password hash cracked" "$CRACK_OUT"; then
    log_success "crypto_archive.sh: archive password cracked! See ${CRACK_OUT}"
else
    log_info "crypto_archive.sh: archive identified, wordlist attempt made and failed (no valid password in wordlist)"
fi

exit 0
