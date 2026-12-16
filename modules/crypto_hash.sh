#!/usr/bin/env bash
# modules/crypto_hash.sh — TASK-CRYPTO-005
#
# Hash/JWT quick-attempt pass.
#
# Usage:
#   crypto_hash.sh <challenge> <loot_dir>
#
# Note: unlike other crypto_*.sh modules, this module does not accept
# or use a flag-prefix argument. crypto.sh still passes one when
# invoking this script (for interface consistency with the other
# crypto sub-modules); it is silently ignored here since nothing in
# this file's logic — including lib/jwt_check.py, which it calls —
# currently makes use of it.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"

if [[ ! -f "$CHALLENGE" ]]; then
    log_warn "crypto_hash.sh: Input is not a file (exit 2)"
    exit 2
fi

mkdir -p "$LOOT_DIR"

CHALLENGE_ABS="$(realpath -- "$CHALLENGE")"
source "${SCRIPT_DIR}/../lib/wordlist_config.sh"

# Reject binary/archive files early (avoid feeding ZIPs/PNGs/ELFs into hashid/john)
MIME_ENC=$(file -b --mime-encoding -- "$CHALLENGE_ABS" 2>/dev/null || true)
if [[ "$MIME_ENC" == "binary" ]]; then
    log_info "crypto_hash.sh: binary input detected — skipping hash/JWT pass (exit 2)"
    exit 2
fi

JWT_OUT="${LOOT_DIR}/jwt_check.out"
HASHID_OUT="${LOOT_DIR}/hash_id.out"

# Check if JWT
# Read up to first 5000 chars to avoid memory issues on huge files
CONTENT=$(head -c 5000 "$CHALLENGE_ABS" | tr -d '\n\r ' || true)
if [[ "$CONTENT" =~ ^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$ ]]; then
    log_info "crypto_hash.sh: JWT detected. Running JWT checks..."
    set +e
    python3 "${SCRIPT_DIR}/../lib/jwt_check.py" "$CHALLENGE_ABS" "$WORDLIST" > "$JWT_OUT" 2>&1
    JWT_EXIT=$?
    set -e
    if [[ $JWT_EXIT -eq 0 ]]; then
        log_success "crypto_hash.sh: JWT checks complete. Output: ${JWT_OUT}"
        exit 0
    else
        log_warn "crypto_hash.sh: JWT checks failed (exit $JWT_EXIT)."
        exit 1
    fi
fi

# Require at least one hash-like pattern before running hashid/john
# (32/40/64/128-char hex, modular crypt $1$/$2a$/$5$/$6$/$y$, or user:hash lines)
if ! grep -qE '(^|[^0-9a-fA-F])[0-9a-fA-F]{32}([^0-9a-fA-F]|$)|(^|[^0-9a-fA-F])[0-9a-fA-F]{40}([^0-9a-fA-F]|$)|(^|[^0-9a-fA-F])[0-9a-fA-F]{64}([^0-9a-fA-F]|$)|(^|[^0-9a-fA-F])[0-9a-fA-F]{128}([^0-9a-fA-F]|$)|\$(1|2[abxy]|5|6|y|apr1)\$|\$[a-z0-9]+\$' "$CHALLENGE_ABS" 2>/dev/null; then
    log_info "crypto_hash.sh: no hash-like patterns detected in text input — skipping (exit 2)"
    exit 2
fi

# Otherwise, treat as hash
log_info "crypto_hash.sh: Running hash identification..."
if command -v hashid &> /dev/null; then
    hashid "$CHALLENGE_ABS" > "$HASHID_OUT" 2>&1
elif command -v hash-identifier &> /dev/null; then
    hash-identifier "$CHALLENGE_ABS" > "$HASHID_OUT" 2>&1
else
    echo "No hash identifier tool found (hashid / hash-identifier)." > "$HASHID_OUT"
fi
log_success "crypto_hash.sh: Hash identification complete. Output: ${HASHID_OUT}"

if command -v john &> /dev/null; then
    log_info "crypto_hash.sh: Running time-boxed John the Ripper (${CRACK_TIMEOUT}s)..."
    POT_FILE="${LOOT_DIR}/john.pot"
    JOHN_OUT="${LOOT_DIR}/john.out"
    
    set +e
    timeout "$CRACK_TIMEOUT" john --wordlist="$WORDLIST" --pot="$POT_FILE" "$CHALLENGE_ABS" > "$JOHN_OUT" 2>&1
    
    echo -e "\n=== Cracked Passwords ===" >> "$JOHN_OUT"
    john --show --pot="$POT_FILE" "$CHALLENGE_ABS" >> "$JOHN_OUT" 2>&1
    set -e
    
    # Check if cracked
    if grep -iqE "1 password hash cracked|[0-9]+ password hashes cracked|left to crack" "$JOHN_OUT"; then
        # 'left to crack' from john --show indicates some might be cracked.
        # usually john --show output says "1 password hash cracked, 0 left"
        if grep -q "0 password hashes cracked" "$JOHN_OUT"; then
            log_info "crypto_hash.sh: Hash cracking finished (no passwords found). Output: ${JOHN_OUT}"
        else
            log_success "crypto_hash.sh: Hash successfully cracked! Output: ${JOHN_OUT}"
        fi
    else
        log_info "crypto_hash.sh: Hash cracking finished (timed out or unrecognized format). Output: ${JOHN_OUT}"
    fi
else
    log_warn "crypto_hash.sh: John the Ripper not found. Skipping hash cracking."
fi

exit 0
