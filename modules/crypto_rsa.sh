#!/usr/bin/env bash
# modules/crypto_rsa.sh — TASK-CRYPTO-003
#
# RSA weak-key attack pass using RsaCtfTool + factordb API fallback.
#
# Usage:
#   crypto_rsa.sh <challenge> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

mkdir -p "$LOOT_DIR"

if [[ ! -f "$CHALLENGE" ]]; then
    log_warn "crypto_rsa.sh: Input is not a file (exit 2)"
    exit 2
fi

log_info "crypto_rsa.sh: Attempting RSA parameter extraction..."
while IFS= read -r _rsa_line; do
    if [[ "$_rsa_line" =~ ^RSA_([NECPQD])=\'([0-9]+)\'$ ]]; then
        declare "RSA_${BASH_REMATCH[1]}=${BASH_REMATCH[2]}"
    fi
done < <(python3 "${SCRIPT_DIR}/../lib/rsa_extract.py" "$CHALLENGE" 2>/dev/null)

if [[ -z "${RSA_N:-}" || -z "${RSA_E:-}" ]]; then
    log_info "crypto_rsa.sh: No RSA N and E parameters found. Skipping (exit 2)."
    exit 2
fi

RSA_OUT="${LOOT_DIR}/rsactftool.out"
FACTORDB_OUT="${LOOT_DIR}/factordb.out"
echo "=== TASK-CRYPTO-003: RSA Weak-Key Attacks ===" > "$RSA_OUT"
echo "Extracted N = ${RSA_N}" >> "$RSA_OUT"
echo "Extracted E = ${RSA_E}" >> "$RSA_OUT"
if [[ -n "${RSA_C:-}" ]]; then
    echo "Extracted C = ${RSA_C}" >> "$RSA_OUT"
fi
echo "-------------------------------------------" >> "$RSA_OUT"

# Check if RsaCtfTool is available
RSA_TOOL="RsaCtfTool"
if ! command -v "$RSA_TOOL" &> /dev/null; then
    # Try alternate naming
    if command -v "rsactftool" &> /dev/null; then
        RSA_TOOL="rsactftool"
    elif command -v "RsaCtfTool.py" &> /dev/null; then
        RSA_TOOL="RsaCtfTool.py"
    else
        log_warn "crypto_rsa.sh: RsaCtfTool not found in PATH. Simulating its absence and falling back to factordb."
        echo "Error: RsaCtfTool not found. Cannot run local attacks." >> "$RSA_OUT"
        RSA_TOOL=""
    fi
fi

ATTACK_SUCCESS=0

if [[ -n "$RSA_TOOL" ]]; then
    # Verify the wrapper/binary actually executes (catches broken Arch/BlackArch wrappers)
    if ! timeout 10 "$RSA_TOOL" --help &>/dev/null; then
        log_warn "crypto_rsa.sh: ${RSA_TOOL} is present on PATH but broken/unexecutable (host wrapper error). Falling back to FactorDB."
        echo "Warning: ${RSA_TOOL} present on PATH but failed --help probe (broken host wrapper)." >> "$RSA_OUT"
        RSA_TOOL=""
    fi
fi

if [[ -n "$RSA_TOOL" ]]; then
    log_info "crypto_rsa.sh: Running local RsaCtfTool attacks..."

    CMD=("$RSA_TOOL" -n "$RSA_N" -e "$RSA_E")
    if [[ -n "${RSA_C:-}" ]]; then
        CMD+=(--uncipher "$RSA_C")
    fi

    # Timeout is essential for RsaCtfTool
    set +e
    timeout 120 "${CMD[@]}" >> "$RSA_OUT" 2>&1
    TOOL_EXIT=$?
    set -e

    # Check if we got something that looks like a flag or successful factorization
    if grep -iqE "unciphered|decrypted" "$RSA_OUT" || { [[ -n "$FLAG_PREFIX" ]] && grep -iqF "$FLAG_PREFIX" "$RSA_OUT"; }; then
        log_success "crypto_rsa.sh: Local RsaCtfTool attacks succeeded! See ${RSA_OUT}"
        ATTACK_SUCCESS=1
    elif [[ $TOOL_EXIT -eq 124 ]]; then
        log_warn "crypto_rsa.sh: RsaCtfTool timed out after 120s."
        echo "RsaCtfTool timed out." >> "$RSA_OUT"
    else
        log_info "crypto_rsa.sh: Local RsaCtfTool attacks failed to uncipher."
    fi
fi

# Fallback to Factordb
if [[ $ATTACK_SUCCESS -eq 0 ]]; then
    log_info "crypto_rsa.sh: Local attacks unsuccessful. Querying factordb.com..."
    echo "=== TASK-CRYPTO-003: FactorDB Fallback ===" > "$FACTORDB_OUT"
    
    set +e
    JSON_RESP=$(curl -s --max-time 15 "http://factordb.com/api?query=${RSA_N}")
    CURL_EXIT=$?
    set -e
    
    if [[ $CURL_EXIT -ne 0 || -z "$JSON_RESP" ]]; then
        log_warn "crypto_rsa.sh: Failed to reach factordb.com or timed out."
        echo "Error: Failed to reach factordb API." >> "$FACTORDB_OUT"
        exit 1
    fi
    
    # Ensure response is valid JSON before parsing
    if echo "$JSON_RESP" | grep -q '^{'; then
        if command -v jq &> /dev/null; then
            STATUS=$(echo "$JSON_RESP" | jq -r '.status')
            echo "FactorDB Status: $STATUS" >> "$FACTORDB_OUT"
            if [[ "$STATUS" == "FF" || "$STATUS" == "CF" || "$STATUS" == "P" ]]; then
                log_success "crypto_rsa.sh: FactorDB successfully factored the modulus!"
                echo "Factors:" >> "$FACTORDB_OUT"
                echo "$JSON_RESP" | jq -r '.factors[] | .[0] + "^" + (.[1]|tostring)' >> "$FACTORDB_OUT"
            else
                log_info "crypto_rsa.sh: FactorDB could not fully factor the modulus (Status: $STATUS)."
                echo "Modulus not fully factored in database." >> "$FACTORDB_OUT"
            fi
        else
            # Fallback if jq is missing
            echo "Raw FactorDB Response:" >> "$FACTORDB_OUT"
            echo "$JSON_RESP" >> "$FACTORDB_OUT"
            if echo "$JSON_RESP" | grep -q '"status":"FF"'; then
                log_success "crypto_rsa.sh: FactorDB successfully factored the modulus (see raw JSON)!"
            else
                log_info "crypto_rsa.sh: FactorDB could not fully factor the modulus."
            fi
        fi
    else
        log_warn "crypto_rsa.sh: Received non-JSON response from factordb.com."
        echo "Error: Non-JSON response from factordb." >> "$FACTORDB_OUT"
        echo "$JSON_RESP" | head -n 10 >> "$FACTORDB_OUT"
        exit 1
    fi
    log_info "crypto_rsa.sh: FactorDB check complete. Output: ${FACTORDB_OUT}"
fi

exit 0
