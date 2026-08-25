#!/usr/bin/env bash
# modules/crypto.sh — TASK-CRYPTO-001..005
#
# Usage (per CONTRACT.md §2):
#   crypto.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 error | 2 skipped

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

mkdir -p "$LOOT_DIR"

log_info "crypto.sh: Trying auto-decode chain (TASK-CRYPTO-001)"
OUT_FILE="${LOOT_DIR}/decode_chain.out"

# Execute decode chain script. We capture stdout to the result file and stderr for the chain info.
DECODE_BIN="${SCRIPT_DIR}/../lib/decode_chain.py"

# Build arguments
ARGS=(--extract)
if [[ -n "$FLAG_PREFIX" ]]; then
    ARGS+=(--flag-prefix "$FLAG_PREFIX")
fi

set +e
# The decode_chain outputs the deepest decoded text to stdout, and the path to stderr.
# We want to capture both in the decode_chain.out file to show "the full decode path taken"
# per acceptance criteria, so a partial success is still visible.
# However, decode_chain.py prints the path to stderr.
# We will redirect stderr to a temp file, and prepend it to the final output.
TMP_ERR=$(mktemp)
TMP_OUT=$(mktemp)

python3 "$DECODE_BIN" "${ARGS[@]}" "$CHALLENGE" > "$TMP_OUT" 2> "$TMP_ERR"
EXIT_CODE=$?
set -e

if [[ $EXIT_CODE -eq 0 ]]; then
    {
        echo "=== TASK-CRYPTO-001: Auto-decode Chain ==="
        echo "Decode Path(s) Taken:"
        # Error output contains the chain(s) e.g., "decode_chain: base64 -> gzip"
        cat "$TMP_ERR"
        echo
        echo "Decoded Output:"
        cat "$TMP_OUT"
        echo
    } > "$OUT_FILE"
    
    log_success "crypto.sh: Auto-decode chain successful. Output: ${OUT_FILE}"
    DECODE_EXIT=0
elif [[ $EXIT_CODE -eq 1 ]]; then
    # No decoding possible
    log_info "crypto.sh: No reversible encodings detected (contract exit code 2)"
    DECODE_EXIT=2
else
    log_warn "crypto.sh: Error running decode chain (exit $EXIT_CODE)"
    DECODE_EXIT=1
fi

rm -f "$TMP_ERR" "$TMP_OUT"

# ── TASK-CRYPTO-002: Classical Cipher Sweep ─────────────────────────
log_info "crypto.sh: Trying classical cipher sweep (TASK-CRYPTO-002)"
CLASSICAL_OUT="${LOOT_DIR}/classical_cipher.out"

set +e
python3 "${SCRIPT_DIR}/../lib/classical_cipher.py" "$CHALLENGE" "$CLASSICAL_OUT"
CLASSICAL_EXIT=$?
set -e

if [[ $CLASSICAL_EXIT -eq 0 ]]; then
    log_success "crypto.sh: Classical cipher sweep complete. Output: ${CLASSICAL_OUT}"
else
    log_warn "crypto.sh: Classical cipher sweep failed (exit $CLASSICAL_EXIT)"
fi

# ── TASK-CRYPTO-006: Archive Password Cracking ──────────────────────────
log_info "crypto.sh: Trying archive password cracking (TASK-CRYPTO-006) if applicable"
ARCHIVE_EXIT=0
bash "${SCRIPT_DIR}/crypto_archive.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || ARCHIVE_EXIT=$?

if [[ "$ARCHIVE_EXIT" -eq 0 ]]; then
    log_success "crypto.sh: Archive password cracking completed."
elif [[ "$ARCHIVE_EXIT" -ne 2 ]]; then
    log_warn "crypto.sh: Archive password cracking failed (exit $ARCHIVE_EXIT)"
fi

# ── TASK-CRYPTO-007: Padding Oracle Attack ──────────────────────────────
log_info "crypto.sh: Trying padding oracle attack (TASK-CRYPTO-007) if applicable"
ORACLE_EXIT=0
bash "${SCRIPT_DIR}/crypto_padding_oracle.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || ORACLE_EXIT=$?

if [[ "$ORACLE_EXIT" -eq 0 ]]; then
    log_success "crypto.sh: Padding oracle attack completed."
elif [[ "$ORACLE_EXIT" -ne 2 ]]; then
    log_warn "crypto.sh: Padding oracle attack failed (exit $ORACLE_EXIT)"
fi

# ── TASK-CRYPTO-005: Hash / JWT Quick Attempt ────────────────────────────
log_info "crypto.sh: Trying hash/JWT quick attempt (TASK-CRYPTO-005) if applicable"
HASH_EXIT=0
bash "${SCRIPT_DIR}/crypto_hash.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || HASH_EXIT=$?

if [[ "$HASH_EXIT" -eq 0 ]]; then
    log_success "crypto.sh: Hash/JWT quick attempt completed."
elif [[ "$HASH_EXIT" -ne 2 ]]; then
    log_warn "crypto.sh: Hash/JWT quick attempt failed (exit $HASH_EXIT)"
fi

# ── TASK-CRYPTO-003: RSA Weak-Key Attack ────────────────────────────────
log_info "crypto.sh: Trying RSA weak-key attack (TASK-CRYPTO-003) if applicable"
RSA_EXIT=0
bash "${SCRIPT_DIR}/crypto_rsa.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || RSA_EXIT=$?

if [[ "$RSA_EXIT" -eq 0 ]]; then
    log_success "crypto.sh: RSA weak-key attack completed."
elif [[ "$RSA_EXIT" -ne 2 ]]; then
    log_warn "crypto.sh: RSA weak-key attack failed (exit $RSA_EXIT)"
fi

# ── TASK-CRYPTO-004: XOR Analysis ───────────────────────────────────────
log_info "crypto.sh: Trying XOR analysis (TASK-CRYPTO-004) if applicable"
XOR_EXIT=0
bash "${SCRIPT_DIR}/crypto_xor.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || XOR_EXIT=$?

if [[ "$XOR_EXIT" -eq 0 ]]; then
    log_success "crypto.sh: XOR analysis completed."
elif [[ "$XOR_EXIT" -ne 2 ]]; then
    log_warn "crypto.sh: XOR analysis failed (exit $XOR_EXIT)"
fi

# ── TASK-CRYPTO-008: Hash-Length Extension ──────────────────────────────
log_info "crypto.sh: Trying hash-length-extension (TASK-CRYPTO-008) if applicable"
HASHEXT_EXIT=0
bash "${SCRIPT_DIR}/crypto_hashext.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || HASHEXT_EXIT=$?

if [[ "$HASHEXT_EXIT" -eq 0 ]]; then
    log_success "crypto.sh: Hash-length-extension analysis completed."
elif [[ "$HASHEXT_EXIT" -ne 2 ]]; then
    log_warn "crypto.sh: Hash-length-extension failed (exit $HASHEXT_EXIT)"
fi

if [[ $DECODE_EXIT -eq 1 || $CLASSICAL_EXIT -eq 1 || $ARCHIVE_EXIT -eq 1 || $ORACLE_EXIT -eq 1 || $HASH_EXIT -eq 1 || $RSA_EXIT -eq 1 || $XOR_EXIT -eq 1 || $HASHEXT_EXIT -eq 1 ]]; then
    exit 1
elif [[ $DECODE_EXIT -eq 0 || $CLASSICAL_EXIT -eq 0 || $ARCHIVE_EXIT -eq 0 || $ORACLE_EXIT -eq 0 || $HASH_EXIT -eq 0 || $RSA_EXIT -eq 0 || $XOR_EXIT -eq 0 || $HASHEXT_EXIT -eq 0 ]]; then
    exit 0
else
    exit 2
fi

