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
elif [[ $EXIT_CODE -eq 1 ]]; then
    # No decoding possible
    log_info "crypto.sh: No reversible encodings detected (exit 2)"
    rm -f "$TMP_ERR" "$TMP_OUT"
    exit 2
else
    log_warn "crypto.sh: Error running decode chain (exit $EXIT_CODE)"
    rm -f "$TMP_ERR" "$TMP_OUT"
    exit 1
fi

rm -f "$TMP_ERR" "$TMP_OUT"
exit 0
