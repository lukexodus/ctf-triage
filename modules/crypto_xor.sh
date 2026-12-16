#!/usr/bin/env bash
# modules/crypto_xor.sh — TASK-CRYPTO-004
#
# XOR analysis pass wrapping xortool with a custom Python fallback.
#
# Usage:
#   crypto_xor.sh <challenge> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

if [[ ! -f "$CHALLENGE" ]]; then
    log_warn "crypto_xor.sh: Input is not a file (exit 2)"
    exit 2
fi

mkdir -p "$LOOT_DIR"

XORTOOL_OUT="${LOOT_DIR}/xortool.out"
XOR_SWEEP_OUT="${LOOT_DIR}/xor_sweep_fallback.out"
CHALLENGE_ABS="$(realpath -- "$CHALLENGE")"

# Skip known compressed archive/media/binary-container formats (CPU burn, never raw XOR)
MIME=$(file -b --mime-type -- "$CHALLENGE_ABS" 2>/dev/null || true)
case "$MIME" in
    application/zip|application/x-zip*|application/gzip|application/x-gzip|\
    application/x-rar*|application/x-7z*|application/pdf|\
    image/*|audio/*|video/*|application/vnd.tcpdump.pcap|\
    application/x-executable|application/x-pie-executable)
        log_info "crypto_xor.sh: skipping compressed/media/binary format (${MIME}) — exit 2"
        exit 2 ;;
esac
FILE_DESC=$(file -b -- "$CHALLENGE_ABS" 2>/dev/null || true)
if echo "$FILE_DESC" | grep -iqE "pcap|capture|zip archive|png image|jpeg image|elf "; then
    log_info "crypto_xor.sh: skipping non-XOR container (${FILE_DESC}) — exit 2"
    exit 2
fi

log_info "crypto_xor.sh: Attempting XOR analysis (TASK-CRYPTO-004)..."

XORTOOL_OK=0
if command -v xortool &> /dev/null; then
    log_info "crypto_xor.sh: Found xortool. Running (30s cap)..."
    echo "=== TASK-CRYPTO-004: xortool ===" > "$XORTOOL_OUT"

    # Run xortool from within the loot directory so its 'xortool_out' folder is created there.
    set +e
    (
        cd "$LOOT_DIR"
        timeout 30 xortool "$CHALLENGE_ABS" >> "$XORTOOL_OUT" 2>&1
    )
    TOOL_EXIT=$?
    set -e

    if [[ $TOOL_EXIT -eq 0 ]]; then
        log_success "crypto_xor.sh: xortool analysis complete. Output: ${XORTOOL_OUT}"
        XORTOOL_OK=1
    elif [[ $TOOL_EXIT -eq 124 ]]; then
        log_warn "crypto_xor.sh: xortool timed out after 30s."
        echo "[runner] TIMED OUT after 30s" >> "$XORTOOL_OUT"
    else
        log_warn "crypto_xor.sh: xortool failed (exit $TOOL_EXIT)."
    fi
else
    log_info "crypto_xor.sh: xortool not found in PATH."
fi

# Always run single-byte XOR sweep (including base64/hex pre-decode) on small files (<= 64 KB)
# because xortool often exits 0 without solving short single-byte or encoded XOR blobs.
FILE_SIZE=$(stat -c%s "$CHALLENGE_ABS" 2>/dev/null || stat -f%z "$CHALLENGE_ABS" 2>/dev/null || echo 0)
SWEEP_EXIT=2
if [[ "$FILE_SIZE" -le 65536 || "$XORTOOL_OK" -eq 0 ]]; then
    set +e
    python3 "${SCRIPT_DIR}/../lib/xor_sweep.py" "$CHALLENGE_ABS" "$XOR_SWEEP_OUT" "$FLAG_PREFIX"
    SWEEP_EXIT=$?
    set -e
    if [[ $SWEEP_EXIT -eq 0 ]]; then
        log_success "crypto_xor.sh: Single-byte XOR sweep complete. Output: ${XOR_SWEEP_OUT}"
    else
        log_warn "crypto_xor.sh: Single-byte XOR sweep failed (exit $SWEEP_EXIT)."
    fi
fi

if [[ "$XORTOOL_OK" -eq 1 || "$SWEEP_EXIT" -eq 0 ]]; then
    exit 0
fi
exit 1
