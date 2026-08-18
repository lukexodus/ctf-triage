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
CHALLENGE_ABS="$(realpath "$CHALLENGE")"

log_info "crypto_xor.sh: Attempting XOR analysis (TASK-CRYPTO-004)..."

# Check if xortool is installed
HAS_XORTOOL=0
if command -v xortool &> /dev/null; then
    HAS_XORTOOL=1
fi

if [[ $HAS_XORTOOL -eq 1 ]]; then
    log_info "crypto_xor.sh: Found xortool. Running..."
    echo "=== TASK-CRYPTO-004: xortool ===" > "$XORTOOL_OUT"
    
    # Run xortool from within the loot directory so its 'xortool_out' folder is created there.
    set +e
    (
        cd "$LOOT_DIR"
        xortool "$CHALLENGE_ABS" >> "$XORTOOL_OUT" 2>&1
    )
    TOOL_EXIT=$?
    set -e
    
    if [[ $TOOL_EXIT -eq 0 ]]; then
        log_success "crypto_xor.sh: xortool analysis complete. Output: ${XORTOOL_OUT}"
        
        # Check if xortool generated any output files. We do not attempt to read all of them,
        # but the tool outputs its best guesses, which fulfills the primary criteria.
        exit 0
    else
        log_warn "crypto_xor.sh: xortool failed (exit $TOOL_EXIT). Falling back to custom single-byte sweep..."
    fi
else
    log_info "crypto_xor.sh: xortool not found in PATH. Falling back to custom single-byte sweep..."
fi

# Fallback: custom single-byte XOR sweep
set +e
python3 "${SCRIPT_DIR}/../lib/xor_sweep.py" "$CHALLENGE_ABS" "$XOR_SWEEP_OUT"
SWEEP_EXIT=$?
set -e

if [[ $SWEEP_EXIT -eq 0 ]]; then
    log_success "crypto_xor.sh: Fallback single-byte XOR sweep complete. Output: ${XOR_SWEEP_OUT}"
    exit 0
else
    log_warn "crypto_xor.sh: Fallback XOR sweep failed (exit $SWEEP_EXIT)."
    exit 1
fi
