#!/usr/bin/env bash
# modules/crypto_padding_oracle.sh — TASK-CRYPTO-007
#
# Padding oracle attack wrapper.
# Automates a byte-at-a-time decryption attack using PadBuster.
# Requires explicit oracle-detection rules via environment variables to avoid
# blindly sending garbage traffic.
#
# Usage:
#   ORACLE_SAMPLE="<ciphertext>" ORACLE_ERROR="<error string>" [ORACLE_BLOCK=16] crypto_padding_oracle.sh <url> <loot_dir>
#
# Exit: 0 ok | 1 error | 2 skipped (missing configuration or not a URL)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: crypto_padding_oracle.sh <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: crypto_padding_oracle.sh <challenge> <loot_dir>}"
FLAG_PREFIX="${3:-}"
: "$FLAG_PREFIX"

# Must be a network target
if [[ ! "$CHALLENGE" =~ ^https?:// ]]; then
    exit 2
fi

# Must have explicit oracle configuration
if [[ -z "${ORACLE_SAMPLE:-}" || -z "${ORACLE_ERROR:-}" ]]; then
    log_info "crypto_padding_oracle.sh: missing ORACLE_SAMPLE or ORACLE_ERROR. Skipping."
    exit 2
fi

ORACLE_BLOCK="${ORACLE_BLOCK:-16}"
OUT_FILE="${LOOT_DIR}/padding_oracle.out"

mkdir -p "$LOOT_DIR"

if ! command -v padbuster &>/dev/null; then
    log_warn "crypto_padding_oracle.sh: padbuster not installed. Cannot perform padding oracle attack."
    echo "padbuster not found in PATH." > "$OUT_FILE"
    exit 2
fi

log_info "crypto_padding_oracle.sh: starting padding oracle attack against ${CHALLENGE}"
echo "=== TASK-CRYPTO-007: Padding Oracle Attack ===" > "$OUT_FILE"
echo "Target URL: ${CHALLENGE}" >> "$OUT_FILE"
echo "Sample: ${ORACLE_SAMPLE}" >> "$OUT_FILE"
echo "Block Size: ${ORACLE_BLOCK}" >> "$OUT_FILE"
echo "Error Match: ${ORACLE_ERROR}" >> "$OUT_FILE"
echo "----------------------------------------------" >> "$OUT_FILE"

# Padbuster command construction
ARGS=( "$CHALLENGE" "$ORACLE_SAMPLE" "$ORACLE_BLOCK" -error "$ORACLE_ERROR" )

if [[ -n "${ORACLE_COOKIES:-}" ]]; then
    ARGS+=( -cookies "$ORACLE_COOKIES" )
fi
if [[ -n "${ORACLE_POST:-}" ]]; then
    ARGS+=( -post "$ORACLE_POST" )
fi

# Run padbuster. We don't time-box this aggressively because padding oracle attacks
# can take a long time over the network, and the AC states:
# "Reports progress per block, so a stalled attack against a slow/unstable target is visibly distinguishable..."
# PadBuster naturally logs block progress to stdout. We tee it to the output file so the user can watch.

set +e
# Use script or unbuffer to preserve padbuster's interactive progress if possible, 
# but a simple redirect will capture its block-by-block output.
padbuster "${ARGS[@]}" >> "$OUT_FILE" 2>&1
EXIT_CODE=$?
set -e

if [[ $EXIT_CODE -eq 0 ]]; then
    log_success "crypto_padding_oracle.sh: padbuster completed! See ${OUT_FILE}"
    exit 0
else
    log_warn "crypto_padding_oracle.sh: padbuster failed or stalled (exit ${EXIT_CODE}). See ${OUT_FILE}"
    exit 1
fi
