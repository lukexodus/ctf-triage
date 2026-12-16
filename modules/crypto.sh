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
LOOT_DIR="$(realpath -- "$LOOT_DIR")"
if [[ -f "$CHALLENGE" ]]; then
    CHALLENGE="$(realpath -- "$CHALLENGE")"
fi
RUNNER_LOGS="${LOOT_DIR}/.runner_logs"
mkdir -p "$RUNNER_LOGS"
FOCUS="${CTF_FOCUS:-all}"

log_info "crypto.sh: starting cryptography triage (focus=${FOCUS})"

JOBS=$(mktemp)
DECODE_HELPER=$(mktemp)
trap 'rm -f "$JOBS" "$DECODE_HELPER"' EXIT
: > "$JOBS"

# Small wrapper for TASK-CRYPTO-001 so decode_chain.py writes combined path + output to decode_chain.out
cat <<'DEOF' > "$DECODE_HELPER"
#!/usr/bin/env bash
set -euo pipefail
DECODE_BIN="$1"; CHALLENGE="$2"; OUT_FILE="$3"; FLAG_PREFIX="${4:-}"
[[ -f "$CHALLENGE" ]] || exit 2
# Skip known compressed archive/media containers for text auto-decode
mime=$(file -b --mime-type -- "$CHALLENGE" 2>/dev/null || true)
case "$mime" in
    application/zip|application/x-zip*|application/x-rar*|application/x-7z*|image/*|audio/*|video/*|application/x-executable|application/x-pie-executable)
        exit 2 ;;
esac
ARGS=(--extract --time-budget 10)
[[ -n "$FLAG_PREFIX" ]] && ARGS+=(--flag-prefix "$FLAG_PREFIX")
TMP_ERR=$(mktemp); TMP_OUT=$(mktemp)
trap 'rm -f "$TMP_ERR" "$TMP_OUT"' EXIT
ec=0
python3 "$DECODE_BIN" "${ARGS[@]}" -- "$CHALLENGE" > "$TMP_OUT" 2> "$TMP_ERR" || ec=$?
if [[ $ec -eq 0 ]]; then
    {
        echo "=== TASK-CRYPTO-001: Auto-decode Chain ==="
        echo "Decode Path(s) Taken:"
        cat "$TMP_ERR"
        echo
        echo "Decoded Output:"
        cat "$TMP_OUT"
        echo
    } > "$OUT_FILE"
    exit 0
elif [[ $ec -eq 1 ]]; then
    exit 2
else
    exit 1
fi
DEOF
chmod +x "$DECODE_HELPER"

if [[ "$FOCUS" == "all" || "$FOCUS" == "decode" ]]; then
    printf '60\tshould\t%s/crypto_decode.log\tbash %q %q %q %q %q\n' \
        "$RUNNER_LOGS" "$DECODE_HELPER" "${SCRIPT_DIR}/../lib/decode_chain.py" "$CHALLENGE" "${LOOT_DIR}/decode_chain.out" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "classical" ]]; then
    printf '60\tshould\t%s/crypto_classical.log\tpython3 %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/../lib/classical_cipher.py" "$CHALLENGE" "${LOOT_DIR}/classical_cipher.out" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "archive" ]]; then
    printf '120\tshould\t%s/crypto_archive.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/crypto_archive.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "oracle" ]]; then
    printf '300\tstretch\t%s/crypto_padding_oracle.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/crypto_padding_oracle.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "hash" ]]; then
    printf '120\tshould\t%s/crypto_hash.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/crypto_hash.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "rsa" ]]; then
    printf '150\tshould\t%s/crypto_rsa.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/crypto_rsa.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "xor" ]]; then
    printf '90\tshould\t%s/crypto_xor.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/crypto_xor.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "hashext" ]]; then
    printf '90\tstretch\t%s/crypto_hashext.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/crypto_hashext.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS"
fi

batch_exit=0
bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS" || batch_exit=$?
log_info "crypto.sh: done — exit ${batch_exit}"
exit "$batch_exit"

