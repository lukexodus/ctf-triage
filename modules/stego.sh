#!/usr/bin/env bash
# modules/stego.sh — TASK-STEGO-001
#
# Image stego sweep (zsteg + Python supplement)
#
# Usage (per CONTRACT.md §2):
#   stego.sh <challenge> <loot_dir> [flag_prefix]
#
# Outputs: $2/zsteg.out, $2/stego_lsb.out
# Exit: 0 ok | 1 error | 2 skipped (not an image)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: stego.sh <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: stego.sh <challenge> <loot_dir>}"
FLAG_PREFIX="${3:-}"

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "stego.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi

CHALLENGE="$(realpath -- "$CHALLENGE")"
mkdir -p "$LOOT_DIR"
LOOT_DIR="$(realpath -- "$LOOT_DIR")"
RUNNER_LOGS="${LOOT_DIR}/.runner_logs"
mkdir -p "$RUNNER_LOGS"
FOCUS="${CTF_FOCUS:-all}"

JOBS1=$(mktemp)
JOBS2=$(mktemp)
JOBS3=$(mktemp)
trap 'rm -f "$JOBS1" "$JOBS2" "$JOBS3"' EXIT

EXIT_CODE=2
MIME=$(file -b -i -- "$CHALLENGE" | cut -d';' -f1 || true)
IS_PNG_BMP=0

if [[ "$MIME" == "image/png" || "$MIME" == "image/bmp" || "$MIME" == "image/x-ms-bmp" ]]; then
    IS_PNG_BMP=1
else
    FILE_SIG=$(file -b -- "$CHALLENGE" | tr '[:upper:]' '[:lower:]' || true)
    if [[ "$FILE_SIG" == *"png image"* || "$FILE_SIG" == *"pc bitmap"* ]]; then
        IS_PNG_BMP=1
    fi
fi

if [[ $IS_PNG_BMP -eq 1 && ( "$FOCUS" == "all" || "$FOCUS" == "lsb" ) ]]; then
    log_info "stego.sh: Detected PNG/BMP format. Queueing zsteg."
    ZSTEG_EXIT=2
    if ! command -v zsteg &>/dev/null; then
        log_warn "stego.sh: zsteg not found in PATH. Skipping zsteg pass."
    else
        # Pass 1: zsteg (fast default bit-planes + metadata by default; set ZSTEG_ALL=1 for exhaustive --all)
        ZSTEG_FLAGS=""
        ZSTEG_TIMEOUT=90
        if [[ "${ZSTEG_ALL:-0}" == "1" ]]; then
            ZSTEG_FLAGS="--all"
            ZSTEG_TIMEOUT=300
        fi
        cat <<EOF > "$JOBS1"
${ZSTEG_TIMEOUT}	must	${LOOT_DIR}/zsteg.out	zsteg ${ZSTEG_FLAGS} $(printf '%q' "$CHALLENGE") 2>&1 | tr '\r' '\n' | grep -vE '^[[:space:]]*$|^[[:alnum:],_]+[[:space:]]+\.\.[[:space:]]*$' || true
EOF
        log_info "stego.sh: dispatching pass 1 (zsteg) to runner.sh"
        ZSTEG_EXIT=0
        bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS1" || ZSTEG_EXIT=$?
        EXIT_CODE="$ZSTEG_EXIT"
    fi

    # Pass 2: Python supplement (stego_lsb.py)
    SKIP_SUPPLEMENT=0
    if [[ -n "$FLAG_PREFIX" && -f "${LOOT_DIR}/zsteg.out" ]]; then
        if grep -q -i -F "$FLAG_PREFIX" "${LOOT_DIR}/zsteg.out"; then
            log_success "stego.sh: zsteg found the flag prefix '${FLAG_PREFIX}'! Skipping Python supplement."
            SKIP_SUPPLEMENT=1
        fi
    fi

    if [[ $SKIP_SUPPLEMENT -eq 0 ]]; then
        log_info "stego.sh: zsteg did not find the flag prefix. Queueing stego_lsb.py."
        cat <<EOF > "$JOBS2"
300	should	${LOOT_DIR}/stego_lsb.out	python3 $(printf '%q' "${SCRIPT_DIR}/../lib/stego_lsb.py") $(printf '%q' "$CHALLENGE")
EOF
        log_info "stego.sh: dispatching pass 2 (stego_lsb.py) to runner.sh"
        EXIT_CODE2=0
        bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS2" || EXIT_CODE2=$?
        if [[ "$EXIT_CODE" -eq 2 || "$EXIT_CODE" -eq 0 ]]; then
            [[ "$EXIT_CODE2" -eq 0 ]] && EXIT_CODE=0
        fi
    fi
else
    log_info "stego.sh: skipping PNG/BMP zsteg pass (MIME=${MIME:-unknown}, focus=${FOCUS})."
fi

# ── Sub-module passes via runner.sh ──────────────────────────────────────
: > "$JOBS3"
if [[ "$FOCUS" == "all" || "$FOCUS" == "steghide" ]]; then
    printf '120\tshould\t%s/stego_steghide.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/stego_steghide.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS3"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "audio" ]]; then
    printf '180\tshould\t%s/stego_audio.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/stego_audio.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS3"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "trailing" ]]; then
    printf '120\tshould\t%s/stego_trailing.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/stego_trailing.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS3"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "video" ]]; then
    printf '300\tshould\t%s/stego_video.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/stego_video.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS3"
fi

SUB_EXIT=2
if [[ -s "$JOBS3" ]]; then
    log_info "stego.sh: dispatching sub-modules via runner.sh (focus=${FOCUS})"
    SUB_EXIT=0
    bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS3" || SUB_EXIT=$?
fi

if [[ "$EXIT_CODE" -eq 1 || "$SUB_EXIT" -eq 1 ]]; then
    FINAL_EXIT=1
elif [[ "$EXIT_CODE" -eq 0 || "$SUB_EXIT" -eq 0 ]]; then
    FINAL_EXIT=0
else
    log_info "stego.sh: File matched no known stego formats. Exiting 2 (skipped overall)."
    FINAL_EXIT=2
fi

log_info "stego.sh: finished (exit=${FINAL_EXIT})"
exit "$FINAL_EXIT"
