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

EXIT_CODE=0
MIME=$(file -b -i "$CHALLENGE" | cut -d';' -f1 || true)
IS_PNG_BMP=0

if [[ "$MIME" == "image/png" || "$MIME" == "image/bmp" || "$MIME" == "image/x-ms-bmp" ]]; then
    IS_PNG_BMP=1
else
    # Fallback to magic bytes / file output
    FILE_SIG=$(file -b "$CHALLENGE" | tr '[:upper:]' '[:lower:]' || true)
    if [[ "$FILE_SIG" == *"png image"* || "$FILE_SIG" == *"pc bitmap"* ]]; then
        IS_PNG_BMP=1
    fi
fi

if [[ $IS_PNG_BMP -eq 1 ]]; then
    mkdir -p "$LOOT_DIR"
    JOBS1=$(mktemp)
    JOBS2=$(mktemp)
    trap 'rm -f "$JOBS1" "$JOBS2"' EXIT

    log_info "stego.sh: Detected PNG/BMP format. Queueing zsteg."
if ! command -v zsteg &>/dev/null; then
    log_warn "stego.sh: zsteg not found in PATH. Skipping zsteg pass."
else
# Pass 1: zsteg (fast, battle-tested)
cat <<EOF > "$JOBS1"
300	must	${LOOT_DIR}/zsteg.out	zsteg --all "$(printf '%q' "$CHALLENGE")"
EOF

log_info "stego.sh: dispatching pass 1 (zsteg) to runner.sh"
EXIT_CODE=0
bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS1" || EXIT_CODE=$?
fi

# Pass 2: Python supplement (stego_lsb.py)
# Runs conditionally. If zsteg found the exact flag prefix, we can skip it.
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
300	should	${LOOT_DIR}/stego_lsb.out	python3 "${SCRIPT_DIR}/../lib/stego_lsb.py" "$(printf '%q' "$CHALLENGE")"
EOF
        
        log_info "stego.sh: dispatching pass 2 (stego_lsb.py) to runner.sh"
        EXIT_CODE2=0
        bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS2" || EXIT_CODE2=$?
        
        [[ "$EXIT_CODE" -eq 0 ]] && EXIT_CODE="$EXIT_CODE2"
    fi
else
    log_info "stego.sh: file is not PNG or BMP (MIME: ${MIME:-unknown}). Skipping zsteg pass."
fi

# ── TASK-STEGO-002: Steghide/Stegseek Passphrase Triage ───────────────────
log_info "stego.sh: dispatching pass 3 (steghide triage) if applicable"
STEG_EXIT=0
bash "${SCRIPT_DIR}/stego_steghide.sh" "$CHALLENGE" "$LOOT_DIR" || STEG_EXIT=$?

if [[ "$STEG_EXIT" -ne 0 && "$STEG_EXIT" -ne 2 ]]; then
    EXIT_CODE=1
fi

# ── TASK-STEGO-003: Audio Stego Checks ──────────────────────────────
log_info "stego.sh: dispatching pass 4 (audio checks) if applicable"
AUDIO_EXIT=0
bash "${SCRIPT_DIR}/stego_audio.sh" "$CHALLENGE" "$LOOT_DIR" || AUDIO_EXIT=$?

if [[ "$AUDIO_EXIT" -ne 0 && "$AUDIO_EXIT" -ne 2 ]]; then
    EXIT_CODE=1
fi

# ── TASK-STEGO-004: Trailing Data Interpretation ─────────────────────
log_info "stego.sh: dispatching pass 5 (trailing data interpretation)"
TRAILING_EXIT=0
bash "${SCRIPT_DIR}/stego_trailing.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || TRAILING_EXIT=$?

if [[ "$TRAILING_EXIT" -ne 0 && "$TRAILING_EXIT" -ne 2 ]]; then
    EXIT_CODE=1
fi

# ── TASK-STEGO-005: Video Stego Sweep ──────────────────────────────────
log_info "stego.sh: dispatching pass 6 (video checks) if applicable"
VIDEO_EXIT=0
bash "${SCRIPT_DIR}/stego_video.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || VIDEO_EXIT=$?

if [[ "$VIDEO_EXIT" -ne 0 && "$VIDEO_EXIT" -ne 2 ]]; then
    EXIT_CODE=1
fi

# If no pass applied, return 2 (skipped overall)
if [[ $IS_PNG_BMP -eq 0 && "$STEG_EXIT" -eq 2 && "$AUDIO_EXIT" -eq 2 && "$TRAILING_EXIT" -eq 2 && "$VIDEO_EXIT" -eq 2 ]]; then
    log_info "stego.sh: File matched no known stego formats. Exiting 2 (skipped overall)."
    exit 2
fi

log_info "stego.sh: finished (exit=${EXIT_CODE})"
exit "$EXIT_CODE"
