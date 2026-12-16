#!/usr/bin/env bash
# modules/stego_audio.sh — TASK-STEGO-003
#
# Audio stego checks (spectrogram + basic WAV LSB)
#
# Usage:
#   stego_audio.sh <challenge> <loot_dir>
#
# Exit: 0 ok | 1 error | 2 skipped (not applicable format)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: stego_audio.sh <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: stego_audio.sh <challenge> <loot_dir>}"

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "stego_audio.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi
CHALLENGE="$(realpath -- "$CHALLENGE")"

MIME=$(file -b -i "$CHALLENGE" | cut -d';' -f1 || true)
IS_AUDIO=0
IS_WAV=0

if [[ "$MIME" == audio/* ]]; then
    IS_AUDIO=1
    if [[ "$MIME" == "audio/x-wav" || "$MIME" == "audio/vnd.wave" ]]; then
        IS_WAV=1
    fi
else
    # Fallback to magic bytes
    FILE_SIG=$(file -b "$CHALLENGE" | tr '[:upper:]' '[:lower:]' || true)
    if [[ "$FILE_SIG" == *"audio"* || "$FILE_SIG" == *"flac audio"* || "$FILE_SIG" == *"ogg data, vorbis audio"* || "$FILE_SIG" == *"mpeg adts, layer iii"* ]]; then
        IS_AUDIO=1
    fi
    if [[ "$FILE_SIG" == *"wave audio"* ]]; then
        IS_WAV=1
    fi
fi

if [[ $IS_AUDIO -eq 0 ]]; then
    log_info "stego_audio.sh: file is not recognized as audio. Exiting 2 (skipped)."
    exit 2
fi

mkdir -p "$LOOT_DIR"
JOBS=$(mktemp)
trap 'rm -f "$JOBS"' EXIT

log_info "stego_audio.sh: Detected Audio format. Queueing spectrogram rendering."

cat <<EOF > "$JOBS"
120	must	${LOOT_DIR}/spectrogram_sox.out	sox $(printf '%q' "$CHALLENGE") -n spectrogram -X 500 -y 1024 -z 120 -w kaiser -o $(printf '%q' "${LOOT_DIR}/spectrogram.png") || echo "sox spectrogram failed"
EOF

if [[ $IS_WAV -eq 1 ]]; then
    log_info "stego_audio.sh: File is WAV. Queueing stego_lsb.py for audio LSB."
    cat <<EOF >> "$JOBS"
300	should	${LOOT_DIR}/audio_lsb.out	python3 $(printf '%q' "${SCRIPT_DIR}/../lib/stego_lsb.py") $(printf '%q' "$CHALLENGE")
EOF
fi

log_info "stego_audio.sh: dispatching audio jobs to runner.sh"
EXIT_CODE=0
bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS" || EXIT_CODE=$?

log_info "stego_audio.sh: finished (exit=${EXIT_CODE})"
exit "$EXIT_CODE"
