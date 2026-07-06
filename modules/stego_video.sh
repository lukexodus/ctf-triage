#!/usr/bin/env bash
# modules/stego_video.sh — TASK-STEGO-005
#
# Video steganography sweep.
# Extracts a sampled subset of frames (1 frame per second) and runs the
# existing image-stego pipeline (TASK-STEGO-001) on them.
# Also extracts subtitle/metadata tracks to check for hidden text.
#
# Usage:
#   stego_video.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 error | 2 skipped (not a video)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: stego_video.sh <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: stego_video.sh <challenge> <loot_dir>}"
FLAG_PREFIX="${3:-}"

IDENTIFY_OUT="${LOOT_DIR}/identify.out"

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    exit 2
fi

if [[ ! -f "$IDENTIFY_OUT" ]]; then
    log_warn "stego_video.sh: missing identify.out, run TASK-CORE-002 first"
    exit 2
fi

# Detect video formats
IS_VIDEO=0
if grep -iqE "video/|Matroska|WebM|Flash Video|AVI|MPEG-4|QuickTime|FLV" "$IDENTIFY_OUT"; then
    IS_VIDEO=1
fi

if [[ "$IS_VIDEO" -eq 0 ]]; then
    exit 2
fi

log_info "stego_video.sh: video format detected. Commencing video stego sweep..."
mkdir -p "$LOOT_DIR"
FRAMES_DIR="${LOOT_DIR}/frames_sampled"
VIDEO_OUT="${LOOT_DIR}/video_stego.out"
SUB_OUT="${LOOT_DIR}/subtitle_check.out"
mkdir -p "$FRAMES_DIR"

echo "=== TASK-STEGO-005: Video Stego Sweep ===" > "$VIDEO_OUT"
echo "Target: ${CHALLENGE}" >> "$VIDEO_OUT"
echo "Note: Extracting 1 frame per second to avoid prohibitively slow full-coverage analysis." >> "$VIDEO_OUT"

if ! command -v ffmpeg &>/dev/null; then
    log_warn "stego_video.sh: ffmpeg not found. Skipping video stego sweep."
    echo "ffmpeg not installed. Skipping." >> "$VIDEO_OUT"
    exit 1
fi

# 1. Extract frames (1 fps, up to max 100 frames to prevent infinite extraction on huge videos)
log_info "stego_video.sh: extracting frames (1 fps) to ${FRAMES_DIR}..."
ffmpeg -y -i "$CHALLENGE" -vf fps=1 -vframes 100 "${FRAMES_DIR}/frame_%04d.png" >/dev/null 2>&1 || true

# Check if frames were extracted
FRAME_COUNT=$(find "$FRAMES_DIR" -type f -name "*.png" | wc -l)
echo "Extracted ${FRAME_COUNT} frames." >> "$VIDEO_OUT"

if [[ "$FRAME_COUNT" -gt 0 ]]; then
    log_info "stego_video.sh: dispatching image stego pipeline (TASK-STEGO-001) for sampled frames..."
    for frame in "$FRAMES_DIR"/*.png; do
        [[ -f "$frame" ]] || continue
        frame_name="$(basename "$frame")"
        frame_loot="${FRAMES_DIR}/${frame_name}_loot"
        mkdir -p "$frame_loot"
        
        # We call stego.sh directly for each frame. It runs zsteg + stego_lsb.py.
        # It won't infinite-loop because frames are PNGs, and it skips audio/video there.
        # We suppress normal stdout to avoid spamming the console too much.
        bash "${SCRIPT_DIR}/stego.sh" "$frame" "$frame_loot" "$FLAG_PREFIX" >/dev/null 2>&1 || true
        
        # Check if the flag prefix was found in the frame's output
        if [[ -n "$FLAG_PREFIX" ]]; then
            # Search zsteg and stego_lsb out files if they exist
            if grep -iqF "$FLAG_PREFIX" "${frame_loot}/zsteg.out" 2>/dev/null || grep -iqF "$FLAG_PREFIX" "${frame_loot}/stego_lsb.out" 2>/dev/null; then
                log_success "stego_video.sh: Possible flag prefix '${FLAG_PREFIX}' found in ${frame_name}!"
                echo "[!] Flag prefix found in ${frame_name}! See ${frame_loot}/" >> "$VIDEO_OUT"
            fi
        fi
    done
else
    log_warn "stego_video.sh: no frames could be extracted."
    echo "No frames extracted." >> "$VIDEO_OUT"
fi

# 2. Extract subtitle/metadata tracks and check against flag regex/prefix
log_info "stego_video.sh: checking subtitle/metadata tracks..."
echo "=== TASK-STEGO-005: Subtitle/Metadata Check ===" > "$SUB_OUT"
echo "Target: ${CHALLENGE}" >> "$SUB_OUT"

# Dump global metadata
ffmpeg -y -i "$CHALLENGE" -f ffmetadata "${LOOT_DIR}/ffmetadata.txt" >/dev/null 2>&1 || true
if [[ -f "${LOOT_DIR}/ffmetadata.txt" ]]; then
    echo "--- Metadata ---" >> "$SUB_OUT"
    cat "${LOOT_DIR}/ffmetadata.txt" >> "$SUB_OUT"
fi

# Attempt to extract subtitles if any exist (map 0:s extracts all subtitles to an srt, might fail if none)
ffmpeg -y -i "$CHALLENGE" -map 0:s? -c:s srt "${LOOT_DIR}/subs.srt" >/dev/null 2>&1 || true
if [[ -s "${LOOT_DIR}/subs.srt" ]]; then
    echo "--- Subtitle Track ---" >> "$SUB_OUT"
    cat "${LOOT_DIR}/subs.srt" >> "$SUB_OUT"
else
    echo "No subtitle track found or extraction failed." >> "$SUB_OUT"
fi

# Check for flag in subtitles/metadata
if [[ -n "$FLAG_PREFIX" ]]; then
    if grep -iqF "$FLAG_PREFIX" "$SUB_OUT"; then
        log_success "stego_video.sh: Possible flag prefix '${FLAG_PREFIX}' found in subtitle/metadata track!"
        echo "[!] Flag prefix found in metadata/subtitles." >> "$VIDEO_OUT"
    else
        log_info "stego_video.sh: no obvious flag prefix in subtitles/metadata."
    fi
fi

log_success "stego_video.sh: completed. See ${VIDEO_OUT} and ${SUB_OUT}"
exit 0
