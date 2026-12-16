#!/usr/bin/env bash
# modules/osint_triage.sh — TASK-OSINT-001
#
# exiftool metadata + reverse-image search URL preparation.
#
# Usage:
#   osint_triage.sh <challenge> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"

if [[ ! -f "$CHALLENGE" ]]; then
    log_info "osint_triage.sh: input is not a local file ($CHALLENGE) — skipping (exit 2)."
    exit 2
fi

mkdir -p "$LOOT_DIR"
CHALLENGE_ABS="$(realpath -- "$CHALLENGE")"

EXIF_OUT="${LOOT_DIR}/exiftool.out"
SEARCH_OUT="${LOOT_DIR}/search_urls.out"

if ! command -v exiftool &> /dev/null; then
    log_warn "osint_triage.sh: exiftool not found in PATH. Skipping."
    exit 2
fi

log_info "osint_triage.sh: Extracting file metadata with exiftool (TASK-OSINT-001)..."

# Run exiftool — guarded against set -e; a non-zero exiftool exit on a
# given artifact (corrupted/unsupported file, etc.) is an expected outcome
# for this tool, not a script-level error, and should not abort the module.
set +e
timeout 30 exiftool "$CHALLENGE_ABS" > "$EXIF_OUT" 2>&1
EXIFTOOL_STATUS=$?
set -e
if [[ $EXIFTOOL_STATUS -ne 0 ]]; then
    log_warn "osint_triage.sh: exiftool exited $EXIFTOOL_STATUS on this artifact; see $EXIF_OUT for details."
fi

# Parse GPS coordinates if present and convert to google maps link
GPS_RAW=$(timeout 30 exiftool -c "%.6f" -gpslatitude -gpslongitude -S "$CHALLENGE_ABS" 2>/dev/null || true)
if [[ -n "$GPS_RAW" ]]; then
    MAPS_LINK=$(printf '%s' "$GPS_RAW" | python3 -c '
import sys, re
data = sys.stdin.read()
lat_match = re.search(r"GPSLatitude:\s*([\d.]+)\s*([NSns])", data)
lon_match = re.search(r"GPSLongitude:\s*([\d.]+)\s*([WEwe])", data)
if lat_match and lon_match:
    lat = float(lat_match.group(1))
    if lat_match.group(2).upper() == "S": lat = -lat
    lon = float(lon_match.group(1))
    if lon_match.group(2).upper() == "W": lon = -lon
    print(f"https://www.google.com/maps?q={lat},{lon}")
')
    if [[ -n "$MAPS_LINK" ]]; then
        log_info "osint_triage.sh: Clickable GPS link detected: $MAPS_LINK"
        echo -e "\n=== Clickable GPS Coordinates ===" >> "$EXIF_OUT"
        echo "Google Maps: $MAPS_LINK" >> "$EXIF_OUT"
    fi
fi

# Reverse image search prep (only if it is an image; opt-in upload via OSINT_ALLOW_UPLOAD=1)
MIME_TYPE=$(file -b --mime-type -- "$CHALLENGE_ABS" 2>/dev/null || true)
if [[ "$MIME_TYPE" == image/* ]]; then
    if [[ "${OSINT_ALLOW_UPLOAD:-0}" == "1" ]]; then
        log_info "osint_triage.sh: OSINT_ALLOW_UPLOAD=1 set. Uploading to tmpfiles.org for reverse search..."

        set +e
        UPLOAD_RESP=$(timeout 30 curl -s -F "file=@$CHALLENGE_ABS" https://tmpfiles.org/api/v1/upload)
        UPLOAD_STATUS=$?
        set -e

        if [[ $UPLOAD_STATUS -eq 0 ]] && echo "$UPLOAD_RESP" | grep -q '"status":"success"'; then
            URL=$(echo "$UPLOAD_RESP" | jq -r '.data.url' | sed 's|tmpfiles.org/|tmpfiles.org/dl/|')
            ENCODED_URL=$(python3 -c "import urllib.parse, sys; print(urllib.parse.quote(sys.argv[1]))" "$URL")

            {
                echo "=== TASK-OSINT-001: Reverse Image Search URLs ==="
                echo "Direct Image URL: $URL"
                echo -e "\nGoogle Lens:"
                echo "https://lens.google.com/uploadbyurl?url=$ENCODED_URL"
                echo -e "\nYandex Image Search:"
                echo "https://yandex.com/images/search?rpt=imageview&url=$ENCODED_URL"
                echo -e "\nTinEye Search:"
                echo "https://tineye.com/search?url=$ENCODED_URL"
            } > "$SEARCH_OUT"
            log_success "osint_triage.sh: Search URLs generated. Output: $SEARCH_OUT"
        else
            log_warn "osint_triage.sh: Image upload failed. Writing manual search reminder."
            echo "Upload failed. Please upload manually to reverse search engines." > "$SEARCH_OUT"
        fi
    else
        log_info "osint_triage.sh: Reverse-image upload disabled by default (set OSINT_ALLOW_UPLOAD=1 to opt in)."
        {
            echo "=== TASK-OSINT-001: Reverse Image Search Prep ==="
            echo "Image: $CHALLENGE_ABS"
            echo "Note: Automatic public upload to tmpfiles.org is disabled by default to protect challenge artifacts and avoid offline stalls."
            echo "To opt in: OSINT_ALLOW_UPLOAD=1 ./ctf.sh ..."
            echo "Or upload manually to:"
            echo "  - Google Lens:  https://lens.google.com/"
            echo "  - Yandex:       https://yandex.com/images/"
            echo "  - TinEye:       https://tineye.com/"
        } > "$SEARCH_OUT"
    fi
else
    log_info "osint_triage.sh: Target is not an image ($MIME_TYPE). Skipping reverse image search prep."
fi

exit 0
