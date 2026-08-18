#!/usr/bin/env bash
# modules/forensics.sh — TASK-FORENSICS-001
#
# Static triage pass — deeper than identify.sh.
# Runs full exiftool, binwalk extraction, and per-chunk entropy map.
#
# Usage (per CONTRACT.md §2):
#   forensics.sh <challenge> <loot_dir> [flag_prefix]
#
# Outputs: $2/exiftool.out, $2/binwalk.out, $2/extracted/*
# Exit: 0 ok | 1 error | 2 skipped (input doesn't exist)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: forensics.sh <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: forensics.sh <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

# Must be a valid file target to run static forensics
if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "forensics.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi

CHALLENGE="$(realpath "$CHALLENGE")"
LOOT_DIR="$(realpath "$LOOT_DIR")"

mkdir -p "$LOOT_DIR"
EXTRACT_DIR="${LOOT_DIR}/extracted"
mkdir -p "$EXTRACT_DIR"

JOBS=$(mktemp)
trap 'rm -f "$JOBS"' EXIT

# ── Job definitions for runner.sh ──────────────────────────────────────────
# Format: TIMEOUT(s) \t PRIORITY \t OUTFILE \t COMMAND

# 1. Full ExifTool pass (JSON output for structured extraction later if needed)
#    We write human-readable to the main .out file, and also grab JSON for completeness.
cat <<EOF >> "$JOBS"
30	must	${LOOT_DIR}/exiftool.out	exiftool -a -u -g1 "$(printf '%q' "$CHALLENGE")"
EOF

# 2. Binwalk extraction
#    -e extracts known file types.
#    Binwalk output natively distinguishes found vs successfully extracted.
#    -C sets the custom extraction directory.
cat <<EOF >> "$JOBS"
300	must	${LOOT_DIR}/binwalk.out	binwalk -e -C "$(printf '%q' "$EXTRACT_DIR")" "$(printf '%q' "$CHALLENGE")"
EOF

# 3. Binwalk entropy map
#    -E generates an entropy plot (PNG) in the current directory.
#    We subshell and cd into LOOT_DIR to ensure the PNG drops there.
#    We also log the raw JSON to entropy.out so a human can scan it.
cat <<EOF >> "$JOBS"
300	must	${LOOT_DIR}/binwalk_entropy.out	( cd "$(printf '%q' "$LOOT_DIR")" && binwalk -E -l binwalk_entropy.json "$(printf '%q' "$CHALLENGE")" && mv "$(basename "$CHALLENGE").png" binwalk_entropy.png 2>/dev/null || true )
EOF

# ── Execute Pass 1 ───────────────────────────────────────────────────────
log_info "forensics.sh: dispatching pass 1 jobs to runner.sh"
EXIT_CODE=0
bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS" || EXIT_CODE=$?

# ── TASK-FORENSICS-002: Carving & Extraction ─────────────────────────────
# "Runs only if TASK-FORENSICS-001 didn't already fully account for the file's contents"
# We check if binwalk extracted anything into $EXTRACT_DIR.
BINWALK_OUTDIR=$(find "$EXTRACT_DIR" -mindepth 1 -maxdepth 1 -type d -name "*.extracted" 2>/dev/null | head -n 1)

CARVE=1
if [[ -n "$BINWALK_OUTDIR" ]]; then
    # Check if there are any actual files inside the extracted dir
    if find "$BINWALK_OUTDIR" -mindepth 1 -type f 2>/dev/null | grep -q .; then
        log_info "forensics.sh: binwalk successfully extracted files. Skipping redundant carving (foremost/scalpel)."
        CARVE=0
    fi
fi

JOBS2=$(mktemp)
trap 'rm -f "$JOBS" "$JOBS2"' EXIT

if [[ "$CARVE" -eq 1 ]]; then
    mkdir -p "${LOOT_DIR}/foremost" "${LOOT_DIR}/scalpel"
    cat <<EOF2 >> "$JOBS2"
300	should	${LOOT_DIR}/foremost.out	foremost -i "$(printf '%q' "$CHALLENGE")" -o "$(printf '%q' "${LOOT_DIR}/foremost")" -T
300	should	${LOOT_DIR}/scalpel.out	scalpel "$(printf '%q' "$CHALLENGE")" -o "$(printf '%q' "${LOOT_DIR}/scalpel")"
EOF2
fi

# bulk_extractor (always run, it finds emails/urls/keys, which binwalk doesn't)
mkdir -p "${LOOT_DIR}/bulk_extractor"
cat <<EOF2 >> "$JOBS2"
300	should	${LOOT_DIR}/bulk_extractor_raw.out	bulk_extractor -o "$(printf '%q' "${LOOT_DIR}/bulk_extractor")" "$(printf '%q' "$CHALLENGE")"
EOF2

log_info "forensics.sh: dispatching pass 2 (carving) jobs to runner.sh"
EXIT_CODE2=0
bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS2" || EXIT_CODE2=$?

# Summarize bulk_extractor features
BE_SUMMARY="${LOOT_DIR}/bulk_extractor.out"
echo "=== bulk_extractor feature summary ===" > "$BE_SUMMARY"
if [[ -d "${LOOT_DIR}/bulk_extractor" ]]; then
    find "${LOOT_DIR}/bulk_extractor" -type f -name "*.txt" -size +0c 2>/dev/null | while read -r f; do
        count=$(grep -c -v "^#" "$f" || true)
        if [[ "$count" -gt 0 ]]; then
            printf '%s : %s artifacts\n' "$(basename "$f")" "$count" >> "$BE_SUMMARY"
        fi
    done
fi
log_info "forensics.sh: bulk_extractor summary → ${BE_SUMMARY}"

# ── TASK-FORENSICS-003: Document Format Handlers ─────────────────────────
log_info "forensics.sh: dispatching pass 3 (document forensics) if applicable"
DOC_EXIT=0
bash "${SCRIPT_DIR}/forensics_doc.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || DOC_EXIT=$?
if [[ "$DOC_EXIT" -ne 0 && "$DOC_EXIT" -ne 2 ]]; then
    # Exiting 2 means cleanly skipped (not a doc). Exiting 1 means error.
    EXIT_CODE=1
fi

# ── TASK-FORENSICS-004: Disk/Memory Image Triage ─────────────────────────
log_info "forensics.sh: dispatching pass 4 (image forensics) if applicable"
IMG_EXIT=0
bash "${SCRIPT_DIR}/forensics_image.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || IMG_EXIT=$?
if [[ "$IMG_EXIT" -ne 0 && "$IMG_EXIT" -ne 2 ]]; then
    # Exiting 2 means cleanly skipped (not an image). Exiting 1 means error.
    EXIT_CODE=1
fi

# ── TASK-FORENSICS-005: Encrypted Container Triage ───────────────────────
log_info "forensics.sh: dispatching pass 5 (encrypted container forensics) if applicable"
CONT_EXIT=0
bash "${SCRIPT_DIR}/forensics_container.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || CONT_EXIT=$?
if [[ "$CONT_EXIT" -ne 0 && "$CONT_EXIT" -ne 2 ]]; then
    # Exiting 2 means cleanly skipped (not a container). Exiting 1 means error.
    EXIT_CODE=1
fi

# ── Merge Exit Statuses & Summarize ──────────────────────────────────────────
# Accumulate any non-zero, non-skipped exit codes so failure log identifies specific passes
FAILED_PASSES=()
[[ "$EXIT_CODE" -ne 0 ]] && FAILED_PASSES+=("pass_1")
[[ "$EXIT_CODE2" -ne 0 ]] && FAILED_PASSES+=("pass_2")
[[ "$DOC_EXIT" -ne 0 && "$DOC_EXIT" -ne 2 ]] && FAILED_PASSES+=("pass_3_doc")
[[ "$IMG_EXIT" -ne 0 && "$IMG_EXIT" -ne 2 ]] && FAILED_PASSES+=("pass_4_image")
[[ "$CONT_EXIT" -ne 0 && "$CONT_EXIT" -ne 2 ]] && FAILED_PASSES+=("pass_5_container")

if [[ ${#FAILED_PASSES[@]} -gt 0 ]]; then
    FINAL_EXIT=1
    log_info "forensics.sh: runner passes finished WITH ERRORS in: ${FAILED_PASSES[*]} (exit_1=${EXIT_CODE}, exit_2=${EXIT_CODE2}, exit_doc=${DOC_EXIT}, exit_img=${IMG_EXIT}, exit_cont=${CONT_EXIT})"
    log_info "forensics.sh: check individual .out files in ${LOOT_DIR} for detailed error outputs"
else
    FINAL_EXIT=0
    log_info "forensics.sh: all runner passes finished successfully (exit_1=${EXIT_CODE}, exit_2=${EXIT_CODE2}, exit_doc=${DOC_EXIT}, exit_img=${IMG_EXIT}, exit_cont=${CONT_EXIT})"
fi

exit "$FINAL_EXIT"
