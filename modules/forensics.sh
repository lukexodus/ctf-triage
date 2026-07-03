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

# ── Execute ──────────────────────────────────────────────────────────────
log_info "forensics.sh: dispatching jobs to runner.sh"
bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS"
EXIT_CODE=$?

log_info "forensics.sh: runner finished with exit code ${EXIT_CODE}"
exit "$EXIT_CODE"
