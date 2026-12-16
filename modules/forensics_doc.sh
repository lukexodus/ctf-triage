#!/usr/bin/env bash
# modules/forensics_doc.sh — TASK-FORENSICS-003
#
# Document format handlers (PDF & Office)
# Invoked conditionally based on MIME type.
#
# Usage (per CONTRACT.md §2):
#   forensics_doc.sh <challenge> <loot_dir> [flag_prefix]
#
# Outputs: $2/pdfid.out, $2/oletools.out, etc.
# Exit: 0 ok | 1 error | 2 skipped (not PDF/Office)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: forensics_doc.sh <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: forensics_doc.sh <challenge> <loot_dir>}"
FLAG_PREFIX="${3:-}"
: "$FLAG_PREFIX"

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "forensics_doc.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi
CHALLENGE="$(realpath -- "$CHALLENGE")"

MIME=""
if [[ -f "${LOOT_DIR}/identify.out" ]]; then
    MIME=$(grep -i '^MIME Type' "${LOOT_DIR}/identify.out" | head -n 1 | awk '{print $4}' || true)
fi
if [[ -z "$MIME" ]]; then
    MIME=$(file -b -i "$CHALLENGE" | cut -d';' -f1 || true)
fi

IS_PDF=0
IS_OFFICE=0

if [[ "$MIME" == "application/pdf"* || "$MIME" == *"pdf" ]]; then
    IS_PDF=1
elif [[ "$MIME" == "application/msword"* || "$MIME" == "application/vnd.ms-"* || "$MIME" == "application/vnd.openxmlformats-officedocument"* || "$MIME" == "application/CDFV2"* || "$MIME" == "application/x-ole-storage"* ]]; then
    IS_OFFICE=1
else
    # Fallback check: sometimes file -bi is less reliable than standard file output
    FILE_TYPE=$(file -b "$CHALLENGE" | tr '[:upper:]' '[:lower:]' || true)
    if [[ "$FILE_TYPE" == *"pdf document"* ]]; then
        IS_PDF=1
    elif [[ "$FILE_TYPE" == *"microsoft word"* || "$FILE_TYPE" == *"microsoft excel"* || "$FILE_TYPE" == *"microsoft powerpoint"* || "$FILE_TYPE" == *"composite document file"* ]]; then
        IS_OFFICE=1
    fi
fi

if [[ $IS_PDF -eq 0 && $IS_OFFICE -eq 0 ]]; then
    log_info "forensics_doc.sh: file is not PDF or Office (MIME: ${MIME:-unknown}). Exiting 2 (skipped)."
    exit 2
fi

mkdir -p "$LOOT_DIR"
JOBS=$(mktemp)
trap 'rm -f "$JOBS"' EXIT

if [[ $IS_PDF -eq 1 ]]; then
    log_info "forensics_doc.sh: Detected PDF format."
    PDFID_BIN="pdfid"
    if ! command -v pdfid &>/dev/null && command -v pdfid.py &>/dev/null; then
        PDFID_BIN="pdfid.py"
    fi
    PDFPARSER_BIN="pdf-parser"
    if ! command -v pdf-parser &>/dev/null && command -v pdf-parser.py &>/dev/null; then
        PDFPARSER_BIN="pdf-parser.py"
    fi
    cat <<EOF >> "$JOBS"
30	must	${LOOT_DIR}/pdfid.out	${PDFID_BIN} $(printf '%q' "$CHALLENGE")
60	should	${LOOT_DIR}/pdf-parser.out	${PDFPARSER_BIN} -a $(printf '%q' "$CHALLENGE")
60	stretch	${LOOT_DIR}/peepdf.out	peepdf -f $(printf '%q' "$CHALLENGE")
EOF
    if command -v pdftotext &>/dev/null; then
        cat <<EOF >> "$JOBS"
30	should	${LOOT_DIR}/pdftotext.out	pdftotext $(printf '%q' "$CHALLENGE") -
EOF
    fi
    if command -v pdfimages &>/dev/null; then
        mkdir -p "${LOOT_DIR}/extracted/pdf_images"
        cat <<EOF >> "$JOBS"
60	stretch	${LOOT_DIR}/pdfimages.out	pdfimages -all $(printf '%q' "$CHALLENGE") $(printf '%q' "${LOOT_DIR}/extracted/pdf_images/img") && ls -lh $(printf '%q' "${LOOT_DIR}/extracted/pdf_images")
EOF
    fi
fi

if [[ $IS_OFFICE -eq 1 ]]; then
    log_info "forensics_doc.sh: Detected MS Office / OLE format."
    cat <<EOF >> "$JOBS"
30	must	${LOOT_DIR}/oleid.out	oleid $(printf '%q' "$CHALLENGE")
60	must	${LOOT_DIR}/olevba.out	olevba $(printf '%q' "$CHALLENGE")
EOF
fi

log_info "forensics_doc.sh: dispatching doc analysis jobs to runner.sh"
EXIT_CODE=0
bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS" || EXIT_CODE=$?

# ── Macro Detection check ───────────────────────────────────────────────────
if [[ $IS_OFFICE -eq 1 && -f "${LOOT_DIR}/olevba.out" ]]; then
    # olevba usually prints "VBA MACRO" or flags macros in its summary table.
    if grep -q -i -E "vba macro|macros?:.*yes|suspicious" "${LOOT_DIR}/olevba.out"; then
        log_warn "forensics_doc.sh: 🚩 MACRO-BEARING DOCUMENT DETECTED! Review ${LOOT_DIR}/olevba.out"
    fi
fi

log_info "forensics_doc.sh: finished (exit=${EXIT_CODE})"
exit "$EXIT_CODE"
