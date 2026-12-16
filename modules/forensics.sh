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

CHALLENGE="$(realpath -- "$CHALLENGE")"
mkdir -p "$LOOT_DIR"
LOOT_DIR="$(realpath -- "$LOOT_DIR")"
EXTRACT_DIR="${LOOT_DIR}/extracted"
RUNNER_LOGS="${LOOT_DIR}/.runner_logs"
mkdir -p "$EXTRACT_DIR" "$RUNNER_LOGS"
FOCUS="${CTF_FOCUS:-all}"

JOBS=$(mktemp)
JOBS2=$(mktemp)
JOBS3=$(mktemp)
trap 'rm -f "$JOBS" "$JOBS2" "$JOBS3"' EXIT

# ── Pass 1: Static triage (TASK-FORENSICS-001) ────────────────────────────
EXIT_CODE=0
if [[ "$FOCUS" == "all" || "$FOCUS" == "triage" ]]; then
    BW_EXTRACT_OPTS="-e"
    if [[ "${EUID:-$(id -u)}" -eq 0 ]] && binwalk --help 2>&1 | grep -q -- "--run-as"; then
        BW_EXTRACT_OPTS="-e --run-as=root"
    fi
    if binwalk --help 2>&1 | grep -q -- "--log"; then
        BW_ENTROPY_CMD="binwalk -E -l binwalk_entropy.json $(printf '%q' "$CHALLENGE")"
    else
        BW_ENTROPY_CMD="{ binwalk -E -J $(printf '%q' "$CHALLENGE") || binwalk -E -N $(printf '%q' "$CHALLENGE"); }"
    fi
    cat <<EOF > "$JOBS"
30	must	${LOOT_DIR}/exiftool.out	exiftool -a -u -g1 $(printf '%q' "$CHALLENGE")
300	must	${LOOT_DIR}/binwalk.out	binwalk ${BW_EXTRACT_OPTS} -C $(printf '%q' "$EXTRACT_DIR") $(printf '%q' "$CHALLENGE")
300	must	${LOOT_DIR}/binwalk_entropy.out	( cd $(printf '%q' "$LOOT_DIR") && ${BW_ENTROPY_CMD} && mv -- $(printf '%q' "$(basename -- "$CHALLENGE").png") binwalk_entropy.png 2>/dev/null || true )
EOF
    log_info "forensics.sh: dispatching pass 1 jobs to runner.sh"
    bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS" || EXIT_CODE=$?
fi

# ── Pass 2: Carving & Extraction (TASK-FORENSICS-002) ─────────────────────
EXIT_CODE2=0
if [[ "$FOCUS" == "all" || "$FOCUS" == "carve" ]]; then
    BINWALK_OUTDIR=$(find "$EXTRACT_DIR" -mindepth 1 -maxdepth 1 -type d -name "*.extracted" 2>/dev/null | head -n 1)

    CARVE=1
    if [[ -n "$BINWALK_OUTDIR" ]]; then
        if find "$BINWALK_OUTDIR" -mindepth 1 -type f 2>/dev/null | grep -q .; then
            log_info "forensics.sh: binwalk successfully extracted files. Skipping redundant carving (foremost/scalpel)."
            CARVE=0
        fi
    fi

    : > "$JOBS2"
    if [[ "$CARVE" -eq 1 ]]; then
        mkdir -p "${LOOT_DIR}/scalpel"
        cat <<EOF2 >> "$JOBS2"
300	should	${LOOT_DIR}/foremost.out	foremost -i $(printf '%q' "$CHALLENGE") -o $(printf '%q' "${LOOT_DIR}/foremost")
300	should	${LOOT_DIR}/scalpel.out	scalpel $(printf '%q' "$CHALLENGE") -o $(printf '%q' "${LOOT_DIR}/scalpel")
EOF2
    fi

    mkdir -p "${LOOT_DIR}/bulk_extractor"
    cat <<EOF2 >> "$JOBS2"
300	should	${LOOT_DIR}/bulk_extractor_raw.out	bulk_extractor -o $(printf '%q' "${LOOT_DIR}/bulk_extractor") $(printf '%q' "$CHALLENGE")
EOF2

    log_info "forensics.sh: dispatching pass 2 (carving) jobs to runner.sh"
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
fi

# ── Pass 3: Document, Image, and Container Sub-modules via runner.sh ─────
: > "$JOBS3"
if [[ "$FOCUS" == "all" || "$FOCUS" == "doc" ]]; then
    printf '180\tshould\t%s/forensics_doc.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/forensics_doc.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS3"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "image" ]]; then
    printf '300\tshould\t%s/forensics_image.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/forensics_image.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS3"
fi
if [[ "$FOCUS" == "all" || "$FOCUS" == "container" ]]; then
    printf '180\tshould\t%s/forensics_container.log\tbash %q %q %q %q\n' \
        "$RUNNER_LOGS" "${SCRIPT_DIR}/forensics_container.sh" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" >> "$JOBS3"
fi

EXIT_CODE3=2
if [[ -s "$JOBS3" ]]; then
    log_info "forensics.sh: dispatching pass 3 (doc/image/container) jobs to runner.sh"
    EXIT_CODE3=0
    bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS3" || EXIT_CODE3=$?
fi

# ── Merge Exit Statuses & Summarize ──────────────────────────────────────────
FAILED_PASSES=()
[[ "$EXIT_CODE" -ne 0 && "$EXIT_CODE" -ne 2 ]] && FAILED_PASSES+=("pass_1")
[[ "$EXIT_CODE2" -ne 0 && "$EXIT_CODE2" -ne 2 ]] && FAILED_PASSES+=("pass_2")
[[ "$EXIT_CODE3" -ne 0 && "$EXIT_CODE3" -ne 2 ]] && FAILED_PASSES+=("pass_3_submodules")

if [[ ${#FAILED_PASSES[@]} -gt 0 ]]; then
    FINAL_EXIT=1
    log_info "forensics.sh: runner passes finished WITH ERRORS in: ${FAILED_PASSES[*]} (exit_1=${EXIT_CODE}, exit_2=${EXIT_CODE2}, exit_3=${EXIT_CODE3})"
    log_info "forensics.sh: check individual .out files in ${LOOT_DIR} for detailed error outputs"
elif [[ "$FOCUS" != "all" && "$EXIT_CODE" -eq 2 && "$EXIT_CODE2" -eq 2 && "$EXIT_CODE3" -eq 2 ]]; then
    FINAL_EXIT=2
else
    FINAL_EXIT=0
    log_info "forensics.sh: all runner passes finished successfully (exit_1=${EXIT_CODE}, exit_2=${EXIT_CODE2}, exit_3=${EXIT_CODE3})"
fi

exit "$FINAL_EXIT"
