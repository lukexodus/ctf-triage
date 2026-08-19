#!/usr/bin/env bash
# modules/rev_trace.sh — TASK-REV-003
#
# Dynamic trace wrapper (strace/ltrace) with safety checks.
#
# Usage:
#   rev_trace.sh <challenge> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "rev_trace.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi

PACKER_OUT="${LOOT_DIR}/packer_id.out"
CHALLENGE_ABS="$(realpath "$CHALLENGE")"

if [[ ! -f "$PACKER_OUT" ]]; then
    log_warn "rev_trace.sh: Prerequisites not met (missing packer_id.out). Run rev_triage.sh first."
    exit 2
fi

# 1. Check if it's an executable we want to run
# UPX is fine to trace, but PyInstaller/Java/.NET is not (they are just the interpreter environments running)
if grep -iqE "\[!] (PyInstaller|Java|.*NET Assembly)" "$PACKER_OUT"; then
    log_warn "rev_trace.sh: Binary flagged as non-native bytecode/environment. Skipping dynamic trace."
    exit 2
fi

# 2. Check architecture match
HOST_ARCH=$(uname -m)
FILE_OUT=$(file "$CHALLENGE_ABS")

if ! echo "$FILE_OUT" | grep -iq "executable"; then
    log_warn "rev_trace.sh: Not an executable file. Skipping trace."
    exit 2
fi

# Simple heuristic mapping for architecture
MATCH=0
if [[ "$HOST_ARCH" == "x86_64" ]] && echo "$FILE_OUT" | grep -iqE "x86-64|x86_64"; then
    MATCH=1
# A 64-bit host can usually run 32-bit x86 binaries if multilib is installed, but it might miss libraries.
# We will let ldd catch the missing libraries if it's a 32-bit binary on 64-bit host without multilib.
elif [[ "$HOST_ARCH" == "x86_64" ]] && echo "$FILE_OUT" | grep -iqE "80386|i386"; then
    MATCH=1
elif [[ "$HOST_ARCH" == *"86"* ]] && echo "$FILE_OUT" | grep -iqE "80386|i386"; then
    MATCH=1
elif [[ "$HOST_ARCH" == *"arm"* ]] && echo "$FILE_OUT" | grep -iq "ARM"; then
    MATCH=1
elif [[ "$HOST_ARCH" == *"aarch64"* ]] && echo "$FILE_OUT" | grep -iq "aarch64"; then
    MATCH=1
fi

if [[ $MATCH -eq 0 ]]; then
    log_warn "rev_trace.sh: Architecture mismatch (Host: $HOST_ARCH). Skipping trace to avoid cross-arch emulation."
    echo "Architecture mismatch. Host is $HOST_ARCH. File is: $FILE_OUT" > "${LOOT_DIR}/trace_skip_reason.txt"
    exit 2
fi

# 3. Check for missing shared libraries
if command -v ldd &> /dev/null; then
    # ldd outputs "not found" for missing libs
    set +e
    LDD_OUT=$(ldd "$CHALLENGE_ABS" 2>&1)
    set -e

    if echo "$LDD_OUT" | grep -iq "not found"; then
        log_warn "rev_trace.sh: Missing shared libraries detected via ldd. Skipping trace."
        echo "Missing shared libraries:" > "${LOOT_DIR}/trace_skip_reason.txt"
        echo "$LDD_OUT" | grep -i "not found" >> "${LOOT_DIR}/trace_skip_reason.txt"
        exit 2
    fi
fi

# All checks passed — dispatch strace and ltrace as an independent, parallelizable batch.
log_info "rev_trace.sh: Checks passed. Dispatching strace/ltrace batch to runner.sh (3s tool timeout each)..."

STRACE_OUT="${LOOT_DIR}/strace.out"
LTRACE_OUT="${LOOT_DIR}/ltrace.out"
WORKER="${SCRIPT_DIR}/../lib/rev_trace_worker.sh"
JOBS=$(mktemp)
trap 'rm -f "$JOBS"' EXIT
: > "$JOBS"

if command -v strace &> /dev/null; then
    echo "8	must	${STRACE_OUT}	bash \"$(printf '%q' "$WORKER")\" strace \"$(printf '%q' "$CHALLENGE_ABS")\" \"$(printf '%q' "$STRACE_OUT")\"" >> "$JOBS"
else
    log_info "rev_trace.sh: strace not found in PATH."
fi

if command -v ltrace &> /dev/null; then
    echo "8	should	${LTRACE_OUT}	bash \"$(printf '%q' "$WORKER")\" ltrace \"$(printf '%q' "$CHALLENGE_ABS")\" \"$(printf '%q' "$LTRACE_OUT")\"" >> "$JOBS"
else
    log_info "rev_trace.sh: ltrace not found in PATH."
fi

if [[ -s "$JOBS" ]]; then
    bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS" || true
else
    log_warn "rev_trace.sh: Neither strace nor ltrace found in PATH. Nothing to trace."
fi

exit 0
