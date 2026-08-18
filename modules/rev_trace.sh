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

# All checks passed, proceed with tracing
log_info "rev_trace.sh: Checks passed. Executing time-boxed strace/ltrace (3s timeout)..."

# Give it execute permissions just in case
chmod +x "$CHALLENGE_ABS" || true

# Run strace (3 second timeout, tracing child processes too)
if command -v strace &> /dev/null; then
    STRACE_OUT="${LOOT_DIR}/strace.out"
    set +e
    timeout 3 strace -f -s 1024 -o "$STRACE_OUT" -- "$CHALLENGE_ABS" < /dev/null > /dev/null 2>&1
    set -e
    { echo "=== TASK-REV-003: strace output ==="; cat "$STRACE_OUT" 2>/dev/null; } > "${STRACE_OUT}.tmp" && mv "${STRACE_OUT}.tmp" "$STRACE_OUT"
    log_success "rev_trace.sh: strace complete. Output: ${STRACE_OUT}"
else
    log_info "rev_trace.sh: strace not found in PATH."
fi

# Run ltrace (3 second timeout, tracing child processes)
if command -v ltrace &> /dev/null; then
    LTRACE_OUT="${LOOT_DIR}/ltrace.out"
    set +e
    timeout 3 ltrace -f -s 1024 -o "$LTRACE_OUT" -- "$CHALLENGE_ABS" < /dev/null > /dev/null 2>&1
    set -e
    { echo "=== TASK-REV-003: ltrace output ==="; cat "$LTRACE_OUT" 2>/dev/null; } > "${LTRACE_OUT}.tmp" && mv "${LTRACE_OUT}.tmp" "$LTRACE_OUT"
    log_success "rev_trace.sh: ltrace complete. Output: ${LTRACE_OUT}"
else
    log_info "rev_trace.sh: ltrace not found in PATH."
fi

exit 0
