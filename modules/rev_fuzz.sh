#!/usr/bin/env bash
# modules/rev_fuzz.sh — TASK-REV-004
#
# Time-boxed background fuzzing pass (afl++/honggfuzz wrapper).
#
# Usage:
#   rev_fuzz.sh <challenge> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "rev_fuzz.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi

PACKER_OUT="${LOOT_DIR}/packer_id.out"
TRACE_SKIP="${LOOT_DIR}/trace_skip_reason.txt"
CHALLENGE_ABS="$(realpath "$CHALLENGE")"
FUZZ_DIR="${LOOT_DIR}/fuzz"
FUZZ_SUMMARY="${LOOT_DIR}/fuzz_summary.out"
CRASHES_DIR="${FUZZ_DIR}/crashes"

if [[ ! -f "$PACKER_OUT" ]]; then
    log_warn "rev_fuzz.sh: Prerequisites not met (missing packer_id.out). Run rev_triage.sh first."
    exit 2
fi

# 1. Check if binary is runnable (reusing checks from TASK-REV-001 and TASK-REV-003)
if grep -iqE "\[!] (PyInstaller|Java|.*NET Assembly)" "$PACKER_OUT"; then
    log_warn "rev_fuzz.sh: Binary flagged as non-native bytecode. Skipping fuzzing."
    exit 2
fi

if [[ -f "$TRACE_SKIP" ]]; then
    log_warn "rev_fuzz.sh: Binary isn't locally runnable (see trace_skip_reason.txt). Skipping fuzzing."
    exit 2
fi

# Configurable timeout (default 60s for triage)
FUZZ_TIMEOUT=${FUZZ_TIMEOUT:-60}

# Prepare seed corpus
SEED_DIR="${FUZZ_DIR}/seeds"
mkdir -p "$SEED_DIR" "$CRASHES_DIR"

if [[ -z "$(ls -A "$SEED_DIR" 2>/dev/null)" ]]; then
    echo "test" > "${SEED_DIR}/seed1.txt"
    echo "A" > "${SEED_DIR}/seed2.txt"
    echo "1234567890" > "${SEED_DIR}/seed3.txt"
    echo -e "\x00\xff\x00\xff" > "${SEED_DIR}/seed4.txt"
fi

log_info "rev_fuzz.sh: Commencing time-boxed fuzzing (${FUZZ_TIMEOUT}s)..."

# Detect fuzzer
HAS_AFL=0
HAS_HONGGFUZZ=0

if command -v afl-fuzz &> /dev/null; then
    HAS_AFL=1
    if command -v honggfuzz &> /dev/null; then
        log_info "rev_fuzz.sh: Both afl-fuzz and honggfuzz found; preferring afl-fuzz."
    fi
elif command -v honggfuzz &> /dev/null; then
    HAS_HONGGFUZZ=1
fi

CRASH_COUNT=0

if [[ $HAS_AFL -eq 1 ]]; then
    log_info "rev_fuzz.sh: Using afl-fuzz..."
    AFL_OUT="${FUZZ_DIR}/afl_out"
    mkdir -p "$AFL_OUT"
    
    AFL_FLAGS="-n"
    if command -v afl-qemu-trace &> /dev/null; then
        AFL_FLAGS="-Q"
    fi
    
    set +e
    export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
    export AFL_SKIP_CPUFREQ=1
    export AFL_NO_UI=1
    timeout "$FUZZ_TIMEOUT" afl-fuzz $AFL_FLAGS -i "$SEED_DIR" -o "$AFL_OUT" -- "$CHALLENGE_ABS" > /dev/null 2>&1
    set -e
    
    # AFL saves crashes in afl_out/default/crashes or afl_out/crashes depending on afl++ vs old afl
    if [[ -d "${AFL_OUT}/default/crashes" ]]; then
        find "${AFL_OUT}/default/crashes/" -type f -not -name "README.txt" -exec cp {} "$CRASHES_DIR/" \; 2>/dev/null || true
    elif [[ -d "${AFL_OUT}/crashes" ]]; then
        find "${AFL_OUT}/crashes/" -type f -not -name "README.txt" -exec cp {} "$CRASHES_DIR/" \; 2>/dev/null || true
    fi
    
    CRASH_COUNT=$(find "$CRASHES_DIR" -type f | wc -l)
    
    echo "=== TASK-REV-004: Fuzzing Summary (afl-fuzz) ===" > "$FUZZ_SUMMARY"
    echo "Duration: ${FUZZ_TIMEOUT}s" >> "$FUZZ_SUMMARY"
    echo "Unique Crashes Found: $CRASH_COUNT" >> "$FUZZ_SUMMARY"
    echo "Crashes saved to: $CRASHES_DIR" >> "$FUZZ_SUMMARY"
    
elif [[ $HAS_HONGGFUZZ -eq 1 ]]; then
    log_info "rev_fuzz.sh: Using honggfuzz..."
    
    set +e
    timeout "$FUZZ_TIMEOUT" honggfuzz -i "$SEED_DIR" -W "$CRASHES_DIR" --run_time "$FUZZ_TIMEOUT" -q -- "$CHALLENGE_ABS" > /dev/null 2>&1
    set -e
    
    CRASH_COUNT=$(find "$CRASHES_DIR" -type f | wc -l)
    
    echo "=== TASK-REV-004: Fuzzing Summary (honggfuzz) ===" > "$FUZZ_SUMMARY"
    echo "Duration: ${FUZZ_TIMEOUT}s" >> "$FUZZ_SUMMARY"
    echo "Unique Crashes Found: $CRASH_COUNT" >> "$FUZZ_SUMMARY"
    echo "Crashes saved to: $CRASHES_DIR" >> "$FUZZ_SUMMARY"
    
else
    log_warn "rev_fuzz.sh: No supported fuzzer (afl-fuzz/honggfuzz) found in PATH. Skipping."
    echo "No fuzzer found." > "$FUZZ_SUMMARY"
    exit 2
fi

if [[ $CRASH_COUNT -gt 0 ]]; then
    log_success "rev_fuzz.sh: Fuzzing complete. Found $CRASH_COUNT unique crashes! See $CRASHES_DIR"
else
    log_info "rev_fuzz.sh: Fuzzing complete. No crashes found."
fi

exit 0
