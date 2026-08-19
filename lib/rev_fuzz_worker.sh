#!/usr/bin/env bash
# lib/rev_fuzz_worker.sh — runner.sh job worker for TASK-REV-004
#
# Runs a single, already-selected fuzzer (afl-fuzz or honggfuzz) against a
# challenge binary, then performs that fuzzer's own crash-collection and
# summary-writing, as a self-contained unit dispatchable via lib/runner.sh.
# The choice of which fuzzer to use is made by the caller (rev_fuzz.sh) and
# passed in — this script does not itself detect fuzzer availability.
#
# Usage:
#   rev_fuzz_worker.sh afl       <challenge_abs> <seed_dir> <fuzz_dir> <crashes_dir> <fuzz_summary_path> <fuzz_timeout>
#   rev_fuzz_worker.sh honggfuzz <challenge_abs> <seed_dir> <fuzz_dir> <crashes_dir> <fuzz_summary_path> <fuzz_timeout>

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/logging.sh"

FUZZER="${1:?Usage: $0 <afl|honggfuzz> <challenge_abs> <seed_dir> <fuzz_dir> <crashes_dir> <fuzz_summary_path> <fuzz_timeout>}"
CHALLENGE_ABS="${2:?Usage: $0 <afl|honggfuzz> <challenge_abs> <seed_dir> <fuzz_dir> <crashes_dir> <fuzz_summary_path> <fuzz_timeout>}"
SEED_DIR="${3:?Usage: $0 <afl|honggfuzz> <challenge_abs> <seed_dir> <fuzz_dir> <crashes_dir> <fuzz_summary_path> <fuzz_timeout>}"
FUZZ_DIR="${4:?Usage: $0 <afl|honggfuzz> <challenge_abs> <seed_dir> <fuzz_dir> <crashes_dir> <fuzz_summary_path> <fuzz_timeout>}"
CRASHES_DIR="${5:?Usage: $0 <afl|honggfuzz> <challenge_abs> <seed_dir> <fuzz_dir> <crashes_dir> <fuzz_summary_path> <fuzz_timeout>}"
FUZZ_SUMMARY="${6:?Usage: $0 <afl|honggfuzz> <challenge_abs> <seed_dir> <fuzz_dir> <crashes_dir> <fuzz_summary_path> <fuzz_timeout>}"
FUZZ_TIMEOUT="${7:?Usage: $0 <afl|honggfuzz> <challenge_abs> <seed_dir> <fuzz_dir> <crashes_dir> <fuzz_summary_path> <fuzz_timeout>}"

CRASH_COUNT=0

case "$FUZZER" in
    afl)
        log_info "rev_fuzz_worker.sh: Using afl-fuzz..."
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
        ;;
    honggfuzz)
        log_info "rev_fuzz_worker.sh: Using honggfuzz..."

        set +e
        timeout "$FUZZ_TIMEOUT" honggfuzz -i "$SEED_DIR" -W "$CRASHES_DIR" --run_time "$FUZZ_TIMEOUT" -q -- "$CHALLENGE_ABS" > /dev/null 2>&1
        set -e

        CRASH_COUNT=$(find "$CRASHES_DIR" -type f | wc -l)

        echo "=== TASK-REV-004: Fuzzing Summary (honggfuzz) ===" > "$FUZZ_SUMMARY"
        echo "Duration: ${FUZZ_TIMEOUT}s" >> "$FUZZ_SUMMARY"
        echo "Unique Crashes Found: $CRASH_COUNT" >> "$FUZZ_SUMMARY"
        echo "Crashes saved to: $CRASHES_DIR" >> "$FUZZ_SUMMARY"
        ;;
    *)
        log_error "rev_fuzz_worker.sh: unknown fuzzer '${FUZZER}' (expected afl|honggfuzz)"
        exit 1
        ;;
esac

if [[ $CRASH_COUNT -gt 0 ]]; then
    log_success "rev_fuzz_worker.sh: Fuzzing complete. Found $CRASH_COUNT unique crashes! See $CRASHES_DIR"
else
    log_info "rev_fuzz_worker.sh: Fuzzing complete. No crashes found."
fi
