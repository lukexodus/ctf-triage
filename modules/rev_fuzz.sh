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

if [[ $HAS_AFL -eq 0 && $HAS_HONGGFUZZ -eq 0 ]]; then
    log_warn "rev_fuzz.sh: No supported fuzzer (afl-fuzz/honggfuzz) found in PATH. Skipping."
    echo "No fuzzer found." > "$FUZZ_SUMMARY"
    exit 2
fi

FUZZER_ARG="afl"
[[ $HAS_HONGGFUZZ -eq 1 ]] && FUZZER_ARG="honggfuzz"

WORKER="${SCRIPT_DIR}/../lib/rev_fuzz_worker.sh"
JOBS=$(mktemp)
trap 'rm -f "$JOBS"' EXIT

JOB_TIMEOUT=$((FUZZ_TIMEOUT + 15))
cat <<EOF > "$JOBS"
${JOB_TIMEOUT}	must	${FUZZ_SUMMARY}	bash "$(printf '%q' "$WORKER")" "$(printf '%q' "$FUZZER_ARG")" "$(printf '%q' "$CHALLENGE_ABS")" "$(printf '%q' "$SEED_DIR")" "$(printf '%q' "$FUZZ_DIR")" "$(printf '%q' "$CRASHES_DIR")" "$(printf '%q' "$FUZZ_SUMMARY")" "$(printf '%q' "$FUZZ_TIMEOUT")"
EOF

bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS" || true

# Idempotent re-derivation of the crash count and success/info log line, so this
# runs correctly whether the runner.sh call above did fresh work or hit a
# resume sentinel and skipped the fuzzer invocation entirely — CRASHES_DIR
# persists across runs either way (it's a loot-directory path, not a
# runner.sh temp-workspace path), so re-reading it here is always safe.
CRASH_COUNT=$(find "$CRASHES_DIR" -type f 2>/dev/null | wc -l)

if [[ $CRASH_COUNT -gt 0 ]]; then
    log_success "rev_fuzz.sh: Fuzzing complete. Found $CRASH_COUNT unique crashes! See $CRASHES_DIR"
else
    log_info "rev_fuzz.sh: Fuzzing complete. No crashes found."
fi

exit 0
