#!/usr/bin/env bash
# modules/rev.sh — TASK-REV-001..004 [STUB]
#
# Static triage, radare2 disasm, strace/ltrace trace, afl++ fuzzing
# Full implementation: TASK-REV-001..004
#
# Usage (per CONTRACT.md §2):
#   rev.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 error | 2 skipped

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

mkdir -p "$LOOT_DIR"

# ── TASK-REV-001: Static Triage ──────────────────────────────────────────
TRIAGE_EXIT=0
bash "${SCRIPT_DIR}/rev_triage.sh" "$CHALLENGE" "$LOOT_DIR" || TRIAGE_EXIT=$?

if [[ "$TRIAGE_EXIT" -ne 0 && "$TRIAGE_EXIT" -ne 2 ]]; then
    exit 1
fi

# ── TASK-REV-002: Headless Disassembly Dump ──────────────────────────────
DISASM_EXIT=0
bash "${SCRIPT_DIR}/rev_disasm.sh" "$CHALLENGE" "$LOOT_DIR" || DISASM_EXIT=$?

if [[ "$DISASM_EXIT" -ne 0 && "$DISASM_EXIT" -ne 2 ]]; then
    exit 1
fi

# ── TASK-REV-003: Dynamic Trace Wrapper ──────────────────────────────────
TRACE_EXIT=0
bash "${SCRIPT_DIR}/rev_trace.sh" "$CHALLENGE" "$LOOT_DIR" || TRACE_EXIT=$?

if [[ "$TRACE_EXIT" -ne 0 && "$TRACE_EXIT" -ne 2 ]]; then
    exit 1
fi

# ── TASK-REV-004: Fuzzing Lead-Generator ─────────────────────────────────
FUZZ_EXIT=0
bash "${SCRIPT_DIR}/rev_fuzz.sh" "$CHALLENGE" "$LOOT_DIR" || FUZZ_EXIT=$?

if [[ "$FUZZ_EXIT" -ne 0 && "$FUZZ_EXIT" -ne 2 ]]; then
    exit 1
fi

if [[ $TRIAGE_EXIT -eq 2 && $DISASM_EXIT -eq 2 && $TRACE_EXIT -eq 2 && $FUZZ_EXIT -eq 2 ]]; then
    exit 2
fi

log_success "rev.sh: Reverse engineering triage complete."
exit 0
