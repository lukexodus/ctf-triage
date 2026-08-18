#!/usr/bin/env bash
# modules/rev.sh — TASK-REV-001..005
#
# Static triage, radare2 disasm, strace/ltrace trace, afl++ fuzzing,
# automated UPX unpacking.
# Full implementation: TASK-REV-001..005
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

# ── TASK-REV-005: Automated UPX Unpacking ────────────────────────────────
PACKER_OUT="${LOOT_DIR}/packer_id.out"
if [[ -f "$PACKER_OUT" ]] && grep -iqE "\[!] (Possible )?UPX Packed Binary Detected" "$PACKER_OUT"; then
    log_info "rev.sh: UPX packing detected. Attempting automated unpacking (TASK-REV-005)..."
    EXTRACT_DIR="${LOOT_DIR}/extracted"
    mkdir -p "$EXTRACT_DIR"
    BIN_NAME="$(basename "$CHALLENGE")"
    UNPACKED_BIN="${EXTRACT_DIR}/${BIN_NAME}.unpacked"
    
    UNPACK_OK=0
    if command -v upx &>/dev/null; then
        set +e
        upx -d -o "$UNPACKED_BIN" "$CHALLENGE" >/dev/null 2>&1
        UNPACK_EXIT=$?
        set -e
        
        if [[ $UNPACK_EXIT -eq 0 && -s "$UNPACKED_BIN" ]]; then
            FILE_VAL=$(file -b "$UNPACKED_BIN" 2>/dev/null || true)
            # Must be a valid executable format and not mention UPX
            if [[ "$FILE_VAL" =~ "ELF" || "$FILE_VAL" =~ "PE" || "$FILE_VAL" =~ "Mach-O" || "$FILE_VAL" =~ "executable" ]]; then
                if [[ ! "$FILE_VAL" =~ "UPX" ]]; then
                    UNPACK_OK=1
                fi
            fi
        fi
    fi
    
    if [[ $UNPACK_OK -eq 1 ]]; then
        log_success "rev.sh: UPX unpacking succeeded: ${UNPACKED_BIN}"
        # Re-route unpacked binary to downstream tasks
        CHALLENGE="$UNPACKED_BIN"
        
        # Re-run static triage (TASK-REV-001) against the unpacked copy
        log_info "rev.sh: Re-running static triage on unpacked binary..."
        TRIAGE_EXIT=0
        bash "${SCRIPT_DIR}/rev_triage.sh" "$CHALLENGE" "$LOOT_DIR" || TRIAGE_EXIT=$?
        if [[ "$TRIAGE_EXIT" -ne 0 && "$TRIAGE_EXIT" -ne 2 ]]; then
            exit 1
        fi
    else
        log_warn "rev.sh: UPX unpacking or validation failed. Continuing with packed binary."
    fi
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
