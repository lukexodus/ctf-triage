#!/usr/bin/env bash
# lib/rev_disasm_worker.sh — runner.sh job worker for TASK-REV-002
#
# Runs the full function-extraction, categorization, and annotated re-dump
# pipeline for headless radare2 disassembly, as a single self-contained unit
# dispatchable via lib/runner.sh. Prints the full disassembly report to
# stdout, which runner.sh captures into OUTFILE.
#
# Usage:
#   rev_disasm_worker.sh <challenge_abs>

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/logging.sh"

CHALLENGE_ABS="${1:?Usage: $0 <challenge_abs>}"

log_info "rev_disasm_worker.sh: Extracting functions with radare2 (TASK-REV-002)..."
FUNCS=$(r2 -qq -e scr.color=0 -c 'aaa; afl' "$CHALLENGE_ABS" 2>/dev/null | awk '{print $4}' || true)

if [[ -z "$FUNCS" ]]; then
    log_warn "rev_disasm_worker.sh: No functions found. Binary may be stripped or unreadable."
    echo "No functions could be identified."
    exit 0
fi

# Categorize functions
HIGH_PRIORITY=()
OTHER_FUNCS=()

for func in $FUNCS; do
    # Skip noisy standard library/linker stubs
    if [[ "$func" =~ ^imp\. || "$func" == "sym._init" || "$func" == "sym._fini" || "$func" == "entry0" || "$func" =~ \.deregister_ || "$func" =~ \.register_ ]]; then
        continue
    fi

    if echo "$func" | grep -iqE "main|flag|check|win"; then
        HIGH_PRIORITY+=("$func")
    else
        OTHER_FUNCS+=("$func")
    fi
done

echo "=== TASK-REV-002: Headless Disassembly Dump ==="
echo "Prioritized Functions: ${HIGH_PRIORITY[*]:-None}"
echo "------------------------------------------------"

R2_SCRIPT=$(mktemp)
echo "aaa" > "$R2_SCRIPT"

for f in "${HIGH_PRIORITY[@]}"; do
    printf "'?e >>> Function: %s\n" "$f" >> "$R2_SCRIPT"
    echo "pdf @ $f" >> "$R2_SCRIPT"
    echo "?e " >> "$R2_SCRIPT"
done

for f in "${OTHER_FUNCS[@]}"; do
    printf "'?e >>> Function: %s\n" "$f" >> "$R2_SCRIPT"
    echo "pdf @ $f" >> "$R2_SCRIPT"
    echo "?e " >> "$R2_SCRIPT"
done

log_info "rev_disasm_worker.sh: Dumping disassembly..."
r2 -qq -e scr.color=0 -i "$R2_SCRIPT" "$CHALLENGE_ABS" 2>/dev/null || true
rm -f "$R2_SCRIPT"

log_success "rev_disasm_worker.sh: Disassembly complete."
