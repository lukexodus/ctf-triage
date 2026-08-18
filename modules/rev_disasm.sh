#!/usr/bin/env bash
# modules/rev_disasm.sh — TASK-REV-002
#
# Headless disassembly dump pass.
#
# Usage:
#   rev_disasm.sh <challenge> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "rev_disasm.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi

PACKER_OUT="${LOOT_DIR}/packer_id.out"
R2_OUT="${LOOT_DIR}/r2_analysis.out"
CHALLENGE_ABS="$(realpath "$CHALLENGE")"

if [[ ! -f "$PACKER_OUT" ]]; then
    log_warn "rev_disasm.sh: Prerequisites not met (missing packer_id.out). Run rev_triage.sh first."
    exit 2
fi

# Check if packed or non-native
if grep -iqE "\[!] (UPX|PyInstaller|Java|.*NET Assembly)" "$PACKER_OUT"; then
    log_warn "rev_disasm.sh: Binary flagged as packed/bytecode. Skipping headless disassembly."
    exit 2
fi

if ! command -v r2 &> /dev/null; then
    log_warn "rev_disasm.sh: radare2 not found in PATH. Cannot run disassembly dump."
    exit 2
fi

log_info "rev_disasm.sh: Extracting functions with radare2 (TASK-REV-002)..."
FUNCS=$(r2 -qq -c 'aaa; afl' "$CHALLENGE_ABS" 2>/dev/null | awk '{print $4}' || true)

if [[ -z "$FUNCS" ]]; then
    log_warn "rev_disasm.sh: No functions found. Binary may be stripped or unreadable."
    echo "No functions could be identified." > "$R2_OUT"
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

echo "=== TASK-REV-002: Headless Disassembly Dump ===" > "$R2_OUT"
echo "Prioritized Functions: ${HIGH_PRIORITY[*]:-None}" >> "$R2_OUT"
echo "------------------------------------------------" >> "$R2_OUT"

R2_SCRIPT=$(mktemp)
echo "aaa" > "$R2_SCRIPT"

for f in "${HIGH_PRIORITY[@]}"; do
    echo "!echo \">>> Function: $f\"" >> "$R2_SCRIPT"
    echo "pdf @ $f" >> "$R2_SCRIPT"
    echo "!echo \"\"" >> "$R2_SCRIPT"
done

for f in "${OTHER_FUNCS[@]}"; do
    echo "!echo \">>> Function: $f\"" >> "$R2_SCRIPT"
    echo "pdf @ $f" >> "$R2_SCRIPT"
    echo "!echo \"\"" >> "$R2_SCRIPT"
done

log_info "rev_disasm.sh: Dumping disassembly to ${R2_OUT}..."
r2 -qq -i "$R2_SCRIPT" "$CHALLENGE_ABS" >> "$R2_OUT" 2>/dev/null || true
rm -f "$R2_SCRIPT"

log_success "rev_disasm.sh: Disassembly complete. Output: ${R2_OUT}"
exit 0
