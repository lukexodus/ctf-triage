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

log_info "rev_disasm.sh: Dispatching disassembly worker to runner.sh (TASK-REV-002)..."
WORKER="${SCRIPT_DIR}/../lib/rev_disasm_worker.sh"
JOBS=$(mktemp)
trap 'rm -f "$JOBS"' EXIT

cat <<EOF > "$JOBS"
120	must	${R2_OUT}	bash "$(printf '%q' "$WORKER")" "$(printf '%q' "$CHALLENGE_ABS")"
EOF

DISASM_EXIT=0
bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS" || DISASM_EXIT=$?

if [[ "$DISASM_EXIT" -eq 0 ]]; then
    log_success "rev_disasm.sh: Disassembly complete. Output: ${R2_OUT}"
else
    log_warn "rev_disasm.sh: Disassembly worker reported a non-zero batch result (exit ${DISASM_EXIT}); see ${R2_OUT} for whatever was captured."
fi

exit 0
