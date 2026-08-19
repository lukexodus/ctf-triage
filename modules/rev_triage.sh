#!/usr/bin/env bash
# modules/rev_triage.sh — TASK-REV-001
#
# Static triage pass for reverse engineering challenges.
#
# Usage:
#   rev_triage.sh <challenge> <loot_dir>

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "rev_triage.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi

mkdir -p "$LOOT_DIR"
CHALLENGE_ABS="$(realpath "$CHALLENGE")"

CHECKSEC_OUT="${LOOT_DIR}/checksec.out"
STRINGS_OUT="${LOOT_DIR}/strings.out"
PACKER_OUT="${LOOT_DIR}/packer_id.out"

log_info "rev_triage.sh: Running static triage (TASK-REV-001)..."

# Dispatch strings and checksec as an independent, parallelizable batch.
WORKER="${SCRIPT_DIR}/../lib/rev_triage_worker.sh"
JOBS=$(mktemp)
trap 'rm -f "$JOBS"' EXIT

cat <<EOF > "$JOBS"
30	must	${STRINGS_OUT}	bash "$(printf '%q' "$WORKER")" strings "$(printf '%q' "$CHALLENGE_ABS")"
30	should	${CHECKSEC_OUT}	bash "$(printf '%q' "$WORKER")" checksec "$(printf '%q' "$CHALLENGE_ABS")"
EOF

log_info "rev_triage.sh: dispatching strings+checksec batch to runner.sh"
bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS" || true

# 3. file & packer/language identification (unchanged — orchestration logic
#    native to this module, depends on $STRINGS_OUT already existing, not a
#    sub-tool invocation in its own right)
log_info "rev_triage.sh: Identifying file type and packers..."
FILE_OUT=$(file "$CHALLENGE_ABS")
echo "=== File Output ===" > "$PACKER_OUT"
echo "$FILE_OUT" >> "$PACKER_OUT"
echo "" >> "$PACKER_OUT"
echo "=== Packer / Language ID ===" >> "$PACKER_OUT"

# .NET / Java detection
if echo "$FILE_OUT" | grep -iq "Mono/.Net assembly"; then
    echo "[!] .NET Assembly Detected" >> "$PACKER_OUT"
    echo "    -> Recommendation: Open with ILSpy (Linux/Windows) or dnSpy (Windows) rather than a standard x86 decompiler." >> "$PACKER_OUT"
elif echo "$FILE_OUT" | grep -iq "compiled Java class data"; then
    echo "[!] Java Class Bytecode Detected" >> "$PACKER_OUT"
    echo "    -> Recommendation: Decompile with JD-GUI, CFR, or Procyon rather than a standard x86 decompiler." >> "$PACKER_OUT"
elif echo "$FILE_OUT" | grep -iq "Zip archive data" && unzip -l "$CHALLENGE_ABS" 2>/dev/null | grep -iq "\.class"; then
    echo "[!] Java Archive (JAR) Detected" >> "$PACKER_OUT"
    echo "    -> Recommendation: Decompile with JD-GUI, CFR, or Procyon." >> "$PACKER_OUT"
fi

# PyInstaller detection
if grep -iqE "MEIPASS|pyi-windows-manifest-filename|PyInstaller" "$STRINGS_OUT"; then
    echo "[!] PyInstaller / Python Frozen Binary Detected" >> "$PACKER_OUT"
    echo "    -> Recommendation: Extract with 'pyinstxtractor' (python3 pyinstxtractor.py <binary>), then decompile the resulting .pyc files using 'uncompyle6' or 'decompyle3'." >> "$PACKER_OUT"
fi

# UPX detection
if command -v upx &> /dev/null && upx -t "$CHALLENGE_ABS" &> /dev/null; then
    echo "[!] UPX Packed Binary Detected" >> "$PACKER_OUT"
    echo "    -> Recommendation: Unpack using 'upx -d -o unpacked_bin <binary>'" >> "$PACKER_OUT"
elif grep -iq "UPX!" "$STRINGS_OUT"; then
    # Fallback UPX detection if upx tool is missing or fails -t
    echo "[!] Possible UPX Packed Binary Detected (found UPX strings)" >> "$PACKER_OUT"
    echo "    -> Recommendation: Try unpacking using 'upx -d -o unpacked_bin <binary>' or manually unpack if headers are corrupted." >> "$PACKER_OUT"
fi

if [[ $(wc -l < "$PACKER_OUT") -le 4 ]]; then
    echo "No specific packers, .NET, Java, or PyInstaller environments identified." >> "$PACKER_OUT"
fi

log_success "rev_triage.sh: Static triage complete. Output in ${LOOT_DIR}/"
exit 0
