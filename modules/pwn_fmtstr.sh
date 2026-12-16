#!/usr/bin/env bash
# modules/pwn_fmtstr.sh — TASK-PWN-005
#
# Format-string vulnerability static heuristic.
# Scans ELF binary disassembly for dangerous patterns:
#   - printf/fprintf/sprintf/snprintf called with non-literal format strings
#   - Dangerous functions: gets, scanf with %s, strcpy, strcat
# Produces a risk report to guide manual exploitation.
#
# Usage (per CONTRACT.md §2):
#   pwn_fmtstr.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok (findings reported) | 1 error | 2 skipped (not ELF / tools missing)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"
: "$FLAG_PREFIX"

mkdir -p "$LOOT_DIR"

if [[ ! -f "$CHALLENGE" ]]; then
    log_info "pwn_fmtstr.sh: Input is not a file (exit 2)"
    exit 2
fi

# ── ELF check ─────────────────────────────────────────────────────────────
FILE_TYPE=$(file -b "$CHALLENGE" 2>/dev/null || true)
if [[ ! "$FILE_TYPE" =~ ELF ]]; then
    log_info "pwn_fmtstr.sh: Not an ELF binary (exit 2)"
    exit 2
fi

OUT="${LOOT_DIR}/fmtstr_heuristic.out"
{
    echo "=== TASK-PWN-005: Format String Vulnerability Heuristic ==="
    echo "Binary    : $(basename "$CHALLENGE")"
    echo "File type : $FILE_TYPE"
    echo "Timestamp : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "---"
    echo ""
} > "$OUT"

RISK_COUNT=0

# ── Pass 1: strings scan for format specifiers ───────────────────────────
log_info "pwn_fmtstr.sh: Pass 1 — strings analysis"

# Look for format specifiers in string literals that suggest printf-family usage
FMT_STRINGS=$(strings -n 4 "$CHALLENGE" 2>/dev/null | grep -E '%[0-9]*[nxpsd]|%[0-9]*\$[nxpsd]' || true)
if [[ -n "$FMT_STRINGS" ]]; then
    echo "[*] Format specifiers found in binary strings:" >> "$OUT"
    echo "$FMT_STRINGS" | head -20 | sed 's/^/    /' >> "$OUT"
    echo "" >> "$OUT"
    
    # %n is the critical one — it enables arbitrary writes
    if echo "$FMT_STRINGS" | grep -q '%.*n'; then
        echo "  [!] %n specifier detected — potential arbitrary write target" >> "$OUT"
        RISK_COUNT=$((RISK_COUNT + 1))
    fi
fi

# ── Pass 2: dangerous function detection via nm/objdump ──────────────────
log_info "pwn_fmtstr.sh: Pass 2 — dangerous function imports"

DANGEROUS_FUNCS="gets|scanf|strcpy|strcat|sprintf|vsprintf|printf|fprintf|snprintf"
IMPORTS=""

if command -v nm &>/dev/null; then
    IMPORTS=$(nm -D "$CHALLENGE" 2>/dev/null | grep -iE "U.*(${DANGEROUS_FUNCS})" || true)
elif command -v objdump &>/dev/null; then
    IMPORTS=$(objdump -T "$CHALLENGE" 2>/dev/null | grep -iE "${DANGEROUS_FUNCS}" || true)
elif command -v readelf &>/dev/null; then
    IMPORTS=$(readelf --dyn-syms "$CHALLENGE" 2>/dev/null | grep -iE "${DANGEROUS_FUNCS}" || true)
fi

if [[ -n "$IMPORTS" ]]; then
    echo "[*] Dangerous function imports detected:" >> "$OUT"
    echo "$IMPORTS" | sed 's/^/    /' >> "$OUT"
    echo "" >> "$OUT"
    
    # Score each function
    if echo "$IMPORTS" | grep -qiE "(^|[^a-zA-Z0-9_])gets($|@|[[:space:]])"; then
        echo "  [!!] gets() — CRITICAL: unbounded stdin read, guaranteed buffer overflow" >> "$OUT"
        RISK_COUNT=$((RISK_COUNT + 2))
    fi
    if echo "$IMPORTS" | grep -iE "(^|[^a-zA-Z0-9_])printf($|@|[[:space:]])" | grep -vqE "snprintf|fprintf"; then
        echo "  [!] printf() — potential format string if user input reaches format arg" >> "$OUT"
        RISK_COUNT=$((RISK_COUNT + 1))
    fi
    if echo "$IMPORTS" | grep -qi "strcpy"; then
        echo "  [!] strcpy() — no bounds checking, potential buffer overflow" >> "$OUT"
        RISK_COUNT=$((RISK_COUNT + 1))
    fi
    if echo "$IMPORTS" | grep -qi "scanf"; then
        echo "  [!] scanf() — check for %s without width limit" >> "$OUT"
        RISK_COUNT=$((RISK_COUNT + 1))
    fi
    echo "" >> "$OUT"
else
    echo "[*] No dangerous function imports detected (binary may be statically linked)" >> "$OUT"
    echo "" >> "$OUT"
fi

# ── Pass 3: radare2 disassembly analysis (if available) ───────────────────
if command -v r2 &>/dev/null; then
    log_info "pwn_fmtstr.sh: Pass 3 — radare2 cross-reference analysis"
    
    # Find xrefs to printf-family functions and check if format arg is a register
    R2_OUT=$(timeout 60 r2 -qq -c '
aaa
echo === printf xrefs ===
axt @@ sym.imp.printf 2>/dev/null
echo === sprintf xrefs ===
axt @@ sym.imp.sprintf 2>/dev/null
echo === fprintf xrefs ===
axt @@ sym.imp.fprintf 2>/dev/null
echo === gets xrefs ===
axt @@ sym.imp.gets 2>/dev/null
echo === scanf xrefs ===
axt @@ sym.imp.scanf 2>/dev/null
echo === strcpy xrefs ===
axt @@ sym.imp.strcpy 2>/dev/null
' "$CHALLENGE" 2>/dev/null || true)
    
    if [[ -n "$R2_OUT" ]]; then
        echo "[*] Cross-reference analysis (radare2):" >> "$OUT"
        
        # Count call sites per function
        for func in printf sprintf fprintf gets scanf strcpy; do
            calls=$(echo "$R2_OUT" | sed -n "/=== ${func} xrefs ===/,/=== .* xrefs ===/p" | grep -cE "CALL|call" 2>/dev/null || echo 0)
            if [[ "$calls" -gt 0 ]]; then
                echo "  ${func}(): ${calls} call site(s)" >> "$OUT"
            fi
        done
        
        # Dump detailed xref info
        echo "" >> "$OUT"
        echo "Detailed cross-references:" >> "$OUT"
        echo "$R2_OUT" | grep -v '^$' | head -50 | sed 's/^/    /' >> "$OUT"
        echo "" >> "$OUT"
    fi
else
    echo "[*] radare2 not available — skipping cross-reference analysis" >> "$OUT"
    echo "    Install: apt install radare2 / pacman -S radare2" >> "$OUT"
    echo "" >> "$OUT"
fi

# ── Pass 4: checksec summary ─────────────────────────────────────────────
if command -v checksec &>/dev/null; then
    log_info "pwn_fmtstr.sh: Pass 4 — checksec mitigation check"
    echo "[*] Binary mitigations (checksec):" >> "$OUT"
    if checksec --help 2>&1 | grep -q -- "--file"; then
        CHECKSEC_OUT=$(checksec --file="$CHALLENGE" 2>&1 || true)
    else
        CHECKSEC_OUT=$(checksec file "$CHALLENGE" 2>&1 || true)
    fi
    printf '%s\n' "$CHECKSEC_OUT" | sed 's/^/    /' >> "$OUT"
    echo "" >> "$OUT"
    
    # Check for specific mitigations relevant to fmtstr
    if echo "$CHECKSEC_OUT" | grep -qiE "No RELRO|Partial RELRO"; then
        echo "  [!] GOT is writable — format string %n can overwrite GOT entries" >> "$OUT"
        RISK_COUNT=$((RISK_COUNT + 1))
    fi
    if echo "$CHECKSEC_OUT" | grep -qi "No PIE"; then
        echo "  [!] No PIE — addresses are deterministic (simplifies exploitation)" >> "$OUT"
        RISK_COUNT=$((RISK_COUNT + 1))
    fi
    if echo "$CHECKSEC_OUT" | grep -qi "No canary"; then
        echo "  [!] No stack canary — buffer overflows don't need canary leak" >> "$OUT"
        RISK_COUNT=$((RISK_COUNT + 1))
    fi
fi

# ── Risk summary ──────────────────────────────────────────────────────────
echo "" >> "$OUT"
echo "════════════════════════════════════════════════════════" >> "$OUT"
echo "Risk Score: ${RISK_COUNT}" >> "$OUT"
if [[ $RISK_COUNT -ge 3 ]]; then
    echo "Assessment: HIGH — likely exploitable via format string or buffer overflow" >> "$OUT"
elif [[ $RISK_COUNT -ge 1 ]]; then
    echo "Assessment: MEDIUM — potential vulnerability, manual analysis recommended" >> "$OUT"
else
    echo "Assessment: LOW — no obvious format string or buffer overflow indicators" >> "$OUT"
fi
echo "════════════════════════════════════════════════════════" >> "$OUT"

log_success "pwn_fmtstr.sh: Heuristic analysis complete (risk=${RISK_COUNT}). See ${OUT}"
exit 0
