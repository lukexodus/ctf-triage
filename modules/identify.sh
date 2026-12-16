#!/usr/bin/env bash
# modules/identify.sh — TASK-CORE-002
#
# Fast universal triage — always the first module ctf.sh spawns.
# Runs: file, exiftool, binwalk (scan + entropy), md5/sha1/sha256 hashes.
# Completes in low single-digit seconds; does NOT extract.
#
# Usage (per CONTRACT.md §2):
#   identify.sh <challenge> <loot_dir> [flag_prefix]
#
# Outputs: $2/identify.out  (combined summary)
# Exit: 0 ok | 1 error | 2 skipped (input doesn't exist)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: identify.sh <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: identify.sh <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"
: "$FLAG_PREFIX"

mkdir -p "$LOOT_DIR"

# For host:port / URL inputs, skip file-based analysis
if [[ ! -e "$CHALLENGE" ]]; then
    if [[ "$CHALLENGE" =~ ^[A-Za-z0-9._-]+:[0-9]+$ ]] || [[ "$CHALLENGE" =~ ^https?:// ]]; then
        log_warn "identify.sh: ${CHALLENGE} is a host/URL — file analysis skipped (exit 2)"
        printf 'input_type : network target (%s)\n' "$CHALLENGE" > "${LOOT_DIR}/identify.out"
        exit 2
    fi
    log_error "identify.sh: file not found: ${CHALLENGE}"
    exit 1
fi

CHALLENGE="$(realpath -- "$CHALLENGE")"
LOOT_DIR="$(realpath -- "$LOOT_DIR")"

OUT="${LOOT_DIR}/identify.out"
: > "$OUT"   # truncate/create

sep() { printf '\n%s\n' "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"; }

{
printf 'identify.sh — TASK-CORE-002\n'
printf 'challenge  : %s\n' "$CHALLENGE"
printf 'timestamp  : %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
printf 'size       : %s bytes\n' "$(stat -c%s "$CHALLENGE" 2>/dev/null || stat -f%z "$CHALLENGE")"
sep

# ── file ──────────────────────────────────────────────────────────────
printf '\n[file]\n'
file -b "$CHALLENGE" 2>&1
file -bi "$CHALLENGE" 2>&1    # MIME type

# ── pcap / capinfos ───────────────────────────────────────────────────
sep
printf '\n[pcap]\n'
if command -v capinfos &>/dev/null; then
    CAP=$(capinfos -E "$CHALLENGE" 2>/dev/null || true)
    if [[ -n "$CAP" ]]; then
        echo "$CAP" | grep -v '^File name:'
        if echo "$CAP" | grep -iq "USB"; then
            printf '\n[!] USB Packet Capture Detected\n'
            printf '    -> Recommendation: Requires USB-specific HID reconstruction.\n'
        elif echo "$CAP" | grep -iq "Ethernet"; then
            printf '\n[*] Standard Ethernet Packet Capture Detected\n'
        fi
    else
        printf '(Not a packet capture file)\n'
    fi
else
    printf '(capinfos not installed)\n'
fi

# ── Hashes ────────────────────────────────────────────────────────────
sep
printf '\n[hashes]\n'
md5sum    "$CHALLENGE" 2>/dev/null | awk '{print "md5    : "$1}' || true
sha1sum   "$CHALLENGE" 2>/dev/null | awk '{print "sha1   : "$1}' || true
sha256sum "$CHALLENGE" 2>/dev/null | awk '{print "sha256 : "$1}' || true

# ── exiftool ──────────────────────────────────────────────────────────
sep
printf '\n[exiftool]\n'
if command -v exiftool &>/dev/null; then
    exiftool "$CHALLENGE" 2>&1 | grep -v '^ExifTool Version' || true
else
    printf '(exiftool not installed)\n'
fi

# ── binwalk scan + entropy ─────────────────────────────────────────────
sep
printf '\n[binwalk — signature scan]\n'
if command -v binwalk &>/dev/null; then
    # binwalk 3.x: default invocation IS the signature scan (no --signature flag)
    binwalk "$CHALLENGE" 2>&1 || true
    sep
    printf '\n[binwalk — entropy]\n'
    # binwalk 3.x (Rust): -E -l <json> writes <filename>.png to CWD;
    # binwalk 2.x (Python/Kali): -l is log-level int and lacks --log; use -E -J (save plot) or -E -N (text-only).
    BNAME="$(basename -- "$CHALLENGE")"
    ENTROPY_JSON="${LOOT_DIR}/binwalk_entropy.json"
    if binwalk --help 2>&1 | grep -q -- "--log"; then
        ( cd "${LOOT_DIR}" && binwalk -E -l "$ENTROPY_JSON" "$CHALLENGE" 2>&1 | grep -v '^Saving plot' ) || true
    else
        ( cd "${LOOT_DIR}" && { binwalk -E -J "$CHALLENGE" 2>&1 || binwalk -E -N "$CHALLENGE" 2>&1; } ) || true
    fi
    PNG_CANDIDATE="${LOOT_DIR}/${BNAME}.png"
    if [[ -f "$PNG_CANDIDATE" ]]; then
        mv -- "$PNG_CANDIDATE" "${LOOT_DIR}/binwalk_entropy.png" 2>/dev/null || true
        printf 'entropy plot saved → %s/binwalk_entropy.png\n' "$LOOT_DIR"
    fi
    # Textual entropy summary — flag high-entropy offsets from JSON log
    if [[ -f "$ENTROPY_JSON" ]]; then
        printf '\n[entropy summary — offsets with entropy > 7.0 flagged as HIGH]\n'
        python3 - "$ENTROPY_JSON" <<'PYEOF' 2>/dev/null || printf '  (entropy JSON parse skipped)\n'
import json, sys
try:
    with open(sys.argv[1], 'r', encoding='utf-8') as fh:
        data = json.load(fh)
    rows = data if isinstance(data, list) else data.get('results', [])
    found = []
    for r in rows:
        for block in r.get('Entropy', {}).get('blocks', []):
            if float(block.get('entropy', 0)) > 7.0:
                found.append((block.get('start', 0), float(block.get('entropy', 0))))
    if found:
        for off, ent in found:
            print(f'  !! HIGH ENTROPY  offset={off:#010x}  entropy={ent:.4f}')
    else:
        print('  (no regions above 7.0 entropy threshold)')
except Exception as e:
    print(f'  (entropy parse error: {e})')
PYEOF
    fi
else
    printf '(binwalk not installed)\n'
fi

sep
printf '\n[identify complete]\n'
} >> "$OUT" 2>&1

log_success "identify.sh → ${OUT}"
exit 0
