#!/usr/bin/env bash
# TASK-MISC-001 — Kitchen-sink pass
# Objective: Run file/strings plus decode_chain.py's full encoding sweep against the raw input as a generic fallback.
# Inputs: $1 (challenge file), $2 (loot dir)
# Outputs: $2/kitchen_sink.out, $2/strings.out

if [[ -z "$1" || -z "$2" ]]; then
    echo "Usage: $0 <challenge_path> <loot_dir>"
    exit 1
fi

CHALLENGE="$1"
LOOT="$2"

if [[ ! -f "$CHALLENGE" ]]; then
    echo "[!] Not a file: $CHALLENGE"
    exit 1
fi

echo "[*] Running generic fallback pass (kitchen-sink) on $(basename "$CHALLENGE")"

OUT_FILE="$LOOT/kitchen_sink.out"
STRINGS_FILE="$LOOT/strings.out"

echo "=== FILE INFO ===" > "$OUT_FILE"
file "$CHALLENGE" >> "$OUT_FILE" 2>&1
echo "" >> "$OUT_FILE"

echo "=== DECODE CHAIN (Whole file & tokens) ===" >> "$OUT_FILE"
DECODER="$(dirname "$0")/../lib/decode_chain.py"
if [[ -f "$DECODER" ]]; then
    python3 "$DECODER" --extract "$CHALLENGE" >> "$OUT_FILE" 2>&1
else
    echo "[!] decode_chain.py not found at $DECODER" >> "$OUT_FILE"
fi
echo "" >> "$OUT_FILE"

echo "=== STRINGS ===" > "$STRINGS_FILE"
strings -n 8 "$CHALLENGE" >> "$STRINGS_FILE" 2>&1

exit 0
