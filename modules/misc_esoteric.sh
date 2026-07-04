#!/usr/bin/env bash
# TASK-MISC-003 — Esoteric-format checklist
# Objective: QR/barcode decode via zbarimg, plus lightweight heuristic flag for esolang source.

if [[ -z "$1" || -z "$2" ]]; then
    echo "Usage: $0 <challenge_path> <loot_dir>"
    exit 1
fi

CHALLENGE="$1"
LOOT="$2"

if [[ ! -f "$CHALLENGE" ]]; then
    # Not a local file, so we skip
    exit 2
fi

OUT_ZBAR="$LOOT/zbarimg.out"
OUT_ESO="$LOOT/esolang_check.out"

# 1. zbarimg
if file "$CHALLENGE" | grep -iE "image|bitmap" >/dev/null 2>&1; then
    echo "=== ZBARIMG ===" > "$OUT_ZBAR"
    if command -v zbarimg &>/dev/null; then
        zbarimg -q "$CHALLENGE" >> "$OUT_ZBAR" 2>&1
    else
        echo "[!] zbarimg not installed." >> "$OUT_ZBAR"
    fi
fi

# 2. Esolang heuristic
echo "=== ESOLANG HEURISTICS ===" > "$OUT_ESO"
echo "[*] Note: These are character-set-based guesses, not confirmed language identifications." >> "$OUT_ESO"

if [[ -s "$CHALLENGE" ]]; then
    # Brainfuck check: purely + - < > [ ] . , and whitespace
    if ! grep -q '[^+<>,.\[\][:space:]-]' "$CHALLENGE"; then
        echo "[!] High confidence Brainfuck detected (only valid BF characters found)." >> "$OUT_ESO"
    else
        echo "[-] Did not match strict Brainfuck character class." >> "$OUT_ESO"
    fi
fi

exit 0
