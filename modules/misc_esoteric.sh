#!/usr/bin/env bash
# TASK-MISC-003 — Esoteric-format checklist
# Objective: QR/barcode decode via zbarimg, plus bounded Brainfuck detection/execution
# across the challenge file and extracted archive members.

set -euo pipefail

CHALLENGE="${1:-}"
LOOT="${2:-}"

if [[ -z "$CHALLENGE" || -z "$LOOT" ]]; then
    echo "Usage: $0 <challenge_path> <loot_dir>"
    exit 1
fi

if [[ ! -f "$CHALLENGE" ]]; then
    # Not a local file, so we skip
    exit 2
fi

mkdir -p "$LOOT"
OUT_ZBAR="$LOOT/zbarimg.out"
OUT_ESO="$LOOT/esolang_check.out"

# Collect top-level file plus up to 25 extracted archive members (e.g. QR/BF inside ZIP/RAR)
TARGETS=("$CHALLENGE")
if [[ -d "${LOOT}/extracted" ]]; then
    while IFS= read -r -d '' f; do
        TARGETS+=("$f")
        [[ ${#TARGETS[@]} -ge 26 ]] && break
    done < <(find "${LOOT}/extracted" -type f -print0 2>/dev/null | sort -z)
fi

# 1. zbarimg (images across challenge + extracted members)
IMAGE_TARGETS=()
for t in "${TARGETS[@]}"; do
    if file -b "$t" 2>/dev/null | grep -qiE "image|bitmap"; then
        IMAGE_TARGETS+=("$t")
    fi
done

if [[ ${#IMAGE_TARGETS[@]} -gt 0 ]]; then
    echo "=== ZBARIMG ===" > "$OUT_ZBAR"
    if command -v zbarimg &>/dev/null; then
        for img in "${IMAGE_TARGETS[@]}"; do
            zout=$(zbarimg -q "$img" 2>&1 || true)
            if [[ -n "$zout" ]]; then
                printf '[%s]\n%s\n' "$(basename "$img")" "$zout" >> "$OUT_ZBAR"
            fi
        done
    else
        echo "[!] zbarimg not installed." >> "$OUT_ZBAR"
    fi
fi

# 2. Esolang heuristic + bounded Brainfuck execution
{
    echo "=== ESOLANG HEURISTICS ==="
    echo "[*] Checks ASCII candidates <= 64 KiB across target and extracted members."
} > "$OUT_ESO"

python3 - "$OUT_ESO" "${TARGETS[@]}" <<'PYEOF'
import pathlib, sys

out_path = pathlib.Path(sys.argv[1])
targets = [pathlib.Path(p) for p in sys.argv[2:]]
bf_ops = set("+-<>[].,")

def run_bf(code: str, max_steps: int = 200_000, tape_len: int = 30_000) -> tuple[str, bool]:
    prog = [c for c in code if c in bf_ops]
    if len(prog) < 20:
        return "", False
    # Precompute matching brackets
    stack: list[int] = []
    jmp: dict[int, int] = {}
    for i, op in enumerate(prog):
        if op == "[":
            stack.append(i)
        elif op == "]":
            if not stack:
                return "", False
            j = stack.pop()
            jmp[i] = j
            jmp[j] = i
    if stack:
        return "", False

    tape = bytearray(tape_len)
    ptr = 0
    pc = 0
    steps = 0
    out_bytes = bytearray()
    n = len(prog)
    while pc < n and steps < max_steps:
        op = prog[pc]
        if op == "+":
            tape[ptr] = (tape[ptr] + 1) & 0xFF
        elif op == "-":
            tape[ptr] = (tape[ptr] - 1) & 0xFF
        elif op == ">":
            ptr = (ptr + 1) % tape_len
        elif op == "<":
            ptr = (ptr - 1) % tape_len
        elif op == ".":
            out_bytes.append(tape[ptr])
            if len(out_bytes) >= 8192:
                break
        elif op == ",":
            tape[ptr] = 0  # non-interactive EOF=0
        elif op == "[" and tape[ptr] == 0:
            pc = jmp[pc]
        elif op == "]" and tape[ptr] != 0:
            pc = jmp[pc]
        pc += 1
        steps += 1
    truncated = steps >= max_steps
    text = out_bytes.decode("utf-8", errors="replace")
    return text, truncated

lines: list[str] = []
found_any = False
for p in targets:
    if not p.is_file():
        continue
    try:
        sz = p.stat().st_size
    except OSError:
        continue
    if sz < 20 or sz > 65536:
        continue
    raw = p.read_bytes()
    if b"\x00" in raw:
        continue
    try:
        txt = raw.decode("ascii")
    except UnicodeDecodeError:
        continue
    non_ws = [c for c in txt if not c.isspace()]
    if not non_ws:
        continue
    if all(c in bf_ops for c in non_ws):
        found_any = True
        decoded, trunc = run_bf(txt)
        lines.append(f"[!] High confidence Brainfuck detected in {p.name} ({len(non_ws)} ops)")
        if decoded:
            suffix = " [step-cap reached]" if trunc else ""
            lines.append(f"    Decoded output{suffix}: {decoded}")
        else:
            lines.append("    (No output produced or unbalanced brackets within step budget)")

if not found_any:
    lines.append("[-] Did not match strict Brainfuck character class.")

with open(out_path, "a", encoding="utf-8") as fh:
    fh.write("\n".join(lines) + "\n")
PYEOF

exit 0
