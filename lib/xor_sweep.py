#!/usr/bin/env python3
"""
lib/xor_sweep.py — TASK-CRYPTO-004 single-byte XOR sweep.

Tests single-byte XOR keys (0x01..0xff) against:
  1. Raw input bytes
  2. Base64-decoded bytes (when input looks like valid base64)
  3. Hex-decoded bytes (when input looks like valid hex)

Ranks candidates using printability + English frequency + structured credential/flag heuristics.
"""

import base64
import os
import re
import sys
from typing import Optional

# Import score_text from classical_cipher
sys.path.append(os.path.dirname(__file__))
try:
    from classical_cipher import score_text
except ImportError:
    print("Error: classical_cipher.py not found.")
    sys.exit(1)


def _score_candidate(decrypted: bytes, flag_prefix: Optional[str] = None) -> tuple[float, str]:
    if not decrypted:
        return -10.0, ""
    printable_bytes = sum(1 for b in decrypted if (0x20 <= b <= 0x7E) or b in (9, 10, 13))
    print_ratio = printable_bytes / len(decrypted)
    if print_ratio < 0.80:
        return -5.0 + print_ratio, ""

    text = decrypted.decode("ascii", errors="ignore")
    # Base English monogram/bigram score
    score = score_text(text)

    # Strong reward for 100% printable ASCII and sensible word/credential/flag characters
    score += print_ratio * 2.0
    common_chars = sum(
        1 for c in text if c.isalnum() or c in " _-:{}/.!@#\n\t"
    )
    weird_punct = sum(
        1 for c in text if not (c.isalnum() or c in " _-:{}/.!@#\n\t'\",;?()")
    )
    score += (common_chars / max(len(text), 1)) * 2.5
    score -= (weird_punct / max(len(text), 1)) * 4.0

    # Bonus for flag prefix or structured credential/flag shapes
    if flag_prefix and flag_prefix.lower() in text.lower():
        score += 10.0
    if re.search(r"[A-Za-z0-9_]{3,}:[A-Za-z0-9_!@#$%^&*.-]{4,}", text):
        score += 1.5
    if re.search(r"[A-Za-z0-9_]+\{[A-Za-z0-9_\-!@.:]{3,}\}", text):
        score += 4.0

    return score, text


def _build_representations(data: bytes) -> list[tuple[str, bytes]]:
    reps: list[tuple[str, bytes]] = [("raw", data)]
    try:
        stripped = data.decode("ascii").strip()
        compact = re.sub(r"\s+", "", stripped)
    except UnicodeDecodeError:
        return reps

    # Hex-decoded representation
    if len(compact) >= 8 and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
        try:
            hex_bytes = bytes.fromhex(compact)
            if len(hex_bytes) >= 4 and hex_bytes != data:
                reps.append(("hex", hex_bytes))
        except ValueError:
            pass

    # Base64-decoded representation
    if len(compact) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        padded = compact + ("=" * ((4 - len(compact) % 4) % 4))
        try:
            b64_bytes = base64.b64decode(padded, validate=False)
            if len(b64_bytes) >= 4 and b64_bytes != data:
                reps.append(("base64", b64_bytes))
        except Exception:
            pass

    return reps


def xor_sweep(data: bytes, top_n: int = 5, flag_prefix: Optional[str] = None) -> list[tuple[float, str, str]]:
    results: list[tuple[float, str, str]] = []
    # Cap scanned slice for speed
    sample = data[:65536]
    for rep_name, payload in _build_representations(sample):
        for key in range(1, 256):
            decrypted = bytes(b ^ key for b in payload)
            score, dec_text = _score_candidate(decrypted, flag_prefix=flag_prefix)
            if dec_text:
                desc = f"Single-byte XOR [{rep_name}] (Key: {hex(key)})"
                results.append((score, desc, dec_text))

    results.sort(key=lambda x: x[0], reverse=True)
    # Deduplicate identical plaintext outputs
    deduped: list[tuple[float, str, str]] = []
    seen: set[str] = set()
    for item in results:
        if item[2] not in seen:
            seen.add(item[2])
            deduped.append(item)
        if len(deduped) >= top_n:
            break
    return deduped


def main() -> int:
    if len(sys.argv) < 3:
        return 1

    input_file = sys.argv[1]
    output_file = sys.argv[2]
    flag_prefix = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None

    if not os.path.exists(input_file):
        return 1

    with open(input_file, "rb") as f:
        data = f.read()

    results = xor_sweep(data, top_n=5, flag_prefix=flag_prefix)

    with open(output_file, "w", encoding="utf-8") as out:
        out.write("=== TASK-CRYPTO-004: Single-byte XOR Sweep (raw + base64 + hex) ===\n")
        out.write("Scores combine printability, English frequencies, and flag/credential structure.\n\n")
        if not results:
            out.write("(No high-printability single-byte XOR candidates found.)\n")
        for score, desc, ptext in results:
            out.write(f"Score: {score:.3f} | {desc}\n")
            out.write(f"{ptext[:1000]}\n\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
