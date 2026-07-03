#!/usr/bin/env python3
"""
lib/decode_chain.py — TASK-CORE-005 / TASK-CRYPTO-001 shared decoder

Recursively tries reversible encodings (base64, base32, hex, URL-encoding,
gzip, zlib) until the content stops decoding further or max-depth is hit.
Stdlib-only — no external packages needed (CONTRACT.md §8).

Note: rot13 is intentionally NOT in the auto-chain. It has no structural
marker (it is always applicable to any printable ASCII text), which causes
cycles and false positives. Rot13 belongs in TASK-CRYPTO-001/classical_cipher.py
where it can be tried under explicit human direction.

Usage:
    python3 decode_chain.py [--max-depth N] [--min-printable F] [--extract] [FILE]
    python3 decode_chain.py --help

Output
------
    stdout : deepest decoded text content (if any decoding was applied)
    stderr : chain applied, e.g.  "decode_chain: base64 -> base64"

Exit codes
----------
    0  at least one decode layer applied; result on stdout
    1  no decoding possible / no applicable encoding detected (input unchanged)
    2  read error
"""

import sys
import argparse
import base64
import binascii
import gzip
import re
from typing import Optional
import zlib
from urllib.parse import unquote_to_bytes

# ── Tunables ─────────────────────────────────────────────────────────────
DEFAULT_MIN_PRINTABLE: float = 0.75   # >= this fraction of bytes must be printable
DEFAULT_MAX_DEPTH: int = 5            # maximum recursion depth


# ── Helper: text-likeness test ────────────────────────────────────────────
def _is_text_like(data: bytes, threshold: float = DEFAULT_MIN_PRINTABLE) -> bool:
    """True if >= threshold fraction of bytes are printable ASCII or whitespace."""
    if not data:
        return False
    printable = sum(1 for b in data if (0x20 <= b <= 0x7E) or b in (9, 10, 13))
    return printable / len(data) >= threshold


# ── Individual decoders ───────────────────────────────────────────────────
# Each returns decoded bytes on success, None if not applicable.

def _try_base64(data: bytes) -> Optional[bytes]:
    text = data.decode("ascii", errors="ignore").strip().replace("\n", "").replace(" ", "")
    if not text:
        return None
    # Reject if > 5 % of chars are outside the base64 alphabet
    noise = len(re.sub(r"[A-Za-z0-9+/=]", "", text))
    if noise / max(len(text), 1) > 0.05:
        return None
    # Ensure padding
    rem = len(text) % 4
    if rem:
        text += "=" * (4 - rem)
    try:
        result = base64.b64decode(text)
        return result if result != data else None
    except Exception:
        return None


def _try_base64_url(data: bytes) -> Optional[bytes]:
    text = data.decode("ascii", errors="ignore").strip().replace("\n", "").replace(" ", "")
    if not text:
        return None
    noise = len(re.sub(r"[A-Za-z0-9\-_=]", "", text))
    if noise / max(len(text), 1) > 0.05:
        return None
    rem = len(text) % 4
    if rem:
        text += "=" * (4 - rem)
    try:
        result = base64.urlsafe_b64decode(text)
        return result if result != data else None
    except Exception:
        return None


def _try_base32(data: bytes) -> Optional[bytes]:
    text = data.decode("ascii", errors="ignore").strip().upper().replace("\n", "").replace(" ", "")
    if not text:
        return None
    noise = len(re.sub(r"[A-Z2-7=]", "", text))
    if noise / max(len(text), 1) > 0.05:
        return None
    rem = len(text) % 8
    if rem:
        text += "=" * (8 - rem)
    try:
        result = base64.b32decode(text)
        return result if result != data else None
    except Exception:
        return None


def _try_hex(data: bytes) -> Optional[bytes]:
    text = data.decode("ascii", errors="ignore").strip().lower().replace("\n", "").replace(" ", "")
    if len(text) < 4 or len(text) % 2 != 0:
        return None
    if not re.fullmatch(r"[0-9a-f]+", text):
        return None
    try:
        result = bytes.fromhex(text)
        return result if result != data else None
    except Exception:
        return None


def _try_url(data: bytes) -> Optional[bytes]:
    text = data.decode("ascii", errors="ignore")
    if "%" not in text:
        return None
    try:
        result = unquote_to_bytes(text)
        return result if result != data else None
    except Exception:
        return None


def _try_gzip(data: bytes) -> Optional[bytes]:
    if not data.startswith(b"\x1f\x8b"):
        return None
    try:
        return gzip.decompress(data)
    except Exception:
        return None


def _try_zlib(data: bytes) -> Optional[bytes]:
    # Common zlib headers: 0x78 0x01, 0x78 0x9c, 0x78 0xda
    if len(data) < 2 or data[0] != 0x78 or data[1] not in (0x01, 0x9C, 0xDA):
        return None
    try:
        return zlib.decompress(data)
    except Exception:
        return None


# Decoder order: binary formats first so they don't get misidentified as text.
# rot13 is intentionally absent — see module docstring.
DECODERS = [
    ("gzip",       _try_gzip),
    ("zlib",       _try_zlib),
    ("base64",     _try_base64),
    ("base64url",  _try_base64_url),
    ("base32",     _try_base32),
    ("hex",        _try_hex),
    ("url",        _try_url),
]

# Binary-output decoders that may produce non-text intermediate results
# (the recursive call on their output uses the same text-likeness gate)
_BINARY_DECODERS = {"gzip", "zlib"}


# ── Core recursive chain ──────────────────────────────────────────────────
def decode_chain(
    data: bytes,
    max_depth: int = DEFAULT_MAX_DEPTH,
    min_printable: float = DEFAULT_MIN_PRINTABLE,
    _depth: int = 0,
    _chain: Optional[list] = None,
) -> tuple:
    """
    Recursively apply decoders until no further decoding is possible.

    Returns:
        (best_bytes, chain_applied)
        If no decoding was applied, chain_applied is empty and best_bytes == data.
    """
    if _chain is None:
        _chain = []
    if _depth >= max_depth:
        return data, _chain

    for name, fn in DECODERS:
        try:
            result = fn(data)  # type: ignore[operator]
        except Exception:
            continue

        if result is None or result == data or len(result) == 0:
            continue

        # Text-likeness gate: binary decoders are exempt at this level;
        # they must produce text-like output after the next recursion step.
        if name not in _BINARY_DECODERS and not _is_text_like(result, min_printable):
            continue

        # Recursively try to decode the result further
        deeper, deeper_chain = decode_chain(
            result, max_depth, min_printable, _depth + 1, _chain + [name]
        )
        return deeper, deeper_chain

    # Nothing decoded at this depth
    return data, _chain


# ── CLI entry point ───────────────────────────────────────────────────────
def main() -> int:
    parser = argparse.ArgumentParser(
        prog="decode_chain.py",
        description=(
            "Recursive encoding-chain detector/decoder.\n"
            "Tries base64, base32, hex, URL, rot13, gzip, zlib — recursively.\n"
            "Used by flaghunt.sh and TASK-CRYPTO-001 (CONTRACT.md §5)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "file", nargs="?", default=None,
        help="Input file path (default: read from stdin)",
    )
    parser.add_argument(
        "--max-depth", type=int, default=DEFAULT_MAX_DEPTH, metavar="N",
        help=f"Max decode recursion depth (default: {DEFAULT_MAX_DEPTH})",
    )
    parser.add_argument(
        "--min-printable", type=float, default=DEFAULT_MIN_PRINTABLE, metavar="F",
        help=f"Min printable-ASCII fraction to accept a decode (default: {DEFAULT_MIN_PRINTABLE})",
    )
    parser.add_argument(
        "--extract", action="store_true",
        help="Also attempt to decode individual long tokens (words) inside the input",
    )
    args = parser.parse_args()

    # ── Read input ────────────────────────────────────────────────────
    try:
        if args.file:
            with open(args.file, "rb") as fh:
                data = fh.read()
        else:
            data = sys.stdin.buffer.read()
    except (FileNotFoundError, PermissionError) as exc:
        print(f"decode_chain.py: {exc}", file=sys.stderr)
        return 2

    if not data:
        return 1  # empty input — nothing to do

    # ── Run the chain ─────────────────────────────────────────────────
    # Try the whole file first
    decoded, chain = decode_chain(data, args.max_depth, args.min_printable)
    results = []
    
    if chain:
        results.append((decoded, chain))
    
    # If --extract is used, try individual long tokens
    if args.extract:
        for token in set(re.findall(rb'\S{16,}', data)):
            # Skip if it's the exact same as the whole file
            if token == data:
                continue
            tok_dec, tok_chain = decode_chain(token, args.max_depth, args.min_printable)
            if tok_chain:
                results.append((tok_dec, tok_chain))

    if not results:
        # No decoding applied to anything
        return 1

    # Emit chains to stderr and outputs to stdout
    for dec, ch in results:
        print(f"decode_chain: {' -> '.join(ch)}", file=sys.stderr)
        try:
            sys.stdout.buffer.write(dec)
            if dec and not dec.endswith(b"\n"):
                sys.stdout.buffer.write(b"\n")
            sys.stdout.buffer.flush()
        except BrokenPipeError:
            pass

    return 0


if __name__ == "__main__":
    sys.exit(main())
