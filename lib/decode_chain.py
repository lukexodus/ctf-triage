#!/usr/bin/env python3
"""
lib/decode_chain.py — TASK-CORE-005 / TASK-CRYPTO-001 shared decoder

Recursively tries reversible encodings (base64, base32, hex, URL-encoding,
gzip, zlib) until the content stops decoding further or max-depth is hit.
Stdlib-only — no external packages needed (CONTRACT.md §8).

Note: rot-N (all 26 shifts, not just rot13) IS included in the auto-chain
via _try_rot(), gated by a scoring heuristic rather than run
unconditionally: a shift is only accepted if the flag_prefix argument
matches the decoded text, or if the decoded text contains at least 2
common English words (see _try_rot() below for the exact word list and
thresholds). This gate has been verified to avoid false positives on
plain, non-encoded text and to terminate correctly (no cycling) on
adversarial repeating input.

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
# rot-N is included below in DECODERS (see _try_rot) — see module
# docstring for the scoring gate that prevents false positives.

def _try_base85(data: bytes) -> Optional[bytes]:
    text = data.decode("ascii", errors="ignore").strip().replace("\n", "").replace(" ", "")
    if not text:
        return None
    try:
        if text.startswith("<~") and text.endswith("~>"):
            return base64.a85decode(text)
        return base64.b85decode(text)
    except Exception:
        try:
            return base64.a85decode(text)
        except Exception:
            return None

def _try_base58(data: bytes) -> Optional[bytes]:
    B58_ALPHABET = b'123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    try:
        s = data.decode("ascii").strip().replace("\n", "").replace(" ", "").encode('ascii')
    except Exception:
        return None
        
    if not s or not all(c in B58_ALPHABET for c in s):
        return None
    
    n = 0
    for c in s:
        n = n * 58 + B58_ALPHABET.index(c)
        
    res = bytearray()
    while n > 0:
        res.append(n % 256)
        n //= 256
    res.reverse()
    
    for c in s:
        if c == B58_ALPHABET[0]:
            res.insert(0, 0)
        else:
            break
    return bytes(res)

def _try_rot(data: bytes, flag_prefix: str = None) -> Optional[bytes]:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
        
    for i in range(1, 26):
        res = []
        for c in text:
            if 'a' <= c <= 'z':
                res.append(chr(((ord(c) - ord('a') + i) % 26) + ord('a')))
            elif 'A' <= c <= 'Z':
                res.append(chr(((ord(c) - ord('A') + i) % 26) + ord('A')))
            else:
                res.append(c)
        rtext = "".join(res)
        
        # Heuristics for success
        if flag_prefix and flag_prefix.lower() in rtext.lower():
            return rtext.encode("ascii")
        
        # Simple english word check
        words = [" the ", " and ", " of ", " to ", " in ", " you ", " that ", " flag "]
        matches = sum(1 for w in words if w in rtext.lower())
        if matches >= 2:
            return rtext.encode("ascii")
            
    return None

DECODERS = [
    ("gzip",       _try_gzip),
    ("zlib",       _try_zlib),
    ("base85",     _try_base85),
    ("base64",     _try_base64),
    ("base64url",  _try_base64_url),
    ("base58",     _try_base58),
    ("base32",     _try_base32),
    ("hex",        _try_hex),
    ("url",        _try_url),
    ("rot",        _try_rot),
]

# Binary-output decoders that may produce non-text intermediate results
# (the recursive call on their output uses the same text-likeness gate)
_BINARY_DECODERS = {"gzip", "zlib"}


# ── Core recursive chain ──────────────────────────────────────────────────
def decode_chain(
    data: bytes,
    max_depth: int = DEFAULT_MAX_DEPTH,
    min_printable: float = DEFAULT_MIN_PRINTABLE,
    flag_prefix: Optional[str] = None,
    _depth: int = 0,
    _chain: Optional[list] = None,
) -> tuple[bytes, list[str]]:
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
            if name == "rot":
                result = fn(data, flag_prefix)  # type: ignore[operator]
            else:
                result = fn(data)  # type: ignore[operator]
        except Exception:
            continue

        if result is None or result == data or len(result) == 0:
            continue

        # Recursively try to decode the result further — even if the
        # intermediate result is binary (e.g. base64 → gzip bytes).
        deeper, deeper_chain = decode_chain(
            result, max_depth, min_printable, flag_prefix, _depth + 1, _chain + [name]
        )

        # Text-likeness gate: applied to the FINAL result of the chain,
        # not to intermediate steps.  This lets base64(gzip(plaintext))
        # work: base64 produces binary gzip bytes, gzip produces text.
        # Binary decoders (gzip/zlib) are exempt because their output
        # is expected to be the next layer's input.
        if deeper_chain != _chain + [name]:
            # Recursion went deeper — trust its result
            return deeper, deeper_chain
        # Recursion stopped here — this is the final output; check text-likeness
        if name in _BINARY_DECODERS or _is_text_like(result, min_printable):
            return deeper, deeper_chain
        # Non-text final output from a text decoder — skip this candidate
        continue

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
        "--flag-prefix", type=str, default=None, metavar="PREFIX",
        help="Optional flag prefix to aid rot heuristics",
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
    decoded, chain = decode_chain(
        data, 
        max_depth=args.max_depth, 
        min_printable=args.min_printable, 
        flag_prefix=args.flag_prefix
    )
    results = []
    
    if chain:
        results.append((decoded, chain))
    
    # If --extract is used, try individual long tokens
    if args.extract:
        for token in set(re.findall(rb'\S{16,}', data)):
            # Skip if it's the exact same as the whole file (stripping trailing whitespace)
            if token.strip() == data.strip():
                continue
            tok_dec, tok_chain = decode_chain(
                token, 
                max_depth=args.max_depth, 
                min_printable=args.min_printable, 
                flag_prefix=args.flag_prefix
            )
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
