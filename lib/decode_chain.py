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
import time
from typing import Callable, Optional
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

def _decode_ascii_strict(data: bytes) -> Optional[str]:
    try:
        return data.decode("ascii")
    except UnicodeDecodeError:
        return None


def _try_base64(data: bytes) -> Optional[bytes]:
    raw = _decode_ascii_strict(data)
    if raw is None:
        return None
    text = re.sub(r"\s+", "", raw)
    if len(text) < 8 or len(text) % 4 == 1:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/=]+", text):
        return None
    rem = len(text) % 4
    if rem:
        text += "=" * (4 - rem)
    try:
        result = base64.b64decode(text, validate=True)
        return result if result != data else None
    except Exception:
        return None


def _try_base64_url(data: bytes) -> Optional[bytes]:
    raw = _decode_ascii_strict(data)
    if raw is None:
        return None
    text = re.sub(r"\s+", "", raw)
    if len(text) < 8 or len(text) % 4 == 1:
        return None
    if ("-" not in text and "_" not in text) or not re.fullmatch(r"[A-Za-z0-9\-_=]+", text):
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
    raw = _decode_ascii_strict(data)
    if raw is None:
        return None
    text = re.sub(r"\s+", "", raw).upper()
    if len(text) < 8:
        return None
    if not re.fullmatch(r"[A-Z2-7=]+", text):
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
    raw = _decode_ascii_strict(data)
    if raw is None:
        return None
    text = re.sub(r"\s+", "", raw).lower()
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
    text = _decode_ascii_strict(data)
    if text is None or "%" not in text:
        return None
    if not re.search(r"%[0-9a-fA-F]{2}", text):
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
    raw = _decode_ascii_strict(data)
    if raw is None:
        return None
    text = re.sub(r"\s+", "", raw)
    if not text or len(text) < 5:
        return None
    # Avoid decoding plain alphanumeric identifiers/domains/UUIDs as base85
    if not (text.startswith("<~") and text.endswith("~>")):
        if re.fullmatch(r"[A-Za-z0-9._:/-]+", text):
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
    if len(data) > 512:
        return None
    try:
        s = data.decode("ascii").strip().replace("\n", "").replace(" ", "").encode('ascii')
    except Exception:
        return None

    if len(s) < 8 or len(s) > 512 or not all(c in B58_ALPHABET for c in s):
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
    if len(res) < 4:
        return None
    return bytes(res)

_ROT_TABLES: list[dict[int, int]] = [
    str.maketrans(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "abcdefghijklmnopqrstuvwxyz"[i:] + "abcdefghijklmnopqrstuvwxyz"[:i]
        + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[i:] + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[:i],
    )
    for i in range(1, 26)
]


def _try_rot(data: bytes, flag_prefix: Optional[str] = None) -> Optional[bytes]:
    if len(data) > 65536:
        return None
    text = _decode_ascii_strict(data)
    if text is None:
        return None

    prefix_lc = flag_prefix.lower() if flag_prefix else None
    words = (" the ", " and ", " of ", " to ", " in ", " you ", " that ", " flag ")
    for table in _ROT_TABLES:
        rtext = text.translate(table)
        rtext_lc = rtext.lower()
        if prefix_lc and prefix_lc in rtext_lc:
            return rtext.encode("ascii")
        if sum(1 for w in words if w in rtext_lc) >= 2:
            return rtext.encode("ascii")

    return None

def _try_escaped_hex(data: bytes) -> Optional[bytes]:
    if len(data) > 65536:
        return None
    text = _decode_ascii_strict(data)
    if text is None:
        return None
    s = text.strip()
    if re.fullmatch(r"(?:\\x[0-9a-fA-F]{2}){4,}", s):
        raw = bytes.fromhex(s.replace("\\x", ""))
        return raw if _is_text_like(raw, 0.85) else None
    if re.fullmatch(r"(?:\\[0-9a-fA-F]{2}){6,}", s):
        raw = bytes.fromhex(s.replace("\\", ""))
        return raw if _is_text_like(raw, 0.85) else None
    return None


def _try_octal_ascii(data: bytes) -> Optional[bytes]:
    if len(data) > 65536:
        return None
    text = _decode_ascii_strict(data)
    if text is None:
        return None
    s = text.strip()
    if not s:
        return None
    if re.fullmatch(r"(?:\\[0-3][0-7]{2}){4,}", s):
        vals = [int(tok, 8) for tok in s.split("\\")[1:]]
    elif re.fullmatch(r"[0-3][0-7]{2}(?:[\s,]+[0-3][0-7]{2}){5,}", s):
        vals = [int(tok, 8) for tok in re.split(r"[\s,]+", s) if tok]
    else:
        return None
    if not all((32 <= v <= 126) or v in (9, 10, 13) for v in vals):
        return None
    return bytes(vals)


def _try_binary_ascii(data: bytes) -> Optional[bytes]:
    if len(data) > 65536:
        return None
    text = _decode_ascii_strict(data)
    if text is None:
        return None
    s = text.strip()
    if not s or not re.fullmatch(r"[01\s]+", s):
        return None
    tokens = s.split()
    if len(tokens) >= 4 and all(len(t) == 8 for t in tokens):
        vals = [int(t, 2) for t in tokens]
    else:
        bits = "".join(tokens)
        if len(bits) < 32 or len(bits) % 8 != 0:
            return None
        vals = [int(bits[i : i + 8], 2) for i in range(0, len(bits), 8)]
    out = bytes(vals)
    return out if _is_text_like(out, 0.85) else None


def _try_decimal_ascii(data: bytes) -> Optional[bytes]:
    if len(data) > 65536:
        return None
    text = _decode_ascii_strict(data)
    if text is None:
        return None
    s = text.strip()
    if not re.fullmatch(r"\d{1,3}(?:[\s,]+\d{1,3}){5,}", s):
        return None
    vals = [int(tok) for tok in re.split(r"[\s,]+", s) if tok]
    if not all((32 <= v <= 126) or v in (9, 10, 13) for v in vals):
        return None
    out = bytes(vals)
    return out if _is_text_like(out, 0.85) else None


DECODERS: list[tuple[str, Callable[[bytes], Optional[bytes]]]] = [
    ("gzip",         _try_gzip),
    ("zlib",         _try_zlib),
    ("escaped_hex",  _try_escaped_hex),
    ("octal_ascii",  _try_octal_ascii),
    ("binary_ascii", _try_binary_ascii),
    ("decimal_ascii",_try_decimal_ascii),
    ("base85",       _try_base85),
    ("base64",       _try_base64),
    ("base64url",    _try_base64_url),
    ("base58",       _try_base58),
    ("base32",       _try_base32),
    ("hex",          _try_hex),
    ("url",          _try_url),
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
    _chain: Optional[list[str]] = None,
    deadline: Optional[float] = None,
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
    if deadline is not None and time.monotonic() >= deadline:
        return data, _chain

    candidates: list[tuple[str, Optional[bytes]]] = []
    for name, fn in DECODERS:
        if deadline is not None and time.monotonic() >= deadline:
            break
        try:
            candidates.append((name, fn(data)))
        except Exception:
            continue
    if deadline is None or time.monotonic() < deadline:
        try:
            candidates.append(("rot", _try_rot(data, flag_prefix)))
        except Exception:
            pass

    for name, result in candidates:
        if deadline is not None and time.monotonic() >= deadline:
            break
        if result is None or result == data or len(result) == 0:
            continue

        # Recursively try to decode the result further — even if the
        # intermediate result is binary (e.g. base64 → gzip bytes).
        deeper, deeper_chain = decode_chain(
            result, max_depth, min_printable, flag_prefix, _depth + 1, _chain + [name], deadline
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
    parser.add_argument(
        "--time-budget", type=float, default=0.0, metavar="SEC",
        help="Optional soft time budget in seconds for --extract token scanning (0 = unlimited)",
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
    deadline = (time.monotonic() + args.time_budget) if args.time_budget > 0 else None

    # Try the whole file first
    decoded, chain = decode_chain(
        data,
        max_depth=args.max_depth,
        min_printable=args.min_printable,
        flag_prefix=args.flag_prefix,
        deadline=deadline,
    )
    results = []

    if chain:
        results.append((decoded, chain))

    # If --extract is used, try individual long tokens (prefiltered and capped for speed)
    if args.extract:
        raw_tokens = set(re.findall(rb'\S{16,65536}', data))
        # Strip surrounding quotes/punctuation that commonly wrap encoded tokens in logs/code
        cleaned_tokens: set[bytes] = set()
        for tok in raw_tokens:
            t = tok.strip(b"\"'`,;()[]{}<>")
            if len(t) < 16 or len(t) > 65536:
                continue
            if t == data.strip():
                continue
            # Skip obvious file paths, timestamps, IPs, URLs without %XX
            if t.startswith(b"/") or (b"/" in t and b"=" not in t and b"+" not in t):
                continue
            if re.fullmatch(rb"[0-9.:-]+", t):
                continue
            cleaned_tokens.add(t)

        def _token_priority(t: bytes) -> tuple[int, int]:
            # Prioritize high-signal encodings: base64 padding, %XX URL, pure hex, long blobs
            if t.endswith(b"=") and re.fullmatch(rb"[A-Za-z0-9+/=_-]+", t):
                return (0, -len(t))
            if b"%" in t:
                return (1, -len(t))
            if len(t) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", t):
                return (2, -len(t))
            if re.fullmatch(rb"[A-Za-z0-9+/=_-]+", t):
                return (3, -len(t))
            return (4, -len(t))

        prioritized = sorted(cleaned_tokens, key=_token_priority)[:500]
        for token in prioritized:
            if deadline is not None and time.monotonic() >= deadline:
                break
            tok_dec, tok_chain = decode_chain(
                token,
                max_depth=args.max_depth,
                min_printable=args.min_printable,
                flag_prefix=args.flag_prefix,
                deadline=deadline,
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
