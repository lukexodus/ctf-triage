#!/usr/bin/env python3
"""
lib/zip_pseudo_check.py — ZIP pseudo-encryption detector & safe in-memory extractor.

Inspects a ZIP archive's Local File Headers (PK\x03\x04) and Central Directory
Headers (PK\x01\x02). If any entry has the general-purpose encryption bit
(0x0001) set while using Store (0) or Deflate (8) compression (i.e. not AES 99),
clears bit 0x0001 in an in-memory copy (NEVER modifying the source file),
validates member paths against Zip Slip, verifies CRC/decompression via zipfile,
and extracts the members safely into <dest_dir>.

Usage:
    python3 lib/zip_pseudo_check.py <zip_path> <dest_dir>

Exit codes (CONTRACT.md §2):
    0  pseudo-encryption detected, verified, and extracted cleanly
    1  I/O error or Zip Slip path-traversal detected
    2  not a pseudo-encrypted ZIP (not a ZIP, not flagged encrypted, or genuinely encrypted)
"""

import io
import os
import pathlib
import struct
import sys
import zipfile


def _is_safe_member_path(dest_dir: pathlib.Path, member_name: str) -> bool:
    if not member_name:
        return False
    if member_name.startswith("/") or member_name.startswith("\\"):
        return False
    parts = pathlib.PurePosixPath(member_name.replace("\\", "/")).parts
    if any(p in ("..", "") for p in parts):
        return False
    dest_resolved = dest_dir.resolve()
    target = (dest_resolved / pathlib.Path(*parts)).resolve()
    try:
        target.relative_to(dest_resolved)
    except ValueError:
        return False
    return True


def _clear_zip_encryption_bits(raw: bytes) -> tuple[bytes, int]:
    buf = bytearray(raw)
    cleared = 0

    # Local File Headers: PK\x03\x04, general purpose bit flag at +6 (2 bytes LE), method at +8
    pos = 0
    while True:
        pos = buf.find(b"PK\x03\x04", pos)
        if pos == -1 or pos + 10 > len(buf):
            break
        flags, method = struct.unpack_from("<HH", buf, pos + 6)
        if (flags & 0x0001) and method in (0, 8):
            struct.pack_into("<H", buf, pos + 6, flags & ~0x0001)
            cleared += 1
        pos += 4

    # Central Directory Headers: PK\x01\x02, general purpose bit flag at +8 (2 bytes LE), method at +10
    pos = 0
    while True:
        pos = buf.find(b"PK\x01\x02", pos)
        if pos == -1 or pos + 12 > len(buf):
            break
        flags, method = struct.unpack_from("<HH", buf, pos + 8)
        if (flags & 0x0001) and method in (0, 8):
            struct.pack_into("<H", buf, pos + 8, flags & ~0x0001)
            cleared += 1
        pos += 4

    return bytes(buf), cleared


def check_and_extract(zip_path: str, dest_dir: str) -> int:
    try:
        raw = pathlib.Path(zip_path).read_bytes()
    except OSError as exc:
        print(f"zip_pseudo_check: read error: {exc}", file=sys.stderr)
        return 1

    if not raw.startswith(b"PK\x03\x04") and b"PK\x05\x06" not in raw:
        return 2

    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as orig_zf:
            infos = orig_zf.infolist()
            has_candidate = any(
                (info.flag_bits & 0x0001) and info.compress_type in (0, 8)
                for info in infos
            )
    except zipfile.BadZipFile:
        return 2

    if not has_candidate:
        return 2

    patched, cleared = _clear_zip_encryption_bits(raw)
    if cleared == 0:
        return 2

    dest = pathlib.Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)

    try:
        with zipfile.ZipFile(io.BytesIO(patched)) as zf:
            members = zf.infolist()
            for info in members:
                if info.is_dir():
                    continue
                if not _is_safe_member_path(dest, info.filename):
                    print(
                        f"zip_pseudo_check: [BLOCKED] Zip Slip unsafe path: {info.filename}",
                        file=sys.stderr,
                    )
                    return 1
            # Verify CRC & decompression of all files before writing to disk
            extracted_files: list[tuple[pathlib.Path, bytes]] = []
            for info in members:
                if info.is_dir():
                    continue
                # Skip symlinks (Unix mode 0o120000 in external_attr >> 16)
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    print(
                        f"zip_pseudo_check: [BLOCKED] symlink entry skipped: {info.filename}",
                        file=sys.stderr,
                    )
                    return 1
                data = zf.read(info.filename)
                parts = pathlib.PurePosixPath(info.filename.replace("\\", "/")).parts
                out_path = dest.resolve() / pathlib.Path(*parts)
                extracted_files.append((out_path, data))
    except (zipfile.BadZipFile, RuntimeError, Exception):
        # Genuinely encrypted or corrupted stream
        return 2

    if not extracted_files:
        return 2

    try:
        for out_path, data in extracted_files:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(data)
    except OSError as exc:
        print(f"zip_pseudo_check: write error: {exc}", file=sys.stderr)
        return 1

    print(
        f"[!] ZIP pseudo-encryption detected: cleared fake encryption bit on {cleared} header(s) "
        f"in memory (original untouched); extracted {len(extracted_files)} file(s) to {dest}"
    )
    for out_path, _ in extracted_files:
        print(f"    -> {os.path.relpath(out_path, dest)}")
    return 0


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: zip_pseudo_check.py <zip_path> <dest_dir>", file=sys.stderr)
        return 1
    return check_and_extract(sys.argv[1], sys.argv[2])


if __name__ == "__main__":
    sys.exit(main())
