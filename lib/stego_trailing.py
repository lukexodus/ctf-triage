#!/usr/bin/env python3
"""
lib/stego_trailing.py — TASK-STEGO-004
Parses binwalk.out from TASK-FORENSICS-001 and extracts trailing data
or gaps between embedded files from the original challenge file.
"""

import sys
import os
import re
import string

def parse_binwalk_out(binwalk_out_path):
    if not os.path.exists(binwalk_out_path):
        return []
    
    with open(binwalk_out_path, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()
        
    raw_lines = content.splitlines()
    # If reading identify.out, slice strictly to the [binwalk — signature scan] section
    if "[binwalk — signature scan]" in content:
        section_lines = []
        in_sec = False
        for line in raw_lines:
            if "[binwalk — signature scan]" in line:
                in_sec = True
                continue
            if in_sec and (line.startswith("━━━") or line.startswith("[binwalk — entropy]")):
                break
            if in_sec:
                section_lines.append(line)
        raw_lines = section_lines

    entries = []
    current_entry = None
    in_table = False

    for line in raw_lines:
        if "---" in line:
            in_table = True
            continue
        if not in_table:
            continue
        if line.startswith("━━━") or line.startswith("["):
            break

        # Match start of a row: DECIMAL   HEXADECIMAL   DESCRIPTION
        m = re.match(r'^\s*(\d+)\s+(0x[0-9a-fA-F]+)\s+(.*)', line)
        if m:
            if current_entry:
                entries.append(current_entry)
            current_entry = {
                "offset": int(m.group(1)),
                "hex": m.group(2),
                "description": m.group(3).strip()
            }
        else:
            # Continuation of description
            if current_entry and line.strip() and not line.startswith("Analyzed") and "---" not in line:
                current_entry["description"] += " " + line.strip()
                
    if current_entry:
        entries.append(current_entry)
        
    return entries

def extract_printable_strings(data, min_len=4):
    printable = set(string.printable.encode('ascii'))
    current = bytearray()
    strings = []
    for b in data:
        if b in printable:
            current.append(b)
        else:
            if len(current) >= min_len:
                strings.append(current.decode('ascii', errors='ignore'))
            current = bytearray()
    if len(current) >= min_len:
        strings.append(current.decode('ascii', errors='ignore'))
    return strings

def hex_dump(data, limit=256):
    dump_lines = []
    for i in range(0, min(len(data), limit), 16):
        chunk = data[i:i+16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        dump_lines.append(f"{i:08x}  {hex_part:<47}  |{ascii_part}|")
    if len(data) > limit:
        dump_lines.append(f"... ({len(data) - limit} bytes truncated) ...")
    return "\n".join(dump_lines)


def _find_eof_offset(challenge_path, start_offset, description, file_size):
    """Find the actual end-of-file offset for known image/archive formats
    by scanning for format-specific EOF markers.
    
    Returns the byte offset just past the EOF marker, or None if format
    is unknown or marker not found.
    """
    desc_lower = description.lower()
    
    try:
        with open(challenge_path, 'rb') as f:
            # PNG: ends with IEND chunk (00 00 00 00 49 45 4E 44 AE 42 60 82)
            if 'png image' in desc_lower or 'png,' in desc_lower:
                # IEND marker: the 4-byte CRC after IEND type = total 12 bytes
                # Search for the IEND chunk type bytes
                f.seek(start_offset)
                data = f.read(min(file_size - start_offset, 50 * 1024 * 1024))  # cap at 50MB
                iend_marker = b'IEND\xae\x42\x60\x82'
                pos = data.find(iend_marker)
                if pos != -1:
                    # IEND chunk: 4 bytes length + 4 bytes "IEND" + 4 bytes CRC
                    # The marker we found is "IEND" + CRC (8 bytes), but there are
                    # 4 length bytes before "IEND". The end of the PNG is after the CRC.
                    return start_offset + pos + len(iend_marker)
            
            # JPEG: ends with FFD9
            if 'jpeg' in desc_lower or 'jfif' in desc_lower or 'exif' in desc_lower:
                f.seek(start_offset)
                data = f.read(min(file_size - start_offset, 50 * 1024 * 1024))
                # Find the LAST FFD9 (JPEG can have embedded thumbnails with their own FFD9)
                pos = data.rfind(b'\xff\xd9')
                if pos != -1:
                    return start_offset + pos + 2
            
            # GIF: ends with 0x3B (trailer byte)
            if 'gif image' in desc_lower or 'gif,' in desc_lower:
                f.seek(start_offset)
                data = f.read(min(file_size - start_offset, 50 * 1024 * 1024))
                pos = data.rfind(b'\x3b')
                if pos != -1:
                    return start_offset + pos + 1
            
            # ZIP: ends after End of Central Directory record
            if 'zip archive' in desc_lower:
                f.seek(start_offset)
                data = f.read(min(file_size - start_offset, 50 * 1024 * 1024))
                # EOCD signature: PK\x05\x06
                eocd_sig = b'\x50\x4b\x05\x06'
                pos = data.rfind(eocd_sig)
                if pos != -1:
                    # EOCD is at least 22 bytes; comment length is at offset 20-21
                    if pos + 22 <= len(data):
                        comment_len = int.from_bytes(data[pos+20:pos+22], 'little')
                        return start_offset + pos + 22 + comment_len
    except (IOError, OSError):
        pass
    
    return None

def main():
    if len(sys.argv) < 4:
        print("Usage: stego_trailing.py <challenge_file> <binwalk_out> <output_file> [flag_format]")
        sys.exit(1)
        
    challenge_path = sys.argv[1]
    binwalk_out_path = sys.argv[2]
    output_path = sys.argv[3]
    raw_prefix = sys.argv[4] if len(sys.argv) > 4 else ""
    if raw_prefix:
        # Per CONTRACT.md §2, $3 is a literal prefix (e.g. "H4G{"), not a regex
        flag_pattern = re.compile(re.escape(raw_prefix) + r'[^\s\x00-\x1f]*', re.IGNORECASE)
    else:
        flag_pattern = re.compile(r'flag\{.*?\}', re.IGNORECASE)
    
    if not os.path.exists(challenge_path):
        print(f"Error: Challenge file {challenge_path} not found.")
        sys.exit(2)
        
    file_size = os.path.getsize(challenge_path)
    entries = parse_binwalk_out(binwalk_out_path)
    
    # Write to trailing_data.out
    with open(output_path, 'w', encoding='utf-8') as outf:
        outf.write("=== TASK-STEGO-004: Appended/Trailing Data Interpretation ===\n")
        outf.write(f"Challenge File: {os.path.basename(challenge_path)}\n")
        outf.write(f"Total File Size: {file_size} bytes\n\n")
        
        if not entries:
            outf.write("No recognized signatures found in binwalk.out to establish format boundaries.\n")
            # If no signatures but file exists, the whole file is technically "trailing" / raw.
            # We can still run strings on it just in case.
            outf.write("Performing fallback strings search on the entire file:\n")
            with open(challenge_path, 'rb') as f:
                whole_file_data = f.read()
            strings = extract_printable_strings(whole_file_data, min_len=6)
            for s in strings[:30]:
                outf.write(f"  {s.strip()}\n")
            return
            
        outf.write("Detected Signatures and Boundaries:\n")
        for e in entries:
            outf.write(f"  Offset {e['offset']} (Hex: {e['hex']}): {e['description']}\n")
        outf.write("\n")
        
        # Analyze sizes and check for gaps/trailing data
        # Sort entries by offset
        entries.sort(key=lambda x: x["offset"])
        
        # We will keep track of gaps and trailing data
        issues_found = False
        
        # Try to identify format sizes
        max_end_offset = 0
        last_entry_end = 0
        
        for i, e in enumerate(entries):
            # Try multiple methods to determine end offset:
            # 1. Parse binwalk description for explicit size
            size_match = re.search(r'(?:total\s+)?size:\s*(\d+)', e["description"], re.IGNORECASE)
            if size_match:
                size = int(size_match.group(1))
                end_offset = e["offset"] + size
            else:
                # 2. For known formats, find actual EOF markers in the file
                end_offset = _find_eof_offset(challenge_path, e["offset"], e["description"], file_size)
                if end_offset is None:
                    # 3. Fallback: assume it spans to the next entry or EOF
                    next_offset = entries[i+1]["offset"] if i + 1 < len(entries) else file_size
                    end_offset = next_offset
                
            if end_offset > max_end_offset:
                max_end_offset = end_offset
                
            # Check for gap between last entry and this one
            if e["offset"] > last_entry_end and last_entry_end > 0:
                gap_size = e["offset"] - last_entry_end
                if gap_size > 0:
                    issues_found = True
                    outf.write(f"⚠️ GAP DETECTED: {gap_size} bytes between offset {last_entry_end} and {e['offset']}\n")
                    with open(challenge_path, 'rb') as f:
                        f.seek(last_entry_end)
                        gap_data = f.read(gap_size)
                    outf.write("Hex Dump of Gap:\n")
                    outf.write(hex_dump(gap_data) + "\n")
                    strings = extract_printable_strings(gap_data)
                    if strings:
                        outf.write("Printable strings in Gap:\n")
                        for s in strings:
                            outf.write(f"  {s.strip()}\n")
                            # Check for flag match
                            if flag_pattern.search(s):
                                outf.write(f"  🚩 FLAG CANDIDATE FOUND: {s.strip()}\n")
                    outf.write("\n")
                    
            last_entry_end = end_offset
            
        # Check for trailing data at the end of the file
        if file_size > max_end_offset:
            trailing_len = file_size - max_end_offset
            issues_found = True
            outf.write(f"🚩 TRAILING DATA DETECTED: {trailing_len} bytes of data appended after the last file boundary (offset {max_end_offset})\n")
            with open(challenge_path, 'rb') as f:
                f.seek(max_end_offset)
                trailing_data = f.read()
            outf.write("Hex Dump of Trailing Data:\n")
            outf.write(hex_dump(trailing_data) + "\n")
            strings = extract_printable_strings(trailing_data)
            if strings:
                outf.write("Printable strings in Trailing Data:\n")
                for s in strings:
                    outf.write(f"  {s.strip()}\n")
                    if flag_pattern.search(s):
                        outf.write(f"  🚩 FLAG CANDIDATE FOUND: {s.strip()}\n")
            outf.write("\n")
            
        if not issues_found:
            outf.write("No suspicious gaps or trailing data detected. File matches expected size boundaries.\n")
            
    print(f"Interpretation complete. Results written to {output_path}")

if __name__ == "__main__":
    main()
