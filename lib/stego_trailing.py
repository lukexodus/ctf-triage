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
    entries = []
    current_entry = None
    in_table = False
    
    for line in raw_lines:
        if "---" in line:
            in_table = True
            continue
        if not in_table:
            continue
            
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
            if current_entry and line.strip() and not line.startswith("Analyzed") and not "---" in line:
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

def main():
    if len(sys.argv) < 4:
        print("Usage: stego_trailing.py <challenge_file> <binwalk_out> <output_file> [flag_format]")
        sys.exit(1)
        
    challenge_path = sys.argv[1]
    binwalk_out_path = sys.argv[2]
    output_path = sys.argv[3]
    flag_format = sys.argv[4] if len(sys.argv) > 4 else r"flag\{.*?\}"
    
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
            # Parse size
            size_match = re.search(r'(?:total\s+)?size:\s*(\d+)', e["description"], re.IGNORECASE)
            if size_match:
                size = int(size_match.group(1))
                end_offset = e["offset"] + size
            else:
                # If no size, we assume it spans to the next entry or end of file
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
                            if re.search(flag_format, s, re.IGNORECASE):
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
                    if re.search(flag_format, s, re.IGNORECASE):
                        outf.write(f"  🚩 FLAG CANDIDATE FOUND: {s.strip()}\n")
            outf.write("\n")
            
        if not issues_found:
            outf.write("No suspicious gaps or trailing data detected. File matches expected size boundaries.\n")
            
    print(f"Interpretation complete. Results written to {output_path}")

if __name__ == "__main__":
    main()
