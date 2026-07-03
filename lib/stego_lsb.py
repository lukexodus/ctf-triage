#!/usr/bin/env python3
"""
lib/stego_lsb.py — TASK-STEGO-001
Python + Pillow supplementary LSB extraction.
Provides basic bit-plane combinations that zsteg might miss or when zsteg fails.
"""

import sys
import os
import re
import argparse
try:
    from PIL import Image
except ImportError:
    print("Error: Pillow is not installed. Run: pip install Pillow")
    sys.exit(1)

def extract_lsb(image_path):
    print("=== stego_lsb.py: Python LSB supplement ===")
    print("NOTE: This pass is supplementary, not exhaustive. It checks a small")
    print("documented set of naive bit-plane/channel combinations to catch")
    print("low-hanging fruit if zsteg fails to parse the container cleanly.\n")

    try:
        img = Image.open(image_path)
    except Exception as e:
        print(f"Error opening image: {e}")
        return

    # Convert to RGBA to ensure consistent 4-channel extraction
    img = img.convert("RGBA")
    width, height = img.size
    
    # We will extract naive LSB for RGB, BGR, R, G, B, A
    bits = {
        "RGB": [],
        "BGR": [],
        "R": [],
        "G": [],
        "B": [],
        "A": []
    }

    # Extract pixels
    # Note: Pillow getdata() is faster than getpixel() in a loop
    pixels = list(img.getdata())
    
    for r, g, b, a in pixels:
        rb, gb, bb, ab = str(r & 1), str(g & 1), str(b & 1), str(a & 1)
        
        bits["RGB"].extend([rb, gb, bb])
        bits["BGR"].extend([bb, gb, rb])
        bits["R"].append(rb)
        bits["G"].append(gb)
        bits["B"].append(bb)
        bits["A"].append(ab)

    # Decode and find strings
    found_strings = False
    for mode, bit_list in bits.items():
        bit_str = "".join(bit_list)
        # Convert bits to bytes
        byte_array = bytearray()
        for i in range(0, len(bit_str), 8):
            chunk = bit_str[i:i+8]
            if len(chunk) == 8:
                byte_array.append(int(chunk, 2))
        
        # Keep only printable ascii
        printable = set(b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ \t\n\r")
        clean_bytes = bytes([b for b in byte_array if b in printable])
        text = clean_bytes.decode('ascii', errors='ignore')
        
        # Look for strings length 12+
        matches = re.findall(r'[ -~]{12,}', text)
        if matches:
            # We don't want to print thousands of false positives.
            # We'll just print the first 10 long strings.
            print(f"[{mode} LSB] Found potential strings:")
            for m in matches[:10]:
                print(f"  {m}")
            if len(matches) > 10:
                print(f"  ... and {len(matches) - 10} more.")
            print()
            found_strings = True

    if not found_strings:
        print("No significant readable strings found in naive LSB passes.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Supplementary LSB Extractor")
    parser.add_argument("image", help="Path to image file")
    args = parser.parse_args()
    
    if not os.path.exists(args.image):
        print(f"Error: {args.image} not found.")
        sys.exit(1)
        
    extract_lsb(args.image)
