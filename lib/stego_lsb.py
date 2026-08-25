#!/usr/bin/env python3
"""
lib/stego_lsb.py — TASK-STEGO-001 / TASK-STEGO-003
Python supplementary LSB extraction.
Provides basic bit-plane combinations for images and naive LSB extraction for WAV files.
"""

import sys
import os
import re
import argparse
import wave

def bits_to_bytes(bit_str):
    byte_array = bytearray()
    for i in range(0, len(bit_str), 8):
        chunk = bit_str[i:i+8]
        if len(chunk) == 8:
            byte_array.append(int(chunk, 2))
    return byte_array

def find_strings(byte_array, mode):
    printable = set(b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ \t\n\r")
    current = bytearray()
    matches = []
    for b in byte_array:
        if b in printable:
            current.append(b)
        else:
            if len(current) >= 12:
                matches.append(current.decode('ascii', errors='ignore'))
            current = bytearray()
    if len(current) >= 12:
        matches.append(current.decode('ascii', errors='ignore'))

    if matches:
        print(f"[{mode} LSB] Found potential strings:")
        for m in matches[:10]:
            print(f"  {m}")
        if len(matches) > 10:
            print(f"  ... and {len(matches) - 10} more.")
        print()
        return True
    return False

def extract_audio_lsb(audio_path):
    print("=== stego_lsb.py: Audio LSB supplement ===")
    print("NOTE: This pass extracts the naive LSB of each audio sample.\n")
    
    try:
        w = wave.open(audio_path, 'rb')
        frames = w.readframes(w.getnframes())
        sample_width = w.getsampwidth()
        w.close()
    except Exception as e:
        print(f"Error opening WAV file: {e}")
        return

    # Extract LSB from each sample, not each raw byte.
    # For 16-bit audio (sample_width=2), take the LSB of the low byte
    # of each sample (every 2nd byte starting at index 0 for little-endian).
    bits = bytearray()
    step = sample_width  # bytes per sample
    for i in range(0, len(frames), step):
        bits.append(frames[i] & 1)
        
    byte_array = bits_to_bytes_fast(bits)
    
    if not find_strings(byte_array, "Audio Sample"):
        print("No significant readable strings found in naive LSB pass.")

def bits_to_bytes_fast(bit_array):
    """Convert a bytearray of 0/1 values to decoded bytes. Memory-efficient."""
    byte_arr = bytearray()
    for i in range(0, len(bit_array) - 7, 8):
        val = 0
        for j in range(8):
            val = (val << 1) | bit_array[i + j]
        byte_arr.append(val)
    return byte_arr

def extract_image_lsb(image_path):
    try:
        from PIL import Image
    except ImportError:
        print("Error: Pillow is not installed. Run: pip install Pillow")
        sys.exit(1)

    print("=== stego_lsb.py: Python LSB supplement ===")
    print("NOTE: This pass is supplementary, not exhaustive. It checks a small")
    print("documented set of naive bit-plane/channel combinations to catch")
    print("low-hanging fruit if zsteg fails to parse the container cleanly.\n")

    try:
        img = Image.open(image_path)
    except Exception as e:
        print(f"Error opening image: {e}")
        return

    img = img.convert("RGBA")
    
    # Use bytearrays instead of string lists for memory efficiency (B11 fix)
    bits = {
        "RGB": bytearray(),
        "BGR": bytearray(),
        "R": bytearray(),
        "G": bytearray(),
        "B": bytearray(),
        "A": bytearray()
    }

    try:
        pixels = img.getdata()
        for r, g, b, a in pixels:
            rb, gb, bb, ab = r & 1, g & 1, b & 1, a & 1
            
            bits["RGB"].extend((rb, gb, bb))
            bits["BGR"].extend((bb, gb, rb))
            bits["R"].append(rb)
            bits["G"].append(gb)
            bits["B"].append(bb)
            bits["A"].append(ab)
    except Exception as e:
        print(f"Error extracting pixels: {e}")
        return

    found_strings = False
    for mode, bit_list in bits.items():
        byte_array = bits_to_bytes_fast(bit_list)
        if find_strings(byte_array, mode):
            found_strings = True

    if not found_strings:
        print("No significant readable strings found in naive LSB passes.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Supplementary LSB Extractor")
    parser.add_argument("file", help="Path to file")
    args = parser.parse_args()
    
    if not os.path.exists(args.file):
        print(f"Error: {args.file} not found.")
        sys.exit(1)
        
    # Naive check for WAV file
    if args.file.lower().endswith(".wav"):
        extract_audio_lsb(args.file)
    else:
        extract_image_lsb(args.file)
