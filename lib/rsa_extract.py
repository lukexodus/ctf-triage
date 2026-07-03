#!/usr/bin/env python3
"""
lib/rsa_extract.py — TASK-CRYPTO-003
Extracts RSA parameters (n, e, c, p, q, d) from a loose text dump.
Outputs bash-evaluable exports.
"""

import sys
import re
import os

def extract_rsa_params(text):
    params = {}
    # Look for n, e, c, p, q, d assignments
    # We support decimal, hex (0x...), and binary (0b...)
    patterns = {
        'n': r'\b(?:n|modulus)\s*[:=]\s*([0-9]+|0x[0-9a-fA-F]+|0b[01]+)\b',
        'e': r'\b(?:e|pub|public_exponent)\s*[:=]\s*([0-9]+|0x[0-9a-fA-F]+|0b[01]+)\b',
        'c': r'\b(?:c|ct|cipher|ciphertext)\s*[:=]\s*([0-9]+|0x[0-9a-fA-F]+|0b[01]+)\b',
        'p': r'\b(?:p|prime1)\s*[:=]\s*([0-9]+|0x[0-9a-fA-F]+|0b[01]+)\b',
        'q': r'\b(?:q|prime2)\s*[:=]\s*([0-9]+|0x[0-9a-fA-F]+|0b[01]+)\b',
        'd': r'\b(?:d|priv|private_exponent)\s*[:=]\s*([0-9]+|0x[0-9a-fA-F]+|0b[01]+)\b',
    }
    
    # Pre-process text to remove newlines within large numbers (common in wrapped Python output)
    # This is a basic heuristic: if a line ends with a backslash or a number and the next starts with a number
    text_clean = re.sub(r'(\d)\s*[\r\n]+\s*(\d)', r'\1\2', text)
    
    for var, pat in patterns.items():
        m = re.search(pat, text_clean, re.IGNORECASE)
        if m:
            val_str = m.group(1).lower()
            try:
                if val_str.startswith('0x'):
                    val = int(val_str, 16)
                elif val_str.startswith('0b'):
                    val = int(val_str, 2)
                else:
                    val = int(val_str)
                params[var] = val
            except ValueError:
                pass
                
    return params

def main():
    if len(sys.argv) < 2:
        sys.exit(1)
        
    file_path = sys.argv[1]
    if not os.path.exists(file_path):
        sys.exit(2)
        
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            text = f.read()
    except Exception:
        sys.exit(1)
        
    params = extract_rsa_params(text)
    
    # Output bash eval-able string
    for k, v in params.items():
        print(f"RSA_{k.upper()}='{v}'")

if __name__ == "__main__":
    main()
