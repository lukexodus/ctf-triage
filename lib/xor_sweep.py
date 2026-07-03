#!/usr/bin/env python3
import sys
import os

# Import score_text from classical_cipher
sys.path.append(os.path.dirname(__file__))
try:
    from classical_cipher import score_text
except ImportError:
    print("Error: classical_cipher.py not found.")
    sys.exit(1)

def xor_sweep(data, top_n=3):
    results = []
    for key in range(256):
        decrypted = bytes([b ^ key for b in data])
        dec_text = decrypted.decode('ascii', errors='ignore')
        score = score_text(dec_text)
        results.append((score, f"Single-byte XOR (Key: {hex(key)})", dec_text))
    
    results.sort(key=lambda x: x[0], reverse=True)
    return results[:top_n]

def main():
    if len(sys.argv) < 3:
        sys.exit(1)
        
    input_file = sys.argv[1]
    output_file = sys.argv[2]
    
    if not os.path.exists(input_file):
        sys.exit(1)
        
    with open(input_file, 'rb') as f:
        data = f.read()
        
    results = xor_sweep(data)
    
    with open(output_file, 'w', encoding='utf-8') as out:
        out.write("=== TASK-CRYPTO-004: Fallback Single-byte XOR Sweep ===\n")
        out.write("Scores are based on English letter/bigram frequencies (higher is better).\n\n")
        for score, desc, ptext in results:
            out.write(f"Score: {score:.3f} | {desc}\n")
            # print up to 1000 characters
            out.write(f"{ptext[:1000]}\n\n")

if __name__ == "__main__":
    main()
