#!/usr/bin/env python3
"""
lib/classical_cipher.py — TASK-CRYPTO-002
Caesar, Vigenère, and Simple Substitution cipher auto-solver using frequency analysis.
"""

import sys
import collections
import string
import math
import random
import re

# Standard English letter frequencies (relative probabilities)
ENGLISH_FREQ = {
    'A': 0.08167, 'B': 0.01492, 'C': 0.02782, 'D': 0.04253, 'E': 0.12702,
    'F': 0.02228, 'G': 0.02015, 'H': 0.06094, 'I': 0.06966, 'J': 0.00153,
    'K': 0.00772, 'L': 0.04025, 'M': 0.02406, 'N': 0.06749, 'O': 0.07507,
    'P': 0.01929, 'Q': 0.00095, 'R': 0.05987, 'S': 0.06327, 'T': 0.09056,
    'U': 0.02758, 'V': 0.00978, 'W': 0.02360, 'X': 0.00150, 'Y': 0.01974,
    'Z': 0.00074
}

# Bigrams for better substitution scoring
ENGLISH_BIGRAMS = {
    'TH': 0.0152, 'HE': 0.0128, 'IN': 0.0094, 'ER': 0.0094, 'AN': 0.0082,
    'RE': 0.0068, 'ND': 0.0063, 'AT': 0.0059, 'ON': 0.0057, 'NT': 0.0056,
    'HA': 0.0056, 'ES': 0.0056, 'ST': 0.0055, 'EN': 0.0055, 'ED': 0.0053,
    'TO': 0.0052, 'IT': 0.0050, 'OU': 0.0050, 'EA': 0.0047, 'HI': 0.0046,
}

def score_text(text):
    """
    Score the text based on Bhattacharyya coefficient of letter frequencies,
    plus bigram frequency and common words.
    """
    text_alpha = [c.upper() for c in text if c.isalpha()]
    if not text_alpha:
        return 0.0
    
    counts = collections.Counter(text_alpha)
    length = len(text_alpha)
    
    score = 0.0
    # Monogram score
    for c in string.ascii_uppercase:
        p1 = counts[c] / length
        p2 = ENGLISH_FREQ.get(c, 0.0)
        score += math.sqrt(p1 * p2)
        
    # Bigram score
    if length > 1:
        bigram_counts = collections.Counter(text_alpha[i] + text_alpha[i+1] for i in range(length - 1))
        for bg, freq in ENGLISH_BIGRAMS.items():
            if bigram_counts[bg] > 0:
                score += math.sqrt((bigram_counts[bg] / (length - 1)) * freq) * 2.0
                
    # Word heuristics
    text_lower = text.lower()
    common_words = [" the ", " and ", " of ", " to ", " a ", " in ", " that ", " is ", " for ", " flag", "ctf"]
    word_matches = sum(1 for w in common_words if w in text_lower)
    score += word_matches * 0.1
    
    return score

def get_ioc(text_alpha):
    """Calculate Index of Coincidence for a sequence of letters."""
    N = len(text_alpha)
    if N <= 1:
        return 0.0
    counts = collections.Counter(text_alpha)
    return sum(c * (c - 1) for c in counts.values()) / (N * (N - 1))

def caesar_shifts(text, top_n=3):
    results = []
    for shift in range(0, 26):
        res = []
        for c in text:
            if 'a' <= c <= 'z':
                res.append(chr(((ord(c) - ord('a') + shift) % 26) + ord('a')))
            elif 'A' <= c <= 'Z':
                res.append(chr(((ord(c) - ord('A') + shift) % 26) + ord('A')))
            else:
                res.append(c)
        rtext = "".join(res)
        score = score_text(rtext)
        results.append((score, f"Caesar (Shift {shift})", rtext))
    
    results.sort(key=lambda x: x[0], reverse=True)
    return results[:top_n]

def monogram_score(text):
    """Score text using only monogram frequency (useful for disjoint columns)."""
    text_alpha = [c.upper() for c in text if c.isalpha()]
    if not text_alpha:
        return 0.0
    counts = collections.Counter(text_alpha)
    length = len(text_alpha)
    score = 0.0
    for c in string.ascii_uppercase:
        p1 = counts[c] / length
        p2 = ENGLISH_FREQ.get(c, 0.0)
        score += math.sqrt(p1 * p2)
    return score

def caesar_shifts_monogram_only(text, top_n=1):
    results = []
    for shift in range(0, 26):
        res = []
        for c in text:
            if 'a' <= c <= 'z':
                res.append(chr(((ord(c) - ord('a') + shift) % 26) + ord('a')))
            elif 'A' <= c <= 'Z':
                res.append(chr(((ord(c) - ord('A') + shift) % 26) + ord('A')))
            else:
                res.append(c)
        rtext = "".join(res)
        score = monogram_score(rtext)
        results.append((score, f"Caesar (Shift {shift})", rtext))
    results.sort(key=lambda x: x[0], reverse=True)
    return results[:top_n]

def vigenere_crack(text, max_key_len=20, top_n=3):
    text_alpha = [c.upper() for c in text if c.isalpha()]
    if not text_alpha:
        return [], []
    
    # 1. Find key length using IoC
    ioc_report = []
    for l in range(1, min(len(text_alpha)//2 + 1, max_key_len + 1)):
        cols_ioc = []
        for i in range(l):
            col = text_alpha[i::l]
            cols_ioc.append(get_ioc(col))
        avg_ioc = sum(cols_ioc) / len(cols_ioc)
        ioc_report.append((l, avg_ioc))
            
    # English IoC is ~0.0667. Sort key lengths by closeness to 0.0667
    ioc_sorted = sorted(ioc_report, key=lambda x: abs(x[1] - 0.0667))
    
    # Dynamically select candidate lengths to search
    l_text = len(text_alpha)
    if l_text < 80:
        tk = 8
    elif l_text < 150:
        tk = 6
    else:
        tk = 4

    # 2. Key search for top key lengths
    results = []
    for test_len, _ in ioc_sorted[:tk]:
        key_test = []
        for i in range(test_len):
            col = "".join(text_alpha[i::test_len])
            if not col:
                key_test.append('A')
                continue
            shifts = caesar_shifts_monogram_only(col, top_n=1)
            # Find the shift amount
            m = re.search(r"Shift (\d+)", shifts[0][1])
            if m:
                s = int(m.group(1))
                # Caesar decodes by adding shift: P = C + shift
                # Vigenere encodes by C = P + K  => P = C - K
                # So K = (26 - shift) % 26
                k_char = chr(((26 - s) % 26) + ord('A'))
                key_test.append(k_char)
            else:
                key_test.append('A')
        
        test_key_str = "".join(key_test)
        
        # Decode full text
        test_res = []
        k_idx = 0
        for c in text:
            if c.isalpha():
                k_shift = ord(test_key_str[k_idx % test_len]) - ord('A')
                base = ord('a') if c.islower() else ord('A')
                test_res.append(chr(((ord(c) - base - k_shift) % 26) + base))
                k_idx += 1
            else:
                test_res.append(c)
        test_rtext = "".join(test_res)
        score = score_text(test_rtext)
        results.append((score, f"Vigenère (Key: {test_key_str})", test_rtext))
    
    results.sort(key=lambda x: x[0], reverse=True)
    return results[:top_n], ioc_report

def simple_substitution_crack(text, iterations=3000, restarts=3, top_n=3):
    text_alpha = [c.upper() for c in text if c.isalpha()]
    if not text_alpha:
        return []
        
    def decode(t, mapping):
        res = []
        for c in t:
            if c.isalpha():
                is_lower = c.islower()
                mc = mapping.get(c.upper(), c.upper())
                res.append(mc.lower() if is_lower else mc)
            else:
                res.append(c)
        return "".join(res)
        
    alphabet = list(string.ascii_uppercase)
    best_results = []
    
    for restart in range(restarts):
        key = alphabet[:]
        random.shuffle(key)
        parent_map = {alphabet[i]: key[i] for i in range(26)}
        parent_score = score_text(decode(text, parent_map))
        
        for _ in range(iterations):
            i, j = random.sample(range(26), 2)
            child_key = key[:]
            child_key[i], child_key[j] = child_key[j], child_key[i]
            child_map = {alphabet[idx]: child_key[idx] for idx in range(26)}
            
            child_score = score_text(decode(text, child_map))
            
            if child_score > parent_score:
                parent_score = child_score
                key = child_key
                parent_map = child_map
                
        best_results.append((parent_score, f"Substitution (Mapping: {''.join(key)})", decode(text, parent_map)))
        
    # Deduplicate and sort
    unique_res = {}
    for r in best_results:
        # Key by the actual text to avoid duplicates
        if r[2] not in unique_res or unique_res[r[2]][0] < r[0]:
            unique_res[r[2]] = r
            
    final = list(unique_res.values())
    final.sort(key=lambda x: x[0], reverse=True)
    return final[:top_n]

def main():
    if len(sys.argv) < 3:
        print("Usage: classical_cipher.py <input_file> <output_file>")
        sys.exit(1)
        
    input_file = sys.argv[1]
    output_file = sys.argv[2]
    
    try:
        with open(input_file, 'rb') as f:
            raw = f.read(65536)
    except Exception as e:
        print(f"Error reading input: {e}")
        sys.exit(1)

    if not raw:
        print("Input file is empty.")
        sys.exit(2)

    # Guard against binary/archive/compressed inputs (e.g. ZIP/PNG/ELF)
    sample = raw[:8192]
    if b'\x00' in sample:
        print("classical_cipher.py: binary input detected (NUL bytes) — skipping.")
        sys.exit(2)
    printable_count = sum(1 for b in sample if (0x20 <= b <= 0x7E) or b in (9, 10, 13))
    if printable_count / len(sample) < 0.70:
        print("classical_cipher.py: non-text input detected (<70% printable ASCII) — skipping.")
        sys.exit(2)

    text = raw.decode('utf-8', errors='ignore').strip()
    if not text:
        print("Input file is empty.")
        sys.exit(2)
        
    with open(output_file, 'w', encoding='utf-8') as out:
        out.write("=== TASK-CRYPTO-002: Classical Cipher Sweep ===\n")
        out.write("Scores are based on English letter/bigram frequencies (higher is better).\n\n")
        
        # 1. Caesar
        out.write("--- Caesar Cipher (Top 3) ---\n")
        caesar_res = caesar_shifts(text, top_n=3)
        for score, desc, ptext in caesar_res:
            out.write(f"Score: {score:.3f} | {desc}\n")
            out.write(f"{ptext}\n\n")
            
        # 2. Vigenere
        out.write("--- Vigenère Cipher (Top 3) ---\n")
        vig_res, ioc_rep = vigenere_crack(text, max_key_len=20, top_n=3)
        
        out.write("Key Length Index of Coincidence (IoC) Report:\n")
        out.write("(English IoC ~ 0.0667, Random ~ 0.0385)\n")
        # Show top 5 by IoC magnitude
        ioc_rep.sort(key=lambda x: x[1], reverse=True)
        for length, ioc in ioc_rep[:5]:
            out.write(f"  Length {length:2d}: IoC = {ioc:.4f}\n")
        out.write("\n")
        
        for score, desc, ptext in vig_res:
            out.write(f"Score: {score:.3f} | {desc}\n")
            out.write(f"{ptext}\n\n")
            
        # 3. Simple Substitution
        out.write("--- Simple Substitution (Top 3 Hill-Climbing Results) ---\n")
        # Cap text length for substitution triage speed; skip if too short or already readable plaintext
        sub_text = text[:400]
        alpha_count = sum(1 for c in sub_text if c.isalpha())
        shift0_readable = bool(
            caesar_res and caesar_res[0][1] == "Caesar (Shift 0)" and caesar_res[0][0] >= 1.55
        )
        if alpha_count < 50:
            out.write(f"(Skipped: only {alpha_count} alphabetic characters — insufficient for frequency hill-climbing.)\n\n")
        elif shift0_readable:
            out.write("(Skipped: input already scores as readable English/plaintext at Shift 0.)\n\n")
        else:
            sub_res = simple_substitution_crack(sub_text, iterations=1200, restarts=3, top_n=3)
            for score, desc, ptext in sub_res:
                out.write(f"Score: {score:.3f} | {desc}\n")
                out.write(f"{ptext}\n\n")
            
        out.write("--- Note ---\n")
        out.write("Polyalphabetic ciphers beyond Vigenère (e.g., Playfair, Hill) are NOT attempted by this triage sweep.\n")
        out.write("If the text remains unreadable, consider using a dedicated solver for those ciphers.\n")

if __name__ == "__main__":
    main()
