#!/usr/bin/env python3
# tests/benchmark_vigenere.py
# Benchmark script for classical_cipher Vigenère solver.
# Uses a fixed random seed for reproducibility.

import os
import sys
import random
import collections

# Add lib directory to path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
sys.path.append(os.path.join(PROJECT_ROOT, "lib"))

import classical_cipher

PASSAGES = [
    "Down the rabbit-hole Alice was beginning to get very tired of sitting by her sister on the bank, and of having nothing to do: once or twice she had peeped into the book her sister was reading, but it had no pictures or conversations in it, and what is the use of a book, thought Alice, without pictures or conversations? So she was considering in her own mind (as well as she could, for the hot day made her feel very sleepy and stupid), whether the pleasure of making a daisy-chain would be worth the trouble of getting up and picking the daisies, when suddenly a White Rabbit with pink eyes ran close by her.",
    "It is a truth universally acknowledged, that a single man in possession of a good fortune, must be in want of a wife. However little known the feelings or views of such a man may be on his first entering a neighbourhood, this truth is so well fixed in the minds of the surrounding families, that he is considered the rightful property of some one or other of their daughters. My dear Mr. Bennet, said his lady to him one day, have you heard that Netherfield Park is let at last? Mr. Bennet replied that he had not.",
    "Call me Ishmael. Some years ago—never mind how long precisely—having little or no money in my purse, and nothing particular to interest me on shore, I thought I would sail about a little and see the watery part of the world. It is a way I have of driving off the spleen and regulating the circulation. Whenever I find myself growing grim about the mouth; whenever it is a damp, drizzly November in my soul; whenever I find myself involuntarily pausing before coffin warehouses, and bringing up the rear of every funeral I meet; and especially whenever my hypos get such an upper hand of me, that it requires a strong moral principle to prevent me from deliberately stepping into the street, and methodically knocking people's hats off—then, I account it high time to get to sea as soon as I can.",
    "To Sherlock Holmes she is always the woman. I have seldom heard him mention her under any other name. In his eyes she eclipses and predominates the whole of her sex. It was not that he felt any emotion akin to love for Irene Adler. All emotions, and that one particularly, were abhorrent to his cold, precise but admirably balanced mind. He was, I take it, the most perfect reasoning and observing machine that the world has seen, but as a lover he would have placed himself in a false position. He never spoke of the softer passions, save with a gibe and a sneer.",
    "A flag check ctf challenge might require solving a vigenere cipher. The secret key is often a word like python or cipher or secret or backdoor. If the automated solver can successfully decrypt the ciphertext, the ctf player will be able to retrieve the flag easily. We want our automated sweep module to be robust, fast, and highly accurate, especially on short target strings. The task is to audit the performance of classical ciphers on different lengths and keys, and find ways to optimize them."
]

KEYS_BY_LEN = {
    4: ["FLAG", "WIND", "GOLD", "KEYS"],
    6: ["CIPHER", "SECRET", "PYTHON", "ATTACK"],
    8: ["SECURITY", "BACKDOOR", "RECOVERY", "CHALLENG"],
    10: ["ALGORITHMS", "SUBMISSION", "PLAYGROUND", "DECRYPTION"],
    12: ["CRYPTOGRAPHY", "INTELLIGENCE", "CLASSIFICATION", "OPTIMIZATION"]
}

def encrypt_vigenere(plaintext, key):
    res = []
    k_idx = 0
    key = key.upper()
    for c in plaintext:
        if c.isalpha():
            k_shift = ord(key[k_idx % len(key)]) - ord('A')
            base = ord('a') if c.islower() else ord('A')
            res.append(chr(((ord(c) - base + k_shift) % 26) + base))
            k_idx += 1
        else:
            res.append(c)
    return "".join(res)

def get_random_plaintext(length):
    full_text = " ".join(PASSAGES)
    start_idx = random.randint(0, len(full_text) - length - 50)
    while start_idx < len(full_text) and not full_text[start_idx].isspace():
        start_idx += 1
    start_idx += 1
    return full_text[start_idx : start_idx + length]

def run_benchmark():
    len_buckets = {
        "40-79": (40, 79),
        "80-149": (80, 149),
        "150-300": (150, 300)
    }
    key_lens = [4, 6, 8, 10, 12]
    SAMPLES = 50
    
    print("=== BENCHMARKING classical_cipher Vigenère SOLVER ===")
    results = {}
    random.seed(42)
    
    for bucket_name, (min_l, max_l) in len_buckets.items():
        results[bucket_name] = {}
        for kl in key_lens:
            success_count = 0
            for _ in range(SAMPLES):
                l = random.randint(min_l, max_l)
                plaintext = get_random_plaintext(l)
                key = random.choice(KEYS_BY_LEN[kl])
                ciphertext = encrypt_vigenere(plaintext, key)
                
                res, _ = classical_cipher.vigenere_crack(ciphertext)
                if res and res[0][1] == f"Vigenère (Key: {key})":
                    success_count += 1
            
            results[bucket_name][kl] = success_count
            print(f"Bucket {bucket_name:7s} | KeyLen {kl:2d} | Success: {success_count}/{SAMPLES} ({success_count/SAMPLES*100:5.1f}%)")

    print("\n--- classical_cipher VIGENÈRE SOLVER SUCCESS RATE (%) TABLE ---")
    print(f"{'Bucket':10s} | " + " | ".join(f"K={k:2d}" for k in key_lens))
    for bucket_name in len_buckets:
        row = f"{bucket_name:10s} | "
        percentages = []
        for kl in key_lens:
            sc = results[bucket_name][kl]
            percentages.append(f"{sc/SAMPLES*100:4.1f}%")
        row += " | ".join(percentages)
        print(row)

if __name__ == "__main__":
    run_benchmark()
