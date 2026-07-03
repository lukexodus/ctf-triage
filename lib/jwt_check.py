#!/usr/bin/env python3
import sys
import os
import json
import base64
import hmac
import hashlib

def b64url_decode(s):
    # Pad to multiple of 4
    s += '=' * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s)

def check_jwt(token, wordlist_path=None):
    parts = token.split('.')
    if len(parts) != 3:
        return False, "Not a 3-part JWT."
        
    try:
        header_json = b64url_decode(parts[0]).decode('utf-8', errors='ignore')
        header = json.loads(header_json)
        payload_json = b64url_decode(parts[1]).decode('utf-8', errors='ignore')
        payload = json.loads(payload_json)
    except Exception as e:
        return False, f"Failed to parse JWT header/payload: {e}"
        
    alg = header.get('alg', '').upper()
    report = []
    report.append(f"Header: {header_json}")
    report.append(f"Payload: {payload_json}")
    report.append(f"Algorithm: {alg}")
    
    # 1. alg: none
    if alg == 'NONE':
        report.append("[!] VULNERABILITY: alg: none detected! The token might be accepted without any signature.")
    
    # 2. RS256 -> HS256 (Algorithm confusion)
    if alg in ['RS256', 'RS384', 'RS512']:
        report.append("[!] POTENTIAL: Asymmetric algorithm detected. If you have the server's public key, check for RS256->HS256 confusion (signing an HS256 token with the public key).")
        
    # 3. Weak Secret (HS256)
    if alg == 'HS256' and wordlist_path and os.path.exists(wordlist_path):
        report.append("[*] Attempting weak secret cracking for HS256...")
        data_to_sign = f"{parts[0]}.{parts[1]}".encode('ascii')
        expected_sig = b64url_decode(parts[2])
        cracked = None
        with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                secret = line.strip().encode('utf-8')
                sig = hmac.new(secret, data_to_sign, hashlib.sha256).digest()
                if sig == expected_sig:
                    cracked = line.strip()
                    break
        
        if cracked:
            report.append(f"[!] VULNERABILITY: Weak secret cracked! Secret: '{cracked}'")
        else:
            report.append("[-] Weak secret cracking failed with the provided wordlist.")
            
    elif alg == 'HS256':
        report.append("[-] HS256 detected, but no wordlist provided for cracking.")
        
    return True, "\n".join(report)

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: jwt_check.py <jwt_file> <wordlist_path>")
        sys.exit(1)
        
    jwt_file = sys.argv[1]
    wordlist_path = sys.argv[2]
    
    with open(jwt_file, 'r', encoding='utf-8', errors='ignore') as f:
        token = f.read().strip()
        
    is_jwt, msg = check_jwt(token, wordlist_path)
    print(msg)
    if not is_jwt:
        sys.exit(1)
