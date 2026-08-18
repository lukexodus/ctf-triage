#!/usr/bin/env bash
# lib/wordlist_config.sh
# Handles wordlist selection and timeouts based on config/wordlists.conf
# Callers must define SCRIPT_DIR before sourcing.

if [[ -f "${SCRIPT_DIR}/../config/wordlists.conf" ]]; then
    source "${SCRIPT_DIR}/../config/wordlists.conf"
fi

# Only apply these defaults if wordlists.conf didn't already set them —
# a plain "=" here would silently overwrite any value sourced above.
: "${WORDLIST:=${SCRIPT_DIR}/../config/wordlists/fast_passwords.txt}"
: "${CRACK_TIMEOUT:=120}"

if [[ "${CTF_DEEP_CRACK:-0}" == "1" ]]; then
    # Search for system rockyou.txt
    for w in "/usr/share/wordlists/rockyou.txt" "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt"; do
        if [[ -f "$w" ]]; then
            WORDLIST="$w"
            CRACK_TIMEOUT=1800 # 30 mins
            break
        fi
    done
fi
