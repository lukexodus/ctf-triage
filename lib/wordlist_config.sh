#!/usr/bin/env bash
# lib/wordlist_config.sh
# Handles wordlist selection and timeouts based on config/wordlists.conf
# Callers must define SCRIPT_DIR before sourcing.

_ENV_DEEP_CRACK="${CTF_DEEP_CRACK:-}"
_ENV_CRACK_TIMEOUT="${CRACK_TIMEOUT:-}"
if [[ -f "${SCRIPT_DIR}/../config/wordlists.conf" ]]; then
    source "${SCRIPT_DIR}/../config/wordlists.conf"
fi
# Explicit environment overrides take precedence over config/wordlists.conf
[[ -n "$_ENV_DEEP_CRACK" ]] && CTF_DEEP_CRACK="$_ENV_DEEP_CRACK"
[[ -n "$_ENV_CRACK_TIMEOUT" ]] && CRACK_TIMEOUT="$_ENV_CRACK_TIMEOUT"
unset _ENV_DEEP_CRACK _ENV_CRACK_TIMEOUT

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
