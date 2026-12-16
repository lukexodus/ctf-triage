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
    _found_rockyou=0
    for w in "/usr/share/wordlists/rockyou.txt" "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt"; do
        if [[ -f "$w" ]]; then
            WORDLIST="$w"
            CRACK_TIMEOUT=1800 # 30 mins
            _found_rockyou=1
            break
        fi
    done
    if [[ "$_found_rockyou" -eq 0 && -f "/usr/share/wordlists/rockyou.txt.gz" ]]; then
        _ry_msg="wordlist_config.sh: rockyou.txt.gz found — run 'sudo gunzip /usr/share/wordlists/rockyou.txt.gz' to enable CTF_DEEP_CRACK=1"
        if type log_info &>/dev/null; then
            log_info "$_ry_msg"
        else
            printf '%s\n' "$_ry_msg" >&2
        fi
        unset _ry_msg
    fi
    unset _found_rockyou
fi
