#!/usr/bin/env bash
# modules/pwn_setup.sh — TASK-PWN-001
#
# checksec + libc fingerprint + patch pass.
#
# Usage:
#   pwn_setup.sh <challenge> <loot_dir> [flag_prefix]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"

mkdir -p "$LOOT_DIR"
CHALLENGE_ABS="$(realpath "$CHALLENGE")"
CHAL_DIR="$(dirname "$CHALLENGE_ABS")"

CHECKSEC_OUT="${LOOT_DIR}/checksec.out"
LIBC_OUT="${LOOT_DIR}/libc_version.out"
EXTRACT_DIR="${LOOT_DIR}/extracted"

mkdir -p "$EXTRACT_DIR"

log_info "pwn_setup.sh: Running PWN setup (TASK-PWN-001)..."

CHECKSEC_FAILED=0
PATCH_FAILED=0

# 1. Checksec & Plain-language report
if command -v checksec &> /dev/null; then
    if checksec --help 2>&1 | grep -q -- "--file"; then
        checksec --file="$CHALLENGE_ABS" > "$CHECKSEC_OUT" 2>&1 || true
    else
        checksec file "$CHALLENGE_ABS" > "$CHECKSEC_OUT" 2>&1 || true
    fi
    
    echo -e "\n=== Plain Language Analysis ===" >> "$CHECKSEC_OUT"
    
    if grep -iq "No canary found" "$CHECKSEC_OUT"; then
        echo "- Stack Canary: Missing (Stack smashing/buffer overflows directly overwrite the return address!)" >> "$CHECKSEC_OUT"
    else
        echo "- Stack Canary: Enabled (Buffer overflows require an information leak to bypass the canary, or brute-forcing if it's a forking server.)" >> "$CHECKSEC_OUT"
    fi
    
    if grep -iq "NX disabled" "$CHECKSEC_OUT"; then
        echo "- NX (No-eXecute): Disabled (Shellcode can be executed on the stack or heap!)" >> "$CHECKSEC_OUT"
    else
        echo "- NX (No-eXecute): Enabled (Shellcode injection on stack/heap won't work out of the box; ROP/JOP/ret2libc is required.)" >> "$CHECKSEC_OUT"
    fi
    
    if grep -iq "No PIE" "$CHECKSEC_OUT"; then
        echo "- PIE (Position Independent Executable): Disabled (The binary is loaded at a fixed memory address, making ROP gadgets and variable addresses predictable.)" >> "$CHECKSEC_OUT"
    else
        echo "- PIE (Position Independent Executable): Enabled (The binary's base address is randomized. You need an info leak to find ROP gadgets or global variables.)" >> "$CHECKSEC_OUT"
    fi
    
    if grep -iq "Full RELRO" "$CHECKSEC_OUT"; then
        echo "- RELRO: Full (The Global Offset Table (GOT) is read-only. GOT overwrite attacks will NOT work.)" >> "$CHECKSEC_OUT"
    elif grep -iq "Partial RELRO" "$CHECKSEC_OUT"; then
        echo "- RELRO: Partial (The GOT is writable. GOT overwrite attacks are viable!)" >> "$CHECKSEC_OUT"
    else
        echo "- RELRO: No RELRO (The GOT is completely writable.)" >> "$CHECKSEC_OUT"
    fi
    log_success "pwn_setup.sh: checksec complete. Output: ${CHECKSEC_OUT}"
else
    echo "checksec not found." > "$CHECKSEC_OUT"
    log_warn "pwn_setup.sh: checksec not found in PATH. Skipping."
    CHECKSEC_FAILED=1
fi

# 2. Check for libc and patch
# Find libc*.so* in the same directory as the challenge
LIBC_FILE=""
if ls "$CHAL_DIR"/libc*.so* 1> /dev/null 2>&1; then
    LIBC_FILE=$(ls "$CHAL_DIR"/libc*.so* | head -n 1)
fi

if [[ -n "$LIBC_FILE" && -f "$LIBC_FILE" ]]; then
    log_info "pwn_setup.sh: Found libc at ${LIBC_FILE}. Fingerprinting and patching..."
    
    # Fingerprint libc (avoid grep -q due to pipefail/SIGPIPE)
    set +e
    LIBC_VER=$(strings "$LIBC_FILE" | grep -i "GNU C Library" | head -n 1)
    set -e
    if [[ -n "$LIBC_VER" ]]; then
        echo "$LIBC_VER" > "$LIBC_OUT"
    else
        echo "Unknown libc version" > "$LIBC_OUT"
    fi
    log_success "pwn_setup.sh: Libc fingerprinted. Output: ${LIBC_OUT}"
    
    # Use pwninit if available to fetch loader and patch
    if command -v pwninit &> /dev/null; then
        log_info "pwn_setup.sh: Using pwninit to patch binary into ${EXTRACT_DIR}..."
        # pwninit requires being in a directory, we copy binary and libc into extracted to avoid polluting src dir
        cp "$CHALLENGE_ABS" "$EXTRACT_DIR/"
        cp "$LIBC_FILE" "$EXTRACT_DIR/"
        CHAL_BASENAME=$(basename "$CHALLENGE_ABS")
        LIBC_BASENAME=$(basename "$LIBC_FILE")
        
        PWNINIT_EXIT=0
        (
            cd "$EXTRACT_DIR"
            pwninit --bin "$CHAL_BASENAME" --libc "$LIBC_BASENAME" > pwninit.log 2>&1
        ) || PWNINIT_EXIT=$?
        if [[ "$PWNINIT_EXIT" -eq 0 ]]; then
            log_success "pwn_setup.sh: pwninit complete. Check ${EXTRACT_DIR}/ for the patched binary (usually *_patched)."
        else
            log_warn "pwn_setup.sh: pwninit failed with exit code ${PWNINIT_EXIT}."
            PATCH_FAILED=1
        fi
    elif command -v patchelf &> /dev/null; then
        log_warn "pwn_setup.sh: pwninit not found. Fallback to basic patchelf patching..."
        cp "$CHALLENGE_ABS" "${EXTRACT_DIR}/$(basename "$CHALLENGE_ABS")_patched"
        cp "$LIBC_FILE" "${EXTRACT_DIR}/"
        PATCHELF_EXIT=0
        patchelf --set-rpath "$EXTRACT_DIR" "${EXTRACT_DIR}/$(basename "$CHALLENGE_ABS")_patched" || PATCHELF_EXIT=$?
        if [[ "$PATCHELF_EXIT" -eq 0 ]]; then
            log_success "pwn_setup.sh: patchelf basic rpath patching complete in ${EXTRACT_DIR}/"
        else
            log_warn "pwn_setup.sh: patchelf failed with exit code ${PATCHELF_EXIT}."
            PATCH_FAILED=1
        fi
    else
        log_warn "pwn_setup.sh: Neither pwninit nor patchelf found. Cannot patch binary."
        PATCH_FAILED=1
    fi
else
    log_info "pwn_setup.sh: No libc provided alongside the binary. Skipping patching."
fi

if [[ "$CHECKSEC_FAILED" -ne 0 || "$PATCH_FAILED" -ne 0 ]]; then
    exit 1
fi

exit 0
