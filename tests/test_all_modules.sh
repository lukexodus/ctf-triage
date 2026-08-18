#!/usr/bin/env bash
# tests/test_all_modules.sh
# Verification script for all ctf-triage triage modules.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

FIXTURE_DIR="/tmp/ctf_triage_fixtures"
LOOT_DIR="/tmp/triage_test_loot"

echo "Generating fixtures..."
python3 "${SCRIPT_DIR}/generate_fixtures.py" || {
    echo "Failed to generate fixtures!"
    exit 1
}

rm -rf "$LOOT_DIR"
mkdir -p "$LOOT_DIR"

errors=0

assert_exit() {
    local label="$1"
    local expected="$2"
    local cmd="$3"
    
    echo -n "Running $label ... "
    local ec=0
    set +e
    eval "$cmd" >/dev/null 2>&1
    ec=$?
    set -e
    
    if [[ "$ec" =~ ^($expected)$ ]]; then
        echo "PASS (exit $ec)"
    else
        echo "FAIL (expected $expected, got $ec)"
        errors=$((errors + 1))
    fi
}

echo "=== Running CTF Triage Module Logic Verification ==="

# Pre-run identify.sh on the PNG to create identify.out for other modules
assert_exit "identify.sh (PNG image)" 0 "bash ${PROJECT_ROOT}/modules/identify.sh ${FIXTURE_DIR}/mini_image.png ${LOOT_DIR} flag"

# Container triage
assert_exit "forensics_container.sh (non-container)" 2 "bash ${PROJECT_ROOT}/modules/forensics_container.sh ${FIXTURE_DIR}/mini_image.png ${LOOT_DIR} flag"

# Image triage
assert_exit "forensics_image.sh (MBR image)" 0 "bash ${PROJECT_ROOT}/modules/forensics_image.sh ${FIXTURE_DIR}/mini_mbr.img ${LOOT_DIR} flag"

# Audio triage
assert_exit "stego_audio.sh (WAV audio)" 0 "bash ${PROJECT_ROOT}/modules/stego_audio.sh ${FIXTURE_DIR}/mini_audio.wav ${LOOT_DIR}"

# Video triage
# Pre-run identify.sh on the MP4 to populate identify.out with video info
bash "${PROJECT_ROOT}/modules/identify.sh" "${FIXTURE_DIR}/mini_video.mp4" "${LOOT_DIR}" >/dev/null 2>&1 || true
assert_exit "stego_video.sh (MP4 video)" 0 "bash ${PROJECT_ROOT}/modules/stego_video.sh ${FIXTURE_DIR}/mini_video.mp4 ${LOOT_DIR} flag"

# Trailing data triage
# Create binwalk.out first so stego_trailing.sh doesn't skip
echo -e "DECIMAL\tHEXADECIMAL\tDESCRIPTION\n---\n0\t0x0\tPNG image, size: 250" > "${LOOT_DIR}/binwalk.out"
assert_exit "stego_trailing.sh" 0 "bash ${PROJECT_ROOT}/modules/stego_trailing.sh ${FIXTURE_DIR}/mini_image.png ${LOOT_DIR} flag"

# Stego sweep
bash "${PROJECT_ROOT}/modules/identify.sh" "${FIXTURE_DIR}/mini_image.png" "${LOOT_DIR}" >/dev/null 2>&1 || true
assert_exit "stego.sh" 0 "bash ${PROJECT_ROOT}/modules/stego.sh ${FIXTURE_DIR}/mini_image.png ${LOOT_DIR} flag"

# Misc passes
assert_exit "misc_kitchen.sh" 0 "bash ${PROJECT_ROOT}/modules/misc_kitchen.sh ${FIXTURE_DIR}/mini_image.png ${LOOT_DIR}"
assert_exit "misc_hidden.sh" 0 "bash ${PROJECT_ROOT}/modules/misc_hidden.sh ${FIXTURE_DIR}/mini_image.png ${LOOT_DIR}"
assert_exit "misc.sh" 0 "bash ${PROJECT_ROOT}/modules/misc.sh ${FIXTURE_DIR}/mini_image.png ${LOOT_DIR} flag"

# OSINT passes
assert_exit "osint_triage.sh (Image metadata)" 0 "bash ${PROJECT_ROOT}/modules/osint_triage.sh ${FIXTURE_DIR}/mini_image.png ${LOOT_DIR}"
assert_exit "osint_username.sh" 0 "bash ${PROJECT_ROOT}/modules/osint_username.sh admin ${LOOT_DIR}"
assert_exit "osint_infra.sh" 0 "bash ${PROJECT_ROOT}/modules/osint_infra.sh wikipedia.org ${LOOT_DIR} flag"
assert_exit "osint_wayback.sh" "0|2" "bash ${PROJECT_ROOT}/modules/osint_wayback.sh wikipedia.org ${LOOT_DIR}"

# Pwn tools
assert_exit "pwn_gadgets.sh" 0 "bash ${PROJECT_ROOT}/modules/pwn_gadgets.sh ${FIXTURE_DIR}/mini_elf ${LOOT_DIR} flag"
assert_exit "pwn_scaffold.sh" 0 "bash ${PROJECT_ROOT}/modules/pwn_scaffold.sh ${FIXTURE_DIR}/mini_elf ${LOOT_DIR} flag"

# Network extract, stats, zeek
assert_exit "network_extract.sh" 0 "bash ${PROJECT_ROOT}/modules/network_extract.sh ${FIXTURE_DIR}/mini_http.pcap ${LOOT_DIR} flag"
assert_exit "network_stats.sh" 0 "bash ${PROJECT_ROOT}/modules/network_stats.sh ${FIXTURE_DIR}/mini_http.pcap ${LOOT_DIR} flag"

# Run identify on usb.pcap first to trigger the USB capture flag in identify.out
bash "${PROJECT_ROOT}/modules/identify.sh" "${FIXTURE_DIR}/usb.pcap" "${LOOT_DIR}" >/dev/null 2>&1 || true
assert_exit "network_usb_hid.sh" 0 "bash ${PROJECT_ROOT}/modules/network_usb_hid.sh ${FIXTURE_DIR}/usb.pcap ${LOOT_DIR} flag"
assert_exit "network_zeek.sh" 0 "bash ${PROJECT_ROOT}/modules/network_zeek.sh ${FIXTURE_DIR}/mini_http.pcap ${LOOT_DIR} flag"

# Reverse Engineering
# Create packer_id.out so rev_disasm.sh/rev_trace.sh don't skip
echo "=== File Output ===" > "${LOOT_DIR}/packer_id.out"
assert_exit "rev_triage.sh" 0 "bash ${PROJECT_ROOT}/modules/rev_triage.sh ${FIXTURE_DIR}/mini_elf ${LOOT_DIR}"
assert_exit "rev_disasm.sh" 0 "bash ${PROJECT_ROOT}/modules/rev_disasm.sh ${FIXTURE_DIR}/mini_elf ${LOOT_DIR} flag"
assert_exit "rev_trace.sh" 0 "bash ${PROJECT_ROOT}/modules/rev_trace.sh ${FIXTURE_DIR}/mini_elf ${LOOT_DIR} flag"
# rev_fuzz.sh standalone: mini_elf has no afl-fuzz/honggfuzz-ready setup guaranteed, so this
# exercises the module's own skip/short-circuit contract (exit 2 when no fuzzer is found, or
# exit 0 if a fuzzer happens to be installed and completes a short run) rather than a full fuzz.
assert_exit "rev_fuzz.sh" "0|2" "bash ${PROJECT_ROOT}/modules/rev_fuzz.sh ${FIXTURE_DIR}/mini_elf ${LOOT_DIR} flag"
assert_exit "rev.sh" 0 "bash ${PROJECT_ROOT}/modules/rev.sh ${FIXTURE_DIR}/mini_elf ${LOOT_DIR} flag"

# Crypto hash checks
# Create a dummy md5 hash file
echo "098f6bcd4621d373cade4e832627b4f6" > "${FIXTURE_DIR}/hash.txt"
assert_exit "crypto_hash.sh" 0 "bash ${PROJECT_ROOT}/modules/crypto_hash.sh ${FIXTURE_DIR}/hash.txt ${LOOT_DIR} flag"

# Machine scans
assert_exit "machine_scan.sh" 0 "bash ${PROJECT_ROOT}/modules/machine_scan.sh 127.0.0.1:59999 ${LOOT_DIR} flag"
assert_exit "machine_cve.sh" 0 "bash ${PROJECT_ROOT}/modules/machine_cve.sh 127.0.0.1 ${LOOT_DIR} flag"
# Create a mock open port for machine_creds.sh to find so it doesn't skip
echo -e "PORT      STATE SERVICE VERSION\n80/tcp   open  http    Apache" > "${LOOT_DIR}/nmap.out"
assert_exit "machine_creds.sh" "0|1" "bash ${PROJECT_ROOT}/modules/machine_creds.sh 127.0.0.1 ${LOOT_DIR} flag"

# Create a mock open SMB port in nmap.out to test machine_smb_nfs.sh
echo -e "PORT      STATE SERVICE VERSION\n445/tcp   open  microsoft-ds Windows" > "${LOOT_DIR}/nmap.out"
assert_exit "machine_smb_nfs.sh" 0 "bash ${PROJECT_ROOT}/modules/machine_smb_nfs.sh 127.0.0.1 ${LOOT_DIR}"

# machine.sh dispatcher
assert_exit "machine.sh" 0 "bash ${PROJECT_ROOT}/modules/machine.sh 127.0.0.1 ${LOOT_DIR} flag"

echo ""
if [ "$errors" -eq 0 ]; then
    echo "All logic verification checks passed successfully!"
    exit 0
else
    echo "Some verification checks failed ($errors errors)."
    exit 1
fi
