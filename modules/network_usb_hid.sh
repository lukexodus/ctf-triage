#!/usr/bin/env bash
# modules/network_usb_hid.sh — TASK-NETWORK-004
#
# Reconstruct keystrokes from a USB packet capture.
#
# Usage:
#   network_usb_hid.sh <challenge> <loot_dir> [flag_prefix]
#
# Outputs: $2/usb_keystrokes.out
# Exit: 0 ok | 1 error | 2 skipped (not a USB capture or tools missing)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir>}"
OUT_FILE="${LOOT_DIR}/usb_keystrokes.out"

IDENTIFY_OUT="${LOOT_DIR}/identify.out"

# Check if identified as USB Packet Capture
if [[ ! -f "$IDENTIFY_OUT" ]] || ! grep -iq "USB Packet Capture Detected" "$IDENTIFY_OUT"; then
    exit 2
fi

log_info "network_usb_hid.sh: USB Packet Capture detected. Extracting HID keystrokes..."

if ! command -v tshark &> /dev/null; then
    log_warn "network_usb_hid.sh: tshark not found. Cannot extract USB data."
    echo "tshark is required for USB extraction." > "$OUT_FILE"
    exit 2
fi

PYTHON_SCRIPT="${SCRIPT_DIR}/../lib/usb_hid_parser.py"
if [[ ! -f "$PYTHON_SCRIPT" ]]; then
    log_error "network_usb_hid.sh: Missing lib/usb_hid_parser.py"
    exit 1
fi

echo "=== TASK-NETWORK-004: USB HID Keystroke Reconstruction ===" > "$OUT_FILE"
echo "Target: $CHALLENGE" >> "$OUT_FILE"
echo "Timestamp: $(date -u '+%Y-%m-%dT%H:%M:%SZ')" >> "$OUT_FILE"
echo "---------------------------------------------------------" >> "$OUT_FILE"

log_info "network_usb_hid.sh: Running tshark to extract HID payloads..."

# Field name varies based on wireshark version (usb.capdata vs usbhid.data vs usb.data)
FIELDS=(-e usb.capdata -e usbhid.data)
FILTER="usb.capdata || usbhid.data"
if tshark -G fields 2>/dev/null | grep -q -E $'\tusb\.data\t' 2>/dev/null; then
    FIELDS+=(-e usb.data)
    FILTER="${FILTER} || usb.data"
fi

set +e
HID_DATA=$(tshark -r "$CHALLENGE" -Y "$FILTER" -T fields "${FIELDS[@]}" 2>/dev/null | sed -e 's/^[[:space:]]*//' | grep -v '^$')
set -e

if [[ -z "$HID_DATA" ]]; then
    log_warn "network_usb_hid.sh: No HID capture data found in pcap."
    echo "[!] No HID capture data (usb.capdata / usbhid.data) found. Might not be a keyboard capture." >> "$OUT_FILE"
    exit 0
fi

echo "[*] Extracted Keystrokes:" >> "$OUT_FILE"
echo "$HID_DATA" | python3 "$PYTHON_SCRIPT" >> "$OUT_FILE"
echo "" >> "$OUT_FILE"
echo "---------------------------------------------------------" >> "$OUT_FILE"
echo "Note: Includes backspaces [BACKSPACE] and explicit modifier states." >> "$OUT_FILE"

log_success "network_usb_hid.sh: Keystrokes reconstructed. See $OUT_FILE"
exit 0
