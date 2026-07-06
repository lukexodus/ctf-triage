#!/usr/bin/env python3
import sys

# HID Keyboard mapping (Standard USB HID table)
KEY_MAPPING = {
    4: 'a', 5: 'b', 6: 'c', 7: 'd', 8: 'e', 9: 'f', 10: 'g', 11: 'h',
    12: 'i', 13: 'j', 14: 'k', 15: 'l', 16: 'm', 17: 'n', 18: 'o', 19: 'p',
    20: 'q', 21: 'r', 22: 's', 23: 't', 24: 'u', 25: 'v', 26: 'w', 27: 'x',
    28: 'y', 29: 'z', 30: '1', 31: '2', 32: '3', 33: '4', 34: '5', 35: '6',
    36: '7', 37: '8', 38: '9', 39: '0', 40: '\n', 41: '[ESC]', 42: '[BACKSPACE]',
    43: '\t', 44: ' ', 45: '-', 46: '=', 47: '[', 48: ']', 49: '\\',
    51: ';', 52: "'", 53: '`', 54: ',', 55: '.', 56: '/', 57: '[CAPSLOCK]',
    79: '[RIGHT]', 80: '[LEFT]', 81: '[DOWN]', 82: '[UP]', 88: '[ENTER]'
}

SHIFT_MAPPING = {
    'a': 'A', 'b': 'B', 'c': 'C', 'd': 'D', 'e': 'E', 'f': 'F', 'g': 'G', 'h': 'H',
    'i': 'I', 'j': 'J', 'k': 'K', 'l': 'L', 'm': 'M', 'n': 'N', 'o': 'O', 'p': 'P',
    'q': 'Q', 'r': 'R', 's': 'S', 't': 'T', 'u': 'U', 'v': 'V', 'w': 'W', 'x': 'X',
    'y': 'Y', 'z': 'Z', '1': '!', '2': '@', '3': '#', '4': '$', '5': '%', '6': '^',
    '7': '&', '8': '*', '9': '(', '0': ')', '-': '_', '=': '+', '[': '{', ']': '}',
    '\\': '|', ';': ':', "'": '"', '`': '~', ',': '<', '.': '>', '/': '?'
}

def parse_usb_hid(input_data):
    out = ""
    lines = input_data.strip().split('\n')
    
    last_pressed = set()
    packet_count = 0
    valid_count = 0

    for line in lines:
        line = line.strip().replace(':', '')
        
        # Skip empty lines or multiple fields from tshark (split by tab)
        line = line.split('\t')[0] if '\t' in line else line

        if not line or len(line) < 16:
            continue
            
        packet_count += 1
        
        try:
            bytes_data = bytes.fromhex(line[:16])
        except ValueError:
            continue
            
        valid_count += 1
            
        modifier = bytes_data[0]
        keys = bytes_data[2:8]
        
        shift_pressed = bool(modifier & 0x02) or bool(modifier & 0x20)
        ctrl_pressed = bool(modifier & 0x01) or bool(modifier & 0x10)
        
        current_pressed = set(k for k in keys if k != 0)
        newly_pressed = current_pressed - last_pressed
        
        for k in newly_pressed:
            if k in KEY_MAPPING:
                char = KEY_MAPPING[k]
                if char.startswith('[') and len(char) > 1:
                    out += char
                else:
                    if shift_pressed:
                        char = SHIFT_MAPPING.get(char, char)
                    if ctrl_pressed:
                        out += f"[CTRL+{char.upper()}]"
                    else:
                        out += char
            else:
                out += f"[UNKNOWN_0x{k:02x}]"
                
        last_pressed = current_pressed
        
    if valid_count < packet_count:
        out += "\n\n[WARNING] Some HID packets were malformed or dropped. Reconstruction confidence is LOW in those sections."
        
    return out

if __name__ == '__main__':
    data = sys.stdin.read()
    if not data.strip():
        print("[!] No data received on stdin.")
        sys.exit(0)
    res = parse_usb_hid(data)
    print(res)
