#!/usr/bin/env python3
"""USB HID keyboard report reconstructor (raw token stream + resolved edited text)."""

import sys

# HID Keyboard mapping (Standard USB HID Usage Table)
KEY_MAPPING: dict[int, str] = {
    4: "a", 5: "b", 6: "c", 7: "d", 8: "e", 9: "f", 10: "g", 11: "h",
    12: "i", 13: "j", 14: "k", 15: "l", 16: "m", 17: "n", 18: "o", 19: "p",
    20: "q", 21: "r", 22: "s", 23: "t", 24: "u", 25: "v", 26: "w", 27: "x",
    28: "y", 29: "z", 30: "1", 31: "2", 32: "3", 33: "4", 34: "5", 35: "6",
    36: "7", 37: "8", 38: "9", 39: "0", 40: "\n", 41: "[ESC]", 42: "[BACKSPACE]",
    43: "\t", 44: " ", 45: "-", 46: "=", 47: "[", 48: "]", 49: "\\",
    51: ";", 52: "'", 53: "`", 54: ",", 55: ".", 56: "/", 57: "[CAPSLOCK]",
    74: "[HOME]", 76: "[DELETE]", 77: "[END]",
    79: "[RIGHT]", 80: "[LEFT]", 81: "[DOWN]", 82: "[UP]", 88: "[ENTER]",
}

SHIFT_MAPPING: dict[str, str] = {
    "a": "A", "b": "B", "c": "C", "d": "D", "e": "E", "f": "F", "g": "G", "h": "H",
    "i": "I", "j": "J", "k": "K", "l": "L", "m": "M", "n": "N", "o": "O", "p": "P",
    "q": "Q", "r": "R", "s": "S", "t": "T", "u": "U", "v": "V", "w": "W", "x": "X",
    "y": "Y", "z": "Z", "1": "!", "2": "@", "3": "#", "4": "$", "5": "%", "6": "^",
    "7": "&", "8": "*", "9": "(", "0": ")", "-": "_", "=": "+", "[": "{", "]": "}",
    "\\": "|", ";": ":", "'": '"', "`": "~", ",": "<", ".": ">", "/": "?",
}


def parse_usb_hid(input_data: str) -> str:
    raw_tokens: list[str] = []
    buf: list[str] = []
    cursor = 0
    caps_lock = False
    last_pressed: set[int] = set()
    packet_count = 0
    valid_count = 0

    for line in input_data.strip().split("\n"):
        line = line.split("\t")[0] if "\t" in line else line
        line = line.strip().replace(":", "")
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

        current_pressed = {k for k in keys if k != 0}
        newly_pressed = current_pressed - last_pressed

        for k in sorted(newly_pressed):
            if k not in KEY_MAPPING:
                raw_tokens.append(f"[UNKNOWN_0x{k:02x}]")
                continue

            base = KEY_MAPPING[k]
            if k == 57:  # CAPSLOCK
                caps_lock = not caps_lock
                raw_tokens.append(base)
            elif k == 42:  # BACKSPACE
                if ctrl_pressed:
                    raw_tokens.append("[CTRL+BACKSPACE]")
                    while cursor > 0 and buf[cursor - 1] in (" ", "\t"):
                        cursor -= 1
                        buf.pop(cursor)
                    if cursor > 0 and (buf[cursor - 1].isalnum() or buf[cursor - 1] == "_"):
                        while cursor > 0 and (buf[cursor - 1].isalnum() or buf[cursor - 1] == "_"):
                            cursor -= 1
                            buf.pop(cursor)
                    elif cursor > 0 and buf[cursor - 1] != "\n":
                        while cursor > 0 and not (
                            buf[cursor - 1].isalnum() or buf[cursor - 1] in ("_", " ", "\t", "\n")
                        ):
                            cursor -= 1
                            buf.pop(cursor)
                else:
                    raw_tokens.append(base)
                    if cursor > 0:
                        cursor -= 1
                        buf.pop(cursor)
            elif k == 76:  # DELETE
                raw_tokens.append(base)
                if cursor < len(buf):
                    buf.pop(cursor)
            elif k == 80:  # LEFT
                raw_tokens.append(base)
                if cursor > 0:
                    cursor -= 1
            elif k == 79:  # RIGHT
                raw_tokens.append(base)
                if cursor < len(buf):
                    cursor += 1
            elif k == 74:  # HOME
                raw_tokens.append(base)
                while cursor > 0 and buf[cursor - 1] != "\n":
                    cursor -= 1
            elif k == 77:  # END
                raw_tokens.append(base)
                while cursor < len(buf) and buf[cursor] != "\n":
                    cursor += 1
            elif k == 88:  # Keypad ENTER
                raw_tokens.append(base)
                buf.insert(cursor, "\n")
                cursor += 1
            elif base.startswith("[") and len(base) > 1:
                raw_tokens.append(base)
            else:
                char = base
                if "a" <= base <= "z":
                    if shift_pressed ^ caps_lock:
                        char = base.upper()
                elif shift_pressed:
                    char = SHIFT_MAPPING.get(base, base)

                if ctrl_pressed:
                    raw_tokens.append(f"[CTRL+{char.upper()}]")
                else:
                    raw_tokens.append(char)
                    buf.insert(cursor, char)
                    cursor += 1

        last_pressed = current_pressed

    resolved = "".join(buf)
    raw = "".join(raw_tokens)
    out = (
        "--- Resolved Text (Backspace / Ctrl+Backspace / CapsLock / Cursor applied) ---\n"
        f"{resolved}\n\n"
        "--- Raw Keystroke Stream ---\n"
        f"{raw}"
    )
    if valid_count < packet_count:
        out += "\n\n[WARNING] Some HID packets were malformed or dropped. Reconstruction confidence is LOW in those sections."
    return out


if __name__ == "__main__":
    data = sys.stdin.read()
    if not data.strip():
        print("[!] No data received on stdin.")
        sys.exit(0)
    print(parse_usb_hid(data))
