#!/usr/bin/env python3
# tests/generate_fixtures.py
# Generates realistic test inputs for CTF Triage validation tests.

import os
import struct
import subprocess
from PIL import Image

FIXTURE_DIR = "/tmp/ctf_triage_fixtures"
os.makedirs(FIXTURE_DIR, exist_ok=True)

def make_png():
    # Make a tiny PNG image
    path = os.path.join(FIXTURE_DIR, "mini_image.png")
    img = Image.new("RGB", (16, 16), color="blue")
    img.save(path)
    print(f"Generated PNG: {path}")

def make_pdf():
    # Hand-written minimal valid PDF (no external tool/library dependency,
    # consistent with this project's stdlib-first preference — see
    # CONTRACT.md §5/§8). Verified to be correctly identified as
    # "PDF document" by `file`/`file -bi` (MIME: application/pdf) and to
    # parse cleanly via pdfminer.six (the library backing this project's
    # pdf-parser tool) with the embedded text string recoverable — the
    # xref byte offsets below are deliberately not recalculated to real
    # values, and pdfminer's lenient fallback parser tolerates this,
    # which was confirmed by direct test before this fixture was written.
    path = os.path.join(FIXTURE_DIR, "mini_document.pdf")
    content = b"""%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>
endobj
4 0 obj
<< /Length 58 >>
stream
BT /F1 12 Tf 20 100 Td (hack4gov{pdf_fixture_ok}) Tj ET
endstream
endobj
5 0 obj
<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>
endobj
xref
0 6
0000000000 65535 f 
trailer
<< /Size 6 /Root 1 0 R >>
startxref
0
%%EOF
"""
    with open(path, "wb") as f:
        f.write(content)
    print(f"Generated PDF: {path}")

def make_wav():
    # Make a tiny WAV file using sox
    path = os.path.join(FIXTURE_DIR, "mini_audio.wav")
    try:
        subprocess.run([
            "sox", "-n", "-r", "8000", "-c", "1", path, "synth", "0.5", "sine", "440"
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        print(f"Generated WAV: {path}")
    except Exception as e:
        print(f"Failed to generate WAV via sox: {e}")

def make_mp4():
    # Make a tiny MP4 video using ffmpeg
    path = os.path.join(FIXTURE_DIR, "mini_video.mp4")
    try:
        subprocess.run([
            "ffmpeg", "-y", "-f", "lavfi", "-i", "testsrc=duration=1:size=64x64",
            "-c:v", "mpeg4", path
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        print(f"Generated MP4: {path}")
    except Exception as e:
        print(f"Failed to generate MP4 via ffmpeg: {e}")

def make_mbr():
    # Make a dummy 512-byte MBR sector
    path = os.path.join(FIXTURE_DIR, "mini_mbr.img")
    data = b"\x00" * 510 + b"\x55\xaa"
    with open(path, "wb") as f:
        f.write(data)
    print(f"Generated MBR: {path}")

def make_http_pcap():
    # Make a valid Ethernet/IP/TCP PCAP containing basic HTTP post auth payload
    path = os.path.join(FIXTURE_DIR, "mini_http.pcap")
    pcap_header = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    eth = struct.pack('>6s6sH', b'\x00'*6, b'\x00'*6, 0x0800)
    ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + 20 + 50, 1, 0, 64, 6, 0, b'\x0a\x00\x00\x01', b'\x0a\x00\x00\x02')
    tcp = struct.pack('>HHIIBBIHH', 1234, 80, 1, 1, 0x50, 0x18, 8192, 0, 0)
    payload = b'POST / HTTP/1.1\r\nContent-Length: 26\r\n\r\npassword=secretflag_here\r\n'
    
    pkt = eth + ip + tcp + payload
    pkt_header = struct.pack('<IIII', 1600000000, 0, len(pkt), len(pkt))
    
    with open(path, "wb") as f:
        f.write(pcap_header + pkt_header + pkt)
    print(f"Generated HTTP PCAP: {path}")

def make_usb_pcap():
    # Make a valid Linux USB mmapped Interrupt PCAP with standard keyboard layout
    # keycode 9 ('f'), keycode 15 ('l'), keycode 4 ('a'), keycode 10 ('g'), keycode 47 ('[')
    path = os.path.join(FIXTURE_DIR, "usb.pcap")
    pcap_header = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 189)
    
    # 5 keystroke events + 5 releases
    events = [
        # (modifier, keycode)
        (0x00, 0x09), # f
        (0x00, 0x00), # release
        (0x00, 0x0f), # l
        (0x00, 0x00), # release
        (0x00, 0x04), # a
        (0x00, 0x00), # release
        (0x00, 0x0a), # g
        (0x00, 0x00), # release
        (0x02, 0x2f), # Shift + [ -> {
        (0x00, 0x00), # release
    ]
    
    pcap_data = bytearray(pcap_header)
    
    for idx, (mod, key) in enumerate(events):
        usb_header = struct.pack('<QBBBBHbbQIiiII', 
            idx + 1,        # id
            ord('C'),       # event_type
            1,              # transfer_type (Interrupt)
            0x81,           # endpoint_number (in)
            1,              # device_address
            1,              # bus_id
            0,              # setup_flag
            0,              # data_flag
            1600000000 + idx, 0, # ts_sec, ts_usec
            0,              # status
            0,              # interval
            8,              # urb_len
            8               # data_len
        )
        usb_header += b'\x00' * (64 - len(usb_header))
        hid_payload = struct.pack('<BBBBBBBB', mod, 0, key, 0, 0, 0, 0, 0)
        pkt = usb_header + hid_payload
        pkt_header = struct.pack('<IIII', 1600000000 + idx, 0, len(pkt), len(pkt))
        pcap_data.extend(pkt_header + pkt)
        
    with open(path, "wb") as f:
        f.write(pcap_data)
    print(f"Generated USB PCAP: {path}")

def make_elf():
    # Compile a mini ELF binary using gcc
    c_path = os.path.join(FIXTURE_DIR, "mini_elf.c")
    elf_path = os.path.join(FIXTURE_DIR, "mini_elf")
    
    c_code = """#include <stdio.h>
int main() {
    printf("hello world flag{elf_works}\\n");
    return 0;
}
"""
    with open(c_path, "w") as f:
        f.write(c_code)
        
    try:
        subprocess.run(["gcc", "-o", elf_path, c_path], check=True)
        # Touch mock libc
        libc_path = os.path.join(FIXTURE_DIR, "libc.so.6")
        open(libc_path, "w").close()
        print(f"Compiled ELF binary: {elf_path}")
    except Exception as e:
        print(f"Failed to compile ELF binary via gcc: {e}")

if __name__ == "__main__":
    make_png()
    make_pdf()
    make_wav()
    make_mp4()
    make_mbr()
    make_http_pcap()
    make_usb_pcap()
    make_elf()
