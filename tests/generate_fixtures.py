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
    # Real partitioned disk image: MBR with one bootable FAT32 partition
    # (start sector 2048, standard 1 MiB alignment), formatted with an
    # ACTUAL FAT32 filesystem inside that partition (not just an empty
    # partition-table entry) — needed so mmls AND fls both succeed
    # against this fixture, exercising the real detect-then-list success
    # path rather than just "the tool ran without crashing." The 64 MiB
    # partition size is required: sizes below ~32-40 MiB produce a FAT32
    # filesystem that mkfs.vfat writes without refusing (only a warning)
    # but that sleuthkit's fls cannot recognize as a valid filesystem —
    # confirmed directly across a size sweep before choosing this value.
    #
    # Requires mkfs.vfat (from dosfstools) and losetup (from util-linux)
    # to format the partition region. Both are standard on Linux triage/
    # CTF boxes, but this is guarded with a try/except so fixture
    # generation for every OTHER fixture still succeeds even if either
    # is missing here, consistent with this file's existing pattern for
    # optional-tool fixtures (see make_mp4/make_elf above).
    path = os.path.join(FIXTURE_DIR, "mini_mbr.img")
    start_lba = 2048
    num_sectors = 131072  # 64 MiB partition
    total_sectors = start_lba + num_sectors

    def _partition_entry(status, ptype, start, count):
        return (
            bytes([status]) + b"\x00\x00\x00" + bytes([ptype]) + b"\x00\x00\x00"
            + struct.pack("<I", start) + struct.pack("<I", count)
        )

    entry1 = _partition_entry(0x80, 0x0C, start_lba, num_sectors)  # bootable FAT32 LBA
    mbr = (
        b"\x00" * 440          # boot code (unused)
        + b"\x00\x00\x00\x00"  # disk signature (unused)
        + b"\x00\x00"          # reserved
        + entry1
        + b"\x00" * 16 * 3     # 3 unused partition entries
        + b"\x55\xaa"          # boot signature
    )
    assert len(mbr) == 512

    try:
        with open(path, "wb") as f:
            f.write(mbr)
            # Sparse-extend to the full image size without writing every
            # zero byte explicitly (keeps the file small on disk; the
            # filesystem gets written into this region next).
            f.seek(total_sectors * 512 - 1)
            f.write(b"\x00")

        try:
            subprocess.run(
                ["mkfs.vfat", f"--offset={start_lba}", "-F", "32", path],
                capture_output=True, text=True, check=True,
            )
        except Exception:
            offset_bytes = start_lba * 512
            size_bytes = num_sectors * 512
            loop_dev = subprocess.run(
                ["losetup", "-f", "--show", "-o", str(offset_bytes),
                 "--sizelimit", str(size_bytes), path],
                capture_output=True, text=True, check=True,
            ).stdout.strip()
            try:
                subprocess.run(
                    ["mkfs.vfat", "-F", "32", loop_dev],
                    capture_output=True, text=True, check=True,
                )
            finally:
                subprocess.run(["losetup", "-d", loop_dev], capture_output=True)

        print(f"Generated partitioned MBR (FAT32 @ sector {start_lba}): {path}")
    except Exception as e:
        print(f"Failed to generate partitioned MBR via losetup/mkfs.vfat: {e}")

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

def make_telnet_pcap():
    # Make a valid Ethernet/IP/TCP PCAP containing a cleartext Telnet login session
    path = os.path.join(FIXTURE_DIR, "telnet_login.pcap")
    pcap_header = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    eth = struct.pack('>6s6sH', b'\x00'*6, b'\x00'*6, 0x0800)

    server_ip = b'\x0a\x00\x00\x01'
    client_ip = b'\x0a\x00\x00\x02'
    server_port = 23
    client_port = 1234

    packets_data = [
        # (src_ip, dst_ip, src_port, dst_port, seq, ack, payload)
        (server_ip, client_ip, server_port, client_port, 1, 1, b"login: "),
        (client_ip, server_ip, client_port, server_port, 1, 8, b"testuser\r\n"),
        (server_ip, client_ip, server_port, client_port, 8, 11, b"Password: "),
        (client_ip, server_ip, client_port, server_port, 11, 18, b"hunter2\r\n"),
    ]

    pcap_data = bytearray(pcap_header)
    for idx, (s_ip, d_ip, s_port, d_port, seq, ack, payload) in enumerate(packets_data):
        ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + 20 + len(payload), idx + 1, 0, 64, 6, 0, s_ip, d_ip)
        tcp = struct.pack('>HHIIBBHHH', s_port, d_port, seq, ack, 0x50, 0x18, 8192, 0, 0)
        pkt = eth + ip + tcp + payload
        pkt_header = struct.pack('<IIII', 1600000000 + idx, 0, len(pkt), len(pkt))
        pcap_data.extend(pkt_header + pkt)

    with open(path, "wb") as f:
        f.write(pcap_data)
    print(f"Generated Telnet PCAP: {path}")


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

def make_upx_elf():
    # Compile a small ELF and UPX-pack it for real, so rev.sh's TASK-REV-005
    # auto-unpack-and-re-triage path (unpack -> verify -> re-route) has a
    # genuine UPX-packed input to exercise end to end. Requires the real
    # `upx` binary; degrades gracefully (prints a message, does not raise)
    # if it isn't installed, matching this file's existing convention for
    # optional external tools (see make_wav()'s use of sox, make_mp4()'s
    # use of ffmpeg).
    c_path = os.path.join(FIXTURE_DIR, "upx_elf.c")
    raw_path = os.path.join(FIXTURE_DIR, "upx_elf_raw")
    packed_path = os.path.join(FIXTURE_DIR, "upx_elf_packed")

    c_code = """#include <stdio.h>
int main() {
    printf("hello from a upx-packed binary flag{upx_unpacked}\\n");
    return 0;
}
"""
    with open(c_path, "w") as f:
        f.write(c_code)

    try:
        subprocess.run(["gcc", "-static", "-o", raw_path, c_path], check=True)
    except Exception as e:
        print(f"Failed to compile base ELF for UPX fixture: {e}")
        return

    try:
        subprocess.run(
            ["upx", "-q", "-o", packed_path, raw_path],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        print(f"Generated UPX-packed ELF: {packed_path}")
    except Exception as e:
        print(f"Skipping UPX fixture (upx not available or packing failed): {e}")

def make_arch_mismatch_elf():
    # Compile a real, valid, STATICALLY-linked ELF, then patch its e_machine
    # field (offset 18, 2 bytes, little-endian) to EM_AARCH64 (183 / 0xB7).
    # Static linking is required: a dynamically-linked binary's `file` output
    # includes an interpreter path containing the substring "x86-64", which
    # would false-positive-match rev_trace.sh's own architecture-match regex
    # regardless of the patched e_machine value. This was confirmed
    # empirically before this fixture was written.
    c_path = os.path.join(FIXTURE_DIR, "arch_mismatch.c")
    raw_path = os.path.join(FIXTURE_DIR, "arch_mismatch_raw")
    patched_path = os.path.join(FIXTURE_DIR, "arch_mismatch_elf")

    c_code = """#include <stdio.h>
int main() {
    printf("hello from a mismatched-architecture binary\\n");
    return 0;
}
"""
    with open(c_path, "w") as f:
        f.write(c_code)

    try:
        subprocess.run(["gcc", "-static", "-o", raw_path, c_path], check=True)
        with open(raw_path, "rb") as f:
            data = bytearray(f.read())
        data[18:20] = (183).to_bytes(2, "little")  # EM_AARCH64
        with open(patched_path, "wb") as f:
            f.write(data)
        os.chmod(patched_path, 0o755)
        print(f"Generated architecture-mismatch ELF: {patched_path}")
    except Exception as e:
        print(f"Failed to generate architecture-mismatch fixture: {e}")

def make_missing_lib_elf():
    # Compile a binary that links against a small shared library at build
    # time, then delete that .so immediately after linking, so `ldd`
    # genuinely reports "not found" for it at test time (not a simulated
    # ldd output).
    lib_c_path = os.path.join(FIXTURE_DIR, "missing_lib_dep.c")
    lib_so_path = os.path.join(FIXTURE_DIR, "libmissingdep.so")
    bin_c_path = os.path.join(FIXTURE_DIR, "missing_lib_bin.c")
    bin_path = os.path.join(FIXTURE_DIR, "missing_lib_elf")

    lib_code = """int mystery_function(void) { return 42; }
"""
    bin_code = """#include <stdio.h>
int mystery_function(void);
int main() {
    printf("calling a function from a library that will be removed\\n");
    return mystery_function();
}
"""
    with open(lib_c_path, "w") as f:
        f.write(lib_code)
    with open(bin_c_path, "w") as f:
        f.write(bin_code)

    try:
        subprocess.run(
            ["gcc", "-shared", "-fPIC", "-o", lib_so_path, lib_c_path], check=True
        )
        subprocess.run(
            [
                "gcc", "-o", bin_path, bin_c_path,
                "-L" + FIXTURE_DIR, "-lmissingdep",
                "-Wl,-rpath," + FIXTURE_DIR,
            ],
            check=True,
        )
        os.remove(lib_so_path)
        print(f"Generated missing-shared-library ELF: {bin_path}")
    except Exception as e:
        print(f"Failed to generate missing-shared-library fixture: {e}")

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
    make_telnet_pcap()
    make_usb_pcap()
    make_elf()
    make_upx_elf()
    make_arch_mismatch_elf()
    make_missing_lib_elf()
