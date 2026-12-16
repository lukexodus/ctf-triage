"""
tests/test_content_and_adversarial.py

Content-asserting ground-truth tests AND adversarial/lifecycle fault-injection tests.
Every test runs from an isolated temporary CWD and asserts:
  - Zero files leaked into caller CWD.
  - Planted ground-truth flags/leads are actually extracted, decoded, and caught.
  - Hostile filenames, Zip Slip, corrupted files, missing optional tools,
    sentinel resume/--force, and timeout/SIGINT process-tree cleanup all behave safely.
"""

import base64
import gzip
import os
import pathlib
import shutil
import signal
import struct
import subprocess
import time
import zipfile

import pytest
from PIL import Image, PngImagePlugin

REPO = pathlib.Path(__file__).resolve().parent.parent


def _setup_flaghunt_root(base: pathlib.Path, pattern: str = r"H4G\{[^}]+\}") -> pathlib.Path:
    fh_root = base / "fh_root"
    (fh_root / "config").mkdir(parents=True, exist_ok=True)
    (fh_root / "config" / "flag_formats.txt").write_text(pattern + "\n", encoding="utf-8")
    return fh_root


def _run_flaghunt_once(loot: pathlib.Path, fh_root: pathlib.Path, cwd: pathlib.Path, prefix: str = "H4G{") -> str:
    res = subprocess.run(
        [
            "bash",
            str(REPO / "lib/flaghunt.sh"),
            "--loot",
            str(loot),
            "--root",
            str(fh_root),
            "--flag-prefix",
            prefix,
            "--once",
        ],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res.returncode == 0, f"flaghunt failed: {res.stderr}"
    flog = fh_root / "flags-found.log"
    return flog.read_text(encoding="utf-8") if flog.exists() else ""


def _build_synthetic_pcap(path: pathlib.Path, icmp_chunks: list[bytes], synack_port: int, dns_name: str) -> None:
    """Build a minimal valid PCAP (Ethernet/IPv4) with ICMP echo chunks, a TCP SYN-ACK, and a DNS query."""

    def ip_checksum(hdr: bytes) -> int:
        if len(hdr) % 2:
            hdr += b"\x00"
        s = sum(struct.unpack(f"!{len(hdr)//2}H", hdr))
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return (~s) & 0xFFFF

    def wrap_eth_ip(proto: int, src: bytes, dst: bytes, payload: bytes) -> bytes:
        eth = b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + b"\x08\x00"
        total_len = 20 + len(payload)
        ip_no_ck = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, proto, 0, src, dst)
        ck = ip_checksum(ip_no_ck)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, proto, ck, src, dst)
        return eth + ip + payload

    packets: list[bytes] = []
    src_ip = bytes([10, 0, 0, 1])
    dst_ip = bytes([10, 0, 0, 2])

    # 1. ICMP Echo Request (type=8, code=0) packets carrying flag chunks
    for seq, chunk in enumerate(icmp_chunks, 1):
        icmp_no_ck = struct.pack("!BBHHH", 8, 0, 0, 0x1337, seq) + chunk
        ck = ip_checksum(icmp_no_ck)
        icmp = struct.pack("!BBHHH", 8, 0, ck, 0x1337, seq) + chunk
        packets.append(wrap_eth_ip(1, src_ip, dst_ip, icmp))

    # 2. TCP SYN-ACK from 10.0.0.2:synack_port -> 10.0.0.1:54321
    tcp = struct.pack("!HHIIBBHHH", synack_port, 54321, 1000, 2000, 0x50, 0x12, 65535, 0, 0)
    packets.append(wrap_eth_ip(6, dst_ip, src_ip, tcp))

    # 3. UDP DNS query for dns_name
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in dns_name.split(".")) + b"\x00"
    dns = struct.pack("!HHHHHH", 0xABCD, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    udp = struct.pack("!HHHH", 55555, 53, 8 + len(dns), 0) + dns
    packets.append(wrap_eth_ip(17, src_ip, dst_ip, udp))

    with open(path, "wb") as fh:
        # Global PCAP header (little-endian, Ethernet linktype=1)
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for idx, pkt in enumerate(packets, 1):
            fh.write(struct.pack("<IIII", 1700000000 + idx, 0, len(pkt), len(pkt)))
            fh.write(pkt)


# ── Content-Asserting Ground-Truth Tests ──────────────────────────────────────


def test_identify_clean_cwd_and_outputs(tmp_path: pathlib.Path) -> None:
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot"
    cwd.mkdir()
    img_path = tmp_path / "sample.png"
    Image.new("RGB", (32, 32), color="red").save(img_path)

    res = subprocess.run(
        ["bash", str(REPO / "modules/identify.sh"), str(img_path), str(loot), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert list(cwd.iterdir()) == [], f"identify.sh leaked files into CWD: {list(cwd.iterdir())}"
    assert (loot / "identify.out").is_file()
    assert (loot / "binwalk_entropy.png").is_file()
    assert "PNG image" in (loot / "identify.out").read_text(encoding="utf-8")


def test_stego_comment_and_trailing_first_run(tmp_path: pathlib.Path) -> None:
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot"
    cwd.mkdir()
    fh_root = _setup_flaghunt_root(tmp_path)

    img_path = tmp_path / "planted.png"
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Comment", "H4G{comment_flag_ok}")
    Image.new("RGB", (32, 32), color="blue").save(img_path, pnginfo=meta)
    # Append trailing flag after PNG IEND
    with open(img_path, "ab") as fh:
        fh.write(b"\nH4G{trailing_flag_ok}\n")

    # Run identify.sh then stego.sh (WITHOUT running forensics.sh first!)
    r_id = subprocess.run(
        ["bash", str(REPO / "modules/identify.sh"), str(img_path), str(loot), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert r_id.returncode == 0
    r_st = subprocess.run(
        ["bash", str(REPO / "modules/stego.sh"), str(img_path), str(loot), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert r_st.returncode == 0, r_st.stderr
    assert list(cwd.iterdir()) == []

    zsteg_txt = (loot / "zsteg.out").read_text(encoding="utf-8")
    assert "H4G{comment_flag_ok}" in zsteg_txt
    assert "\r" not in zsteg_txt

    trailing_txt = (loot / "trailing_data.out").read_text(encoding="utf-8")
    assert "H4G{trailing_flag_ok}" in trailing_txt

    flags_log = _run_flaghunt_once(loot, fh_root, cwd)
    assert "H4G{comment_flag_ok}" in flags_log
    assert "H4G{trailing_flag_ok}" in flags_log


@pytest.mark.skipif(shutil.which("steghide") is None, reason="steghide not installed")
def test_stego_steghide_empty_passphrase(tmp_path: pathlib.Path) -> None:
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot"
    cwd.mkdir()
    jpg = tmp_path / "cover.jpg"
    secret = tmp_path / "secret.txt"
    # Noisy 256x256 image ensures sufficient JPEG DCT coefficient capacity for steghide
    img = Image.frombytes("RGB", (256, 256), os.urandom(256 * 256 * 3))
    img.save(jpg, format="JPEG", quality=95)
    secret.write_text("H4G{empty_pass_steghide}\n", encoding="utf-8")

    emb = subprocess.run(
        ["steghide", "embed", "-cf", str(jpg), "-ef", str(secret), "-p", "", "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert emb.returncode == 0, emb.stderr

    res = subprocess.run(
        ["bash", str(REPO / "modules/stego_steghide.sh"), str(jpg), str(loot), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res.returncode == 0
    assert "H4G{empty_pass_steghide}" in (loot / "stegseek.out").read_text(encoding="utf-8")
    assert list(cwd.iterdir()) == []


def test_crypto_nested_decode_and_flaghunt(tmp_path: pathlib.Path) -> None:
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot"
    cwd.mkdir()
    fh_root = _setup_flaghunt_root(tmp_path)

    payload = base64.b64encode(gzip.compress(b"H4G{nested_b64_gz_ok}").hex().encode("ascii"))
    ch = tmp_path / "nested.txt"
    ch.write_bytes(payload)

    res = subprocess.run(
        ["bash", str(REPO / "modules/crypto.sh"), str(ch), str(loot), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert "H4G{nested_b64_gz_ok}" in (loot / "decode_chain.out").read_text(encoding="utf-8")
    flags_log = _run_flaghunt_once(loot, fh_root, cwd)
    assert "H4G{nested_b64_gz_ok}" in flags_log
    assert list(cwd.iterdir()) == []


def test_crypto_base64_xor_sweep(tmp_path: pathlib.Path) -> None:
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot"
    cwd.mkdir()
    plaintext = b"H4G{b64_xor_sweep_ok}"
    xored = bytes(b ^ 0x5A for b in plaintext)
    ch = tmp_path / "b64xor.txt"
    ch.write_text(base64.b64encode(xored).decode("ascii") + "\n", encoding="utf-8")

    res = subprocess.run(
        ["bash", str(REPO / "modules/crypto.sh"), str(ch), str(loot), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    xor_out = (loot / "xor_sweep_fallback.out").read_text(encoding="utf-8")
    assert "H4G{b64_xor_sweep_ok}" in xor_out
    assert list(cwd.iterdir()) == []


def test_pseudo_encrypted_zip_in_memory_recovery(tmp_path: pathlib.Path) -> None:
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot"
    cwd.mkdir()
    fh_root = _setup_flaghunt_root(tmp_path)

    zp = tmp_path / "pseudo.zip"
    with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("flag.txt", "H4G{pseudo_zip_cleared_ok}\n")

    # Set fake encryption bit (0x0001) in both LFH (+6) and CDH (+8)
    raw = bytearray(zp.read_bytes())
    lfh = raw.find(b"PK\x03\x04")
    cdh = raw.find(b"PK\x01\x02")
    assert lfh != -1 and cdh != -1
    raw[lfh + 6] |= 0x01
    raw[cdh + 8] |= 0x01
    zp.write_bytes(bytes(raw))
    orig_bytes = zp.read_bytes()

    res = subprocess.run(
        ["bash", str(REPO / "lib/bundle_extract.sh"), str(zp), str(loot), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    # Original ZIP must NEVER be mutated
    assert zp.read_bytes() == orig_bytes
    assert (loot / "identify.out").is_file()
    flags_log = _run_flaghunt_once(loot, fh_root, cwd)
    assert "H4G{pseudo_zip_cleared_ok}" in flags_log
    assert list(cwd.iterdir()) == []


def test_real_encrypted_zip_fast_no_bloat(tmp_path: pathlib.Path) -> None:
    """Synthetic AES-256 encrypted ZIP: bundle fails fast, identify.out exists, crypto runs cleanly without bogus RSA/classical output."""
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot"
    build_dir = tmp_path / "build"
    cwd.mkdir()
    build_dir.mkdir()

    secret_payload = build_dir / "secret.txt"
    secret_payload.write_text("H4G{aes_zip_unbreakable_test}\n", encoding="utf-8")
    final_zip = tmp_path / "encrypted_aes.zip"
    zres = subprocess.run(
        ["7z", "a", "-tzip", "-mem=AES256", "-pUnCrAcKaBlE_N0tInW0rdl1st", str(final_zip), "secret.txt"],
        cwd=build_dir,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert zres.returncode == 0, zres.stderr

    b_res = subprocess.run(
        ["bash", str(REPO / "lib/bundle_extract.sh"), str(final_zip), str(loot), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert b_res.returncode != 0, "Encrypted ZIP must not silently exit 0"
    assert (loot / "identify.out").is_file(), "Top-level identify.out must still exist"

    env = os.environ.copy()
    env["CTF_DEEP_CRACK"] = "0"
    c_res = subprocess.run(
        ["bash", str(REPO / "modules/crypto.sh"), str(final_zip), str(loot), "H4G{"],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert c_res.returncode == 0
    assert (loot / "archive_crack.out").is_file()
    assert not (loot / "classical_cipher.out").exists()
    assert not (loot / "factordb.out").exists()
    assert list(cwd.iterdir()) == []


def test_network_icmp_synack_dns_recovery(tmp_path: pathlib.Path) -> None:
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot"
    cwd.mkdir()
    fh_root = _setup_flaghunt_root(tmp_path)

    pcap = tmp_path / "synth.pcap"
    _build_synthetic_pcap(
        pcap,
        icmp_chunks=[b"H4G{icmp_", b"tunnel_", b"rebuilt_ok}"],
        synack_port=8443,
        dns_name="exfil-chunk1.c2-example.test",
    )

    res = subprocess.run(
        ["bash", str(REPO / "modules/network.sh"), str(pcap), str(loot), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert "H4G{icmp_tunnel_rebuilt_ok}" in (loot / "icmp_payloads.out").read_text(encoding="utf-8")
    assert "10.0.0.2:8443" in (loot / "tshark_stats.out").read_text(encoding="utf-8")
    assert "exfil-chunk1.c2-example.test" in (loot / "dns_queries.out").read_text(encoding="utf-8")

    flags_log = _run_flaghunt_once(loot, fh_root, cwd)
    assert "H4G{icmp_tunnel_rebuilt_ok}" in flags_log
    assert list(cwd.iterdir()) == []


@pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc not installed")
def test_rev_pwn_fmtstr_and_lead_score_wiring(tmp_path: pathlib.Path) -> None:
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot"
    cwd.mkdir()

    src = tmp_path / "vuln.c"
    elf = tmp_path / "vuln"
    src.write_text(
        '#include <stdio.h>\n'
        '#include <string.h>\n'
        'void win(void) { puts("H4G{pwn_win_fn}"); }\n'
        'int main(int argc, char **argv) {\n'
        '    char buf[64];\n'
        '    if (argc > 1) { strcpy(buf, argv[1]); printf(buf); }\n'
        '    return 0;\n'
        '}\n',
        encoding="utf-8",
    )
    cc = subprocess.run(
        ["gcc", "-O0", "-fno-stack-protector", "-no-pie", str(src), "-o", str(elf)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cc.returncode == 0, cc.stderr

    # Run rev_triage + rev_disasm + pwn_fmtstr + lead_score via pwn.sh (focusing setup/fmtstr/score)
    r_rev = subprocess.run(
        ["bash", str(REPO / "modules/rev_triage.sh"), str(elf), str(loot)],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert r_rev.returncode == 0
    r_dis = subprocess.run(
        ["bash", str(REPO / "modules/rev_disasm.sh"), str(elf), str(loot), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert r_dis.returncode == 0

    r_fmt = subprocess.run(
        ["bash", str(REPO / "modules/pwn_fmtstr.sh"), str(elf), str(loot), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert r_fmt.returncode == 0, r_fmt.stderr
    fmt_txt = (loot / "fmtstr_heuristic.out").read_text(encoding="utf-8")
    assert "Dangerous function imports detected" in fmt_txt
    assert "strcpy" in fmt_txt or "printf" in fmt_txt
    assert "unknown flag: --file" not in fmt_txt

    r_score = subprocess.run(
        ["bash", str(REPO / "modules/lead_score.sh"), str(elf), str(loot), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert r_score.returncode == 0
    assert "win" in (loot / "leads_ranked.out").read_text(encoding="utf-8")
    assert list(cwd.iterdir()) == []


def test_ctf_headless_mode_and_focus_hint(tmp_path: pathlib.Path) -> None:
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot"
    cwd.mkdir()
    fh_root = _setup_flaghunt_root(tmp_path)

    img = tmp_path / "tail_only.png"
    Image.new("RGB", (16, 16), color="white").save(img)
    with open(img, "ab") as fh:
        fh.write(b"\nH4G{headless_focus_ok}\n")

    env = os.environ.copy()
    env["CTF_FLAGHUNT_ROOT"] = str(fh_root)
    res = subprocess.run(
        ["bash", str(REPO / "ctf.sh"), "--category", "stego", "--hint", "trailing", str(img), str(loot), "H4G{"],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert (loot / "trailing_data.out").is_file()
    assert not (loot / "zsteg.out").exists(), "Focus hint 'trailing' should skip zsteg"
    assert "H4G{headless_focus_ok}" in (fh_root / "flags-found.log").read_text(encoding="utf-8")
    assert list(cwd.iterdir()) == []


# ── Adversarial & Lifecycle Fault-Injection Tests ─────────────────────────────


def test_hostile_filenames_no_command_injection(tmp_path: pathlib.Path) -> None:
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    sentinel_name = "ctf_inj_sentinel"
    assert not (cwd / sentinel_name).exists()
    assert not (tmp_path / sentinel_name).exists()

    base_png = tmp_path / "base.png"
    Image.new("RGB", (16, 16), color="black").save(base_png)

    hostile_names = [
        f"$(touch {sentinel_name}).png",
        "space 'sq' \"dq\".png",
        "%2f_weird.png",
        "-dash.png",
    ]
    for idx, fname in enumerate(hostile_names):
        ch = tmp_path / fname
        shutil.copy2(base_png, ch)
        loot = tmp_path / f"loot_{idx}"
        for mod in ("identify.sh", "forensics.sh", "stego.sh", "misc.sh"):
            res = subprocess.run(
                ["bash", str(REPO / "modules" / mod), str(ch), str(loot), "H4G{"],
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            assert res.returncode in (0, 2), f"{mod} failed on {fname!r}: rc={res.returncode} err={res.stderr}"
            assert not (cwd / sentinel_name).exists() and not (tmp_path / sentinel_name).exists(), (
                f"COMMAND INJECTION triggered by {mod} on {fname!r}!"
            )
        assert list(cwd.iterdir()) == [], f"CWD leak on {fname!r}: {list(cwd.iterdir())}"


def test_zip_slip_blocked_by_bundle_extract(tmp_path: pathlib.Path) -> None:
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot"
    cwd.mkdir()
    evil_target = tmp_path / "ctf_zipslip_evil.txt"
    assert not evil_target.exists()

    zp = tmp_path / "zipslip.zip"
    with zipfile.ZipFile(zp, "w") as zf:
        zf.writestr("../../ctf_zipslip_evil.txt", "pwned")

    res = subprocess.run(
        ["bash", str(REPO / "lib/bundle_extract.sh"), str(zp), str(loot), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res.returncode == 1
    assert not evil_target.exists(), "Zip Slip path traversal succeeded!"
    assert list(cwd.iterdir()) == []


def test_corrupted_and_zero_byte_inputs_no_crash(tmp_path: pathlib.Path) -> None:
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    samples = {
        "empty.bin": b"",
        "trunc.png": b"\x89PNG\r\n\x1a\n\x00\x00\x00",
        "trunc.pcap": b"\xd4\xc3\xb2\xa1\x02\x00",
    }
    for name, data in samples.items():
        ch = tmp_path / name
        ch.write_bytes(data)
        loot = tmp_path / f"loot_{name}"
        for mod in ("identify.sh", "stego.sh", "network.sh", "crypto.sh"):
            res = subprocess.run(
                ["bash", str(REPO / "modules" / mod), str(ch), str(loot), "H4G{"],
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert res.returncode in (0, 1, 2)
            assert "syntax error" not in res.stderr.lower()
            assert "unbound variable" not in res.stderr.lower()
    assert list(cwd.iterdir()) == []


def test_masked_optional_tools_degrade_to_exit_2(tmp_path: pathlib.Path) -> None:
    """When optional tools (zeek, sherlock, tshark) are absent from PATH, modules exit 2 cleanly."""
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot"
    min_bin = tmp_path / "min_bin"
    cwd.mkdir()
    min_bin.mkdir()

    # Symlink only core POSIX utilities needed by bash/logging/realpath/file
    for tool in ("bash", "env", "dirname", "basename", "realpath", "mkdir", "date", "uname", "file", "grep", "sed", "awk", "tr", "cut", "cat", "rm", "mktemp", "head", "tail", "wc", "sort", "find"):
        src = shutil.which(tool)
        if src:
            os.symlink(src, min_bin / tool)

    env = {"PATH": str(min_bin), "HOME": str(tmp_path)}
    pcap = tmp_path / "dummy.pcap"
    _build_synthetic_pcap(pcap, [b"hi"], 80, "a.test")

    for mod, arg in [
        ("network_zeek.sh", str(pcap)),
        ("network_stats.sh", str(pcap)),
        ("osint_username.sh", "testuser"),
    ]:
        res = subprocess.run(
            ["bash", str(REPO / "modules" / mod), arg, str(loot), "H4G{"],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert res.returncode == 2, f"{mod} should degrade to exit 2 when tool missing; got {res.returncode}: {res.stderr}"


def test_runner_sentinel_resume_vs_force(tmp_path: pathlib.Path) -> None:
    loot = tmp_path / "loot"
    loot.mkdir()
    counter = tmp_path / "count.txt"
    counter.write_text("0\n", encoding="utf-8")
    jobs = tmp_path / "jobs.tsv"
    jobs.write_text(
        f"10\tmust\t{loot}/myjob.out\tbash -c 'n=$(cat {counter}); echo $((n+1)) > {counter}; echo ran'\n",
        encoding="utf-8",
    )

    # Run 1: executes
    r1 = subprocess.run(["bash", str(REPO / "lib/runner.sh"), "--loot", str(loot), str(jobs)], check=False)
    assert r1.returncode == 0
    assert counter.read_text().strip() == "1"
    assert (loot / ".done" / "myjob").is_file()

    # Run 2: skipped via .done sentinel in < 0.5s
    t0 = time.monotonic()
    r2 = subprocess.run(["bash", str(REPO / "lib/runner.sh"), "--loot", str(loot), str(jobs)], check=False)
    dt = time.monotonic() - t0
    assert r2.returncode == 0
    assert counter.read_text().strip() == "1"
    assert dt < 1.0

    # Run 3: --force re-executes
    r3 = subprocess.run(["bash", str(REPO / "lib/runner.sh"), "--force", "--loot", str(loot), str(jobs)], check=False)
    assert r3.returncode == 0
    assert counter.read_text().strip() == "2"

    # Run 4: RUNNER_FORCE=1 env re-executes
    env = os.environ.copy()
    env["RUNNER_FORCE"] = "1"
    r4 = subprocess.run(["bash", str(REPO / "lib/runner.sh"), "--loot", str(loot), str(jobs)], env=env, check=False)
    assert r4.returncode == 0
    assert counter.read_text().strip() == "3"


def test_timeout_and_sigint_leave_zero_orphans(tmp_path: pathlib.Path) -> None:
    loot = tmp_path / "loot"
    loot.mkdir()
    pid_file = tmp_path / "child.pid"
    jobs = tmp_path / "timeout_job.tsv"
    # Spawn a long-lived child sleep inside a 2s-timed runner job
    jobs.write_text(
        f"2\tmust\t{loot}/sleeper.out\tsleep 60 & echo $! > {pid_file}; wait\n",
        encoding="utf-8",
    )

    r = subprocess.run(
        ["bash", str(REPO / "lib/runner.sh"), "--loot", str(loot), str(jobs)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert r.returncode == 1
    assert "TIMED OUT" in (loot / "sleeper.out").read_text(encoding="utf-8")
    assert pid_file.is_file()
    child_pid = int(pid_file.read_text().strip())
    time.sleep(0.3)
    # Child sleep process must be dead (not orphaned)
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)

    # Test flaghunt.sh SIGINT cleanup leaves zero running process
    fh_root = _setup_flaghunt_root(tmp_path)
    proc = subprocess.Popen(
        ["bash", str(REPO / "lib/flaghunt.sh"), "--loot", str(loot), "--root", str(fh_root), "--interval", "1"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.5)
    proc.send_signal(signal.SIGINT)
    proc.communicate(timeout=5)
    with pytest.raises(ProcessLookupError):
        os.kill(proc.pid, 0)


def test_crypto_archive_fcrackzip_long_wordlist_and_hostile_name(tmp_path: pathlib.Path) -> None:
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot_zipcrypto"
    build_dir = tmp_path / "build"
    cwd.mkdir()
    build_dir.mkdir()

    payload = build_dir / "flag.txt"
    payload.write_text("H4G{zipcrypto_ok}\n", encoding="utf-8")

    hostile_zip = tmp_path / "$(touch fcrackzip_inj_sentinel) hostile name.zip"
    zres = subprocess.run(
        ["zip", "-q", "-P", "secret", str(hostile_zip), "flag.txt"],
        cwd=build_dir,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert zres.returncode == 0, zres.stderr

    env = os.environ.copy()
    env["CTF_DEEP_CRACK"] = "0"
    res = subprocess.run(
        ["bash", str(REPO / "modules/crypto_archive.sh"), str(hostile_zip), str(loot), "H4G{"],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    crack_out = (loot / "archive_crack.out").read_text(encoding="utf-8")
    assert "PASSWORD FOUND" in crack_out
    assert "secret" in crack_out
    assert "Using John the Ripper" not in crack_out
    assert "buffer overflow" not in crack_out.lower()
    assert "terminated by signal" not in res.stderr.lower()
    assert not (cwd / "fcrackzip_inj_sentinel").exists()
    assert not (tmp_path / "fcrackzip_inj_sentinel").exists()
    assert list(cwd.iterdir()) == []

    final_zip = tmp_path / "aes_encrypted_fallback.zip"
    zres_aes = subprocess.run(
        ["7z", "a", "-tzip", "-mem=AES256", "-pUnCrAcKaBlE_N0tInW0rdl1st", str(final_zip), "flag.txt"],
        cwd=build_dir,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert zres_aes.returncode == 0, zres_aes.stderr

    loot_final = tmp_path / "loot_final"
    res_final = subprocess.run(
        ["bash", str(REPO / "modules/crypto_archive.sh"), str(final_zip), str(loot_final), "H4G{"],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert res_final.returncode == 0, res_final.stderr
    final_out = (loot_final / "archive_crack.out").read_text(encoding="utf-8")
    assert "buffer overflow" not in final_out.lower()
    assert "terminated by signal" not in res_final.stderr.lower()
    assert list(cwd.iterdir()) == []


def test_kali_binwalk_v2_and_bootstrap_apt_compat(tmp_path: pathlib.Path) -> None:
    """Verify Kali/Debian compatibility: binwalk v2.3.4 entropy fallback + apt-mapped bootstrap report."""
    cwd = tmp_path / "cwd"
    loot_id = tmp_path / "loot_id"
    loot_for = tmp_path / "loot_for"
    fake_bin = tmp_path / "fake_bin"
    cwd.mkdir()
    fake_bin.mkdir()

    # Fake Kali binwalk 2.3.4: lacks --log, rejects non-int -l, writes <basename>.png on -E -J
    fake_bw = fake_bin / "binwalk"
    fake_bw.write_text(
        "#!/usr/bin/env python3\n"
        "import os, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "if '--help' in args:\n"
        "    print('Binwalk v2.3.4\\n  -E, --entropy  Calculate file entropy\\n  -J, --save  Save plot as PNG\\n  -N, --nplot  Do not generate plot')\n"
        "    sys.exit(0)\n"
        "if '-l' in args:\n"
        "    sys.stderr.write('error: -l requires integer log level\\n')\n"
        "    sys.exit(1)\n"
        "target = args[-1]\n"
        "if '-E' in args and '-J' in args:\n"
        "    pathlib.Path(os.path.basename(target) + '.png').write_bytes(b'PNG_V2_PLOT')\n"
        "    print('DECIMAL       HEXADECIMAL     ENTROPY')\n"
        "    sys.exit(0)\n"
        "print('DECIMAL       HEXADECIMAL     DESCRIPTION')\n",
        encoding="utf-8",
    )
    fake_bw.chmod(0o755)

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"KALI_BINWALK_TEST_" * 16)

    env_bw = os.environ.copy()
    env_bw["PATH"] = f"{fake_bin}:{env_bw['PATH']}"

    r_id = subprocess.run(
        ["bash", str(REPO / "modules/identify.sh"), str(sample), str(loot_id), "H4G{"],
        cwd=cwd,
        env=env_bw,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert r_id.returncode == 0, r_id.stderr
    assert (loot_id / "binwalk_entropy.png").is_file()
    assert (loot_id / "binwalk_entropy.png").read_bytes() == b"PNG_V2_PLOT"
    assert list(cwd.iterdir()) == []

    env_for = env_bw.copy()
    env_for["CTF_FOCUS"] = "triage"
    r_for = subprocess.run(
        ["bash", str(REPO / "modules/forensics.sh"), str(sample), str(loot_for), "H4G{"],
        cwd=cwd,
        env=env_for,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert r_for.returncode == 0, r_for.stderr
    assert (loot_for / "binwalk_entropy.png").is_file()
    assert list(cwd.iterdir()) == []

    # Fake apt-only PATH (no pacman) -> bootstrap-check.sh must emit apt: package names
    apt_bin = tmp_path / "apt_bin"
    apt_bin.mkdir()
    for tool in (
        "bash", "env", "dirname", "basename", "realpath", "mkdir", "date", "uname",
        "timeout", "grep", "sed", "awk", "tr", "cut", "cat", "head", "tail", "wc",
        "sort", "python3", "rm",
    ):
        src = shutil.which(tool)
        if src:
            os.symlink(src, apt_bin / tool)
    fake_apt = apt_bin / "apt-get"
    fake_apt.write_text("#!/bin/sh\necho 'apt 2.9.0 (amd64)'\n", encoding="utf-8")
    fake_apt.chmod(0o755)

    report = tmp_path / "kali-bootstrap.txt"
    subprocess.run(
        ["bash", str(REPO / "bootstrap-check.sh"), "--report", str(report)],
        cwd=cwd,
        env={"PATH": str(apt_bin), "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    rep_txt = report.read_text(encoding="utf-8")
    assert "Pkg Mgr   : apt 2.9.0" in rep_txt
    for expected in ("apt:tshark", "apt:libimage-exiftool-perl", "apt:p7zip-full", "apt:dnsutils", "apt:libnotify-bin"):
        assert expected in rep_txt, f"Missing Kali apt mapping {expected} in bootstrap report"
    assert "pacman:" not in rep_txt


def _hid_pkt(mod: int, key: int) -> str:
    return f"{mod:02x}00{key:02x}0000000000"


def test_usb_hid_resolved_text_backspace_ctrl_capslock(tmp_path: pathlib.Path) -> None:
    """usb_hid_parser.py resolves Shift, CapsLock, Backspace, and Ctrl+Backspace cleanly."""
    # Type: "junk " -> Ctrl+Backspace -> CapsLock ON -> "h4g" ("H4G") -> CapsLock OFF ->
    # Shift+[ ("{") -> "St" -> Ctrl+Backspace (must stop at '{'!) ->
    # "hi" + "x" + Backspace + "d_ok" -> Shift+] ("}")
    pkts = [
        _hid_pkt(0, 13), _hid_pkt(0, 24), _hid_pkt(0, 17), _hid_pkt(0, 14),  # junk
        _hid_pkt(0, 44),                                                      # space
        _hid_pkt(0, 25), _hid_pkt(0, 4), _hid_pkt(0, 7),                      # bad
        _hid_pkt(1, 42),                                                      # Ctrl+Backspace -> deletes "bad"
        _hid_pkt(0, 42),                                                      # Backspace -> deletes trailing space
        _hid_pkt(1, 42),                                                      # Ctrl+Backspace -> deletes "junk"
        _hid_pkt(0, 57),                                                      # CapsLock ON
        _hid_pkt(0, 11), _hid_pkt(0, 33), _hid_pkt(0, 10),                   # H4G
        _hid_pkt(0, 57),                                                      # CapsLock OFF
        _hid_pkt(2, 47),                                                      # Shift+[ -> {
        _hid_pkt(2, 22), _hid_pkt(0, 23),                                     # St
        _hid_pkt(1, 42),                                                      # Ctrl+Backspace -> deletes "St", keeps "{"
        _hid_pkt(0, 11), _hid_pkt(0, 12), _hid_pkt(0, 27),                    # hix
        _hid_pkt(0, 42),                                                      # Backspace -> hi
        _hid_pkt(0, 7), _hid_pkt(2, 45),                                      # d_
        _hid_pkt(0, 21), _hid_pkt(0, 8), _hid_pkt(0, 22), _hid_pkt(0, 18),    # reso
        _hid_pkt(0, 15), _hid_pkt(0, 25), _hid_pkt(0, 8), _hid_pkt(0, 7),     # lved
        _hid_pkt(2, 45), _hid_pkt(0, 18), _hid_pkt(0, 14),                    # _ok
        _hid_pkt(2, 48),                                                      # Shift+] -> }
    ]
    # Add zero-release frames between keystrokes so repeated keys/modifiers release
    stream = "\n".join(line for p in pkts for line in (p, "0000000000000000")) + "\n"
    res = subprocess.run(
        ["python3", str(REPO / "lib/usb_hid_parser.py")],
        input=stream,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert "H4G{hid_resolved_ok}" in res.stdout


def test_decode_chain_binary_decimal_octal_escaped_hex(tmp_path: pathlib.Path) -> None:
    """decode_chain.py decodes binary ASCII, decimal ASCII, octal ASCII, and escaped hex."""
    flag = "H4G{dec0de_all}"
    b_vals = flag.encode("ascii")

    samples = [
        " ".join(f"{b:08b}" for b in b_vals),
        " ".join(str(b) for b in b_vals),
        " ".join(f"{b:03o}" for b in b_vals),
        "".join(f"\\{b:03o}" for b in b_vals),
        "".join(f"\\x{b:02x}" for b in b_vals),
        "".join(f"\\{b:02x}" for b in b_vals),
    ]
    for idx, payload in enumerate(samples):
        f = tmp_path / f"sample_{idx}.txt"
        f.write_text(payload, encoding="utf-8")
        res = subprocess.run(
            ["python3", str(REPO / "lib/decode_chain.py"), str(f)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert res.returncode == 0, f"Sample {idx} failed ({payload}): {res.stderr}"
        assert flag in res.stdout, f"Sample {idx} decoded to {res.stdout!r}, expected {flag}"


def test_misc_esoteric_brainfuck_and_extracted_qr(tmp_path: pathlib.Path) -> None:
    """misc_esoteric.sh decodes Brainfuck in extracted members, caps infinite loops, and scans extracted QR images."""
    cwd = tmp_path / "cwd"
    loot = tmp_path / "loot"
    ext = loot / "extracted"
    fake_bin = tmp_path / "fake_bin"
    cwd.mkdir()
    ext.mkdir(parents=True)
    fake_bin.mkdir()

    # Valid Brainfuck program printing "H4G{bf_ok}"
    bf_prog = "".join("+" * ord(c) + ".>" for c in "H4G{bf_ok}")
    (ext / "secret_bf.txt").write_text(bf_prog + "\n", encoding="utf-8")
    # Infinite loop Brainfuck inside another file -> must terminate cleanly within step cap
    (ext / "loop_bf.txt").write_text("+++++++++++++++++++++[+].", encoding="utf-8")

    # Extracted PNG scanned by mocked zbarimg
    img = ext / "qr_extracted.png"
    Image.new("RGB", (24, 24), color="white").save(img)
    zbar = fake_bin / "zbarimg"
    zbar.write_text("#!/bin/sh\necho 'QR-Code:H4G{qr_extracted_ok}'\n", encoding="utf-8")
    zbar.chmod(0o755)

    archive_dummy = tmp_path / "dummy.txt"
    archive_dummy.write_text("wrapper file", encoding="utf-8")

    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env['PATH']}"
    res = subprocess.run(
        ["bash", str(REPO / "modules/misc_esoteric.sh"), str(archive_dummy), str(loot)],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    eso = (loot / "esolang_check.out").read_text(encoding="utf-8")
    assert "H4G{bf_ok}" in eso
    assert "QR-Code:H4G{qr_extracted_ok}" in (loot / "zbarimg.out").read_text(encoding="utf-8")
    assert list(cwd.iterdir()) == []


def test_bundle_extract_mega_zip_and_network_carve_dedup(tmp_path: pathlib.Path) -> None:
    """bundle_extract caps deep identify on mega-ZIPs and network_extract deduplicates + length-caps carved objects."""
    cwd = tmp_path / "cwd"
    loot_zip = tmp_path / "loot_zip"
    loot_net = tmp_path / "loot_net"
    cwd.mkdir()

    mega_zip = tmp_path / "mega.zip"
    with zipfile.ZipFile(mega_zip, "w") as zf:
        for i in range(60):
            body = "H4G{mega_zip_member_55}\n" if i == 55 else f"decoy_{i}\n"
            zf.writestr(f"dir_{i:03d}/file_{i:03d}.txt", body)

    res = subprocess.run(
        ["bash", str(REPO / "lib/bundle_extract.sh"), str(mega_zip), str(loot_zip), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert (loot_zip / "extracted/depth1/dir_055/file_055.txt").is_file()
    manifest = (loot_zip / "bundle_manifest.out").read_text(encoding="utf-8")
    assert "deep identify cap" in manifest
    assert len(list((loot_zip / "members").iterdir())) <= 10

    # Synthetic HTTP PCAP with duplicate objects + >200-char URI filename
    def _cksum(data: bytes) -> int:
        if len(data) % 2:
            data += b"\x00"
        s = sum(struct.unpack(f"!{len(data)//2}H", data))
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return (~s) & 0xFFFF

    def _ipv4_tcp_packet(s_ip: str, d_ip: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes) -> bytes:
        eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
        sb = bytes(int(x) for x in s_ip.split("."))
        db = bytes(int(x) for x in d_ip.split("."))
        tcp_no = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + payload
        pseudo = struct.pack("!4s4sBBH", sb, db, 0, 6, len(tcp_no))
        tck = _cksum(pseudo + tcp_no)
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, tck, 0) + payload
        ip_no = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, sb, db)
        ick = _cksum(ip_no)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, ick, sb, db)
        return eth + ip + tcp

    pcap = tmp_path / "http_dups.pcap"
    pkts = []
    long_uri = "a" * 210 + ".txt"
    for port, uri, body in [
        (41001, "/dup1.txt", b"SAME_DUP_BODY_12345"),
        (41002, "/dup2.txt", b"SAME_DUP_BODY_12345"),
        (41003, f"/{long_uri}", b"H4G{long_carved_ok}"),
    ]:
        syn = _ipv4_tcp_packet("10.0.0.1", "10.0.0.2", port, 80, 1000, 0, 0x02, b"")
        sa = _ipv4_tcp_packet("10.0.0.2", "10.0.0.1", 80, port, 2000, 1001, 0x12, b"")
        req = f"GET {uri} HTTP/1.1\r\nHost: test\r\n\r\n".encode()
        resp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body
        p_req = _ipv4_tcp_packet("10.0.0.1", "10.0.0.2", port, 80, 1001, 2001, 0x18, req)
        p_resp = _ipv4_tcp_packet("10.0.0.2", "10.0.0.1", 80, port, 2001, 1001 + len(req), 0x18, resp)
        fin = _ipv4_tcp_packet("10.0.0.2", "10.0.0.1", 80, port, 2001 + len(resp), 1001 + len(req), 0x11, b"")
        pkts.extend([syn, sa, p_req, p_resp, fin])

    hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    chunks = [hdr]
    for idx, pkt in enumerate(pkts):
        chunks.append(struct.pack("<IIII", 1700000000 + idx, 0, len(pkt), len(pkt)) + pkt)
    pcap.write_bytes(b"".join(chunks))

    r_net = subprocess.run(
        ["bash", str(REPO / "modules/network_extract.sh"), str(pcap), str(loot_net), "H4G{"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    assert r_net.returncode == 0, r_net.stderr
    assert "File name too long" not in r_net.stderr
    summary = (loot_net / "extracted/carved_objects_summary.out").read_text(encoding="utf-8")
    assert "Total unique objects: 2" in summary
    assert list(cwd.iterdir()) == []
