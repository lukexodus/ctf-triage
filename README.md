# ctf-triage

A modular CLI triage and lead-generation framework for jeopardy-format CTF competitions. Given a challenge file, archive, URL, or `host:port`, `ctf-triage` identifies the artifact, runs curated category-specific tools in parallel, extracts nested bundles, watches outputs for flag patterns (and multi-layer encodings), and logs high-signal leads so you can focus on solving.

> **Scope & Safety Boundary:** `ctf-triage` is an enumeration and triage aid, **not** an auto-exploiter. It surfaces metadata, decoded chains, carved objects, credentials, gadgets, fuzz crashes, and symbolic-execution leads without weaponizing or auto-firing exploits against targets. See [`docs/CONTRACT.md`](docs/CONTRACT.md) (§9) for the full design boundary.

## Features

- **Interactive or Headless Orchestration ([`ctf.sh`](ctf.sh)):**
  - Two-level `fzf` category & focus-area picker for interactive use, or deterministic headless execution via `-c/--category` and `--hint`.
  - Automatic archive pre-extraction ([`lib/bundle_extract.sh`](lib/bundle_extract.sh)) with Zip Slip/symlink protection, encrypted-archive detection, and in-memory ZIP pseudo-encryption recovery ([`lib/zip_pseudo_check.py`](lib/zip_pseudo_check.py)).
  - Always-first file identification ([`modules/identify.sh`](modules/identify.sh)) via `file`, `exiftool`, `strings`, `binwalk`, and hashing.
- **Parallel Time-Boxed Runner ([`lib/runner.sh`](lib/runner.sh)):**
  - Runs independent sub-tools concurrently via GNU `parallel` (with single-job fast path), clean timeouts (`timeout --kill-after=5`), idempotent `.done/` sentinels for fast resume, and `--force` re-execution.
  - Strictly isolates tool working directories so artifacts never leak into your current directory.
- **Live Flag & Lead Watcher ([`lib/flaghunt.sh`](lib/flaghunt.sh) & [`lib/decode_chain.py`](lib/decode_chain.py)):**
  - Watches loot files for patterns in `config/flag_formats.txt`, recursively tests binary-safe decode chains (Base64/Base64URL/Base32/Base58/Base85, hex, URL, ROT13/Caesar, gzip/zlib, reverse), logs confirmed hits to `flags-found.log`, collects partial fragments in `flag_leads.out`, and dispatches optional desktop (`notify-send`) or webhook notifications ([`lib/notify.sh`](lib/notify.sh)).
- **10 Modular CTF Categories:** Covers Forensics, Stego, Crypto, Reverse Engineering, Pwn, Machine Enumeration, Web, Network/PCAP, OSINT, and Misc.

---

## Prerequisites & Setup

`ctf-triage` runs on Linux (tested on Arch Linux; supports `pacman` and `apt` package detection in [`bootstrap-check.sh`](bootstrap-check.sh)).

1. **Clone the repository:**
   ```bash
   git clone https://github.com/<your-username>/ctf-triage.git
   cd ctf-triage
   ```

2. **Check external CLI dependencies:**
   ```bash
   ./bootstrap-check.sh              # audit all Must-have, Should-have, and Stretch tools
   ./bootstrap-check.sh --install    # prompt to install missing packages (pacman / apt)
   ```
   A full tool manifest and live environment report are written to `bootstrap-report.txt`.

3. **Install Python dependencies (for LSB image decoding, cipher helpers, and optional `angr` symbolic execution):**
   ```bash
   pip install -r requirements.txt
   ```

4. **Set your competition flag format before starting:**
   Edit [`config/flag_formats.txt`](config/flag_formats.txt) with the competition's flag regex and `# prefix:` line (used as the default literal prefix when `$3` is omitted).

---

## Quick Start & Usage

### Interactive Mode (`fzf` Picker)

```bash
# Fully interactive (prompts for challenge path/target, category, and focus hint)
./ctf.sh

# Auto-derive loot/<challenge_name>/ and pick category via fzf
./ctf.sh ./challenge/mystery.png

# Explicit loot directory and literal flag prefix override
./ctf.sh ./challenge/mystery.png loot/mystery 'CTF{'

# Network / remote target
./ctf.sh 10.10.10.5:1337
./ctf.sh https://challenge.example.com:8080
```

### Headless Mode (Scriptable / Multi-Category)

```text
Usage: ./ctf.sh [options] [challenge] [loot_dir] [flag_prefix]

Options:
  -c, --category <list>   Headless dispatch (comma-separated or repeatable, e.g. stego,forensics)
      --hint <slug>       Focus-area sub-module filter (default: all)
      --force             Bypass .done/ sentinels and re-run sub-tools (sets RUNNER_FORCE=1)
      --no-flaghunt       Disable flaghunt.sh watcher/pass
  -h, --help              Show this help
```

**Examples:**

```bash
# Run both stego and forensics headlessly on an image
./ctf.sh -c stego,forensics ./mystery.png loot/mystery 'CTF{'

# Run only trailing-data stego analysis
./ctf.sh -c stego --hint trailing ./mystery.png

# Re-run crypto XOR sweep on a ciphertext, forcing past prior .done/ sentinels
./ctf.sh -c crypto --hint xor --force ./cipher.txt

# Triage a PCAP capture headlessly
./ctf.sh -c network,forensics ./capture.pcap
```

---

## Categories & `--hint` Focus Slugs

| Category Key | Module | Summary | Supported `--hint` Slugs |
|---|---|---|---|
| `forensics` | `modules/forensics.sh` | Carving, extraction, PDF/Office macros, disk/memory images, containers | `all`, `triage`, `carve`, `doc`, `image`, `container` |
| `stego` | `modules/stego.sh` | `zsteg`, `stego_lsb.py`, `stegseek`/`steghide`, spectrogram, trailing data, video | `all`, `lsb`, `steghide`, `audio`, `trailing`, `video` |
| `crypto` | `modules/crypto.sh` | Decode chains, classical ciphers, RSA/FactorDB, XOR sweep, hashes/JWT, archives, padding oracle, length extension | `all`, `decode`, `classical`, `rsa`, `xor`, `hash`, `archive`, `oracle`, `hashext` |
| `rev` | `modules/rev.sh` | Static triage (`checksec`, `strings`, UPX unpack), `radare2` disasm, `strace`/`ltrace`, fuzzing, lead scoring | `all`, `triage`, `disasm`, `trace`, `fuzz`, `score` |
| `pwn` | `modules/pwn.sh` | `checksec`, libc fingerprint, `pwninit`, `one_gadget`, `pwntools` scaffold, `angr` symbex, fmtstr heuristic | `all`, `setup`, `gadgets`, `scaffold`, `symbex`, `fmtstr`, `score` |
| `machine` | `modules/machine.sh` | Scoped `nmap` enumeration, `searchsploit` CVE lookup, default creds, SMB/NFS shares | `all`, `scan`, `cve`, `creds`, `smb_nfs` |
| `web` | `modules/web.sh` | `whatweb` fingerprinting, `ffuf` fuzzing, `nikto`/`wpscan`, `.git`/backup checks, param/GraphQL discovery | `all`, `fingerprint`, `fuzz`, `vuln`, `hidden`, `params`, `graphql` |
| `network` | `modules/network.sh` | `tshark` protocol/SYN-ACK/DNS stats, object/credential/ICMP carving, `zeek` logs, USB HID typing reconstruction | `all`, `stats`, `extract`, `zeek`, `usb_hid` |
| `osint` | `modules/osint.sh` | EXIF/GPS extraction, offline-safe OSINT prep, `whois`/`dig`/`crt.sh`, `sherlock`, Wayback snapshots | `all`, `triage`, `infra`, `username`, `wayback` |
| `misc` | `modules/misc.sh` | Kitchen-sink encoding sweep, hidden dotfiles/metadata, QR decoding & esolang heuristic | `all`, `kitchen`, `hidden`, `esoteric` |

> Each module under `modules/` and helper under `lib/` also implements the uniform `$1 <challenge> $2 <loot_dir> [$3 flag_prefix]` interface (see [`docs/CONTRACT.md`](docs/CONTRACT.md) §2) and returns standard exit codes: `0` = completed, `1` = error, `2` = skipped / not applicable / optional dependency missing.

---

## Output & Loot Layout

Every challenge run writes cleanly into `loot/<challenge_name>/` (or your explicit `<loot_dir>`):

```text
loot/<challenge_name>/
├── manifest.txt            # Target metadata, UTC timestamps, and phase exit codes
├── session.log             # Structured start/end/exit/duration log for all tools
├── identify.out            # First-pass file type, strings, EXIF, binwalk, and hashes
├── bundle_manifest.out     # Extracted archive member tree (when input is an archive)
├── extracted/              # Extracted archives, carved files, and recovered artifacts
├── <tool>.out              # Per-tool stdout/stderr output files
├── flag_leads.out          # Non-alerting partial flag/fragment leads discovered by flaghunt
└── .done/                  # Completion sentinels preventing redundant work on resume
```

Confirmed flag matches across runs are appended to `flags-found.log` in the repository root (or `$CTF_FLAGHUNT_ROOT/flags-found.log`).

---

## Configuration & Runtime Controls

- **[`config/flag_formats.txt`](config/flag_formats.txt):** Line-separated regex patterns matched by `flaghunt.sh`, plus `# prefix: <literal>` used as the default `$3` flag prefix.
- **[`config/wordlists.conf`](config/wordlists.conf):** Defaults to `CTF_DEEP_CRACK=0` (uses curated fast wordlists under `config/wordlists/` and a `120s` crack timeout). Set `CTF_DEEP_CRACK=1` to use system `rockyou.txt` with a `1800s` timeout.
- **[`config/notify.conf`](config/notify.conf):** Optional `WEBHOOK_URL` (Discord/Slack/ntfy) triggered alongside local `notify-send` alerts when a flag is found or a module errors.

Useful environment overrides:

| Variable | Default | Purpose |
|---|---|---|
| `CTF_DEEP_CRACK` | `0` | `1` switches archive/hash/stego cracking to `rockyou.txt` (`1800s` timeout) |
| `CRACK_TIMEOUT` | `120` | Override per-cracker timeout in seconds |
| `OSINT_ALLOW_UPLOAD` | `0` | `1` opts in to uploading images for reverse-image URL generation in `osint_triage.sh` (disabled by default to prevent accidental challenge leakage) |
| `ZSTEG_ALL` | `0` | `1` passes `--all` to `zsteg` (slower exhaustive LSB scan vs default fast scan) |
| `RUNNER_FORCE` | `0` | `1` ignores `.done/` sentinels (equivalent to `--force`) |
| `CTF_FLAGHUNT_ROOT` | repo root | Override directory holding `config/flag_formats.txt` and `flags-found.log` |

---

## Testing & Verification

Run the static/contract checks and content/adversarial tests from `/tmp` (or anywhere outside the repo) to verify zero CWD leakage:

```bash
# Static & contract gates + content/adversarial test suite
pytest -p no:sugar -v tests/test_contract_and_static.py tests/test_content_and_adversarial.py

# Existing bash module & integration test suites
for t in tests/test_all_modules.sh tests/test_adversarial_nmap.sh tests/test_logging.sh tests/test_notify.sh tests/test_web_fingerprint_validation.sh; do
    bash "$t"
done

# Optional static checks directly
shellcheck -S warning ctf.sh bootstrap-check.sh lib/*.sh modules/*.sh
mypy --ignore-missing-imports --follow-imports=skip lib/*.py
```

---

## Repository Layout

```text
ctf-triage/
├── ctf.sh                  Main orchestrator (interactive fzf + headless CLI)
├── bootstrap-check.sh      System tool audit & optional installer
├── requirements.txt        Python dependencies (Pillow, angr)
├── config/                 Flag patterns, notification webhook, wordlists config
├── modules/                Top-level category dispatchers and sub-modules
├── lib/                    Parallel runner, logging, notify, flaghunt, decoders, extractors
├── tests/                  Pytest static/contract/content suites & bash integration tests
├── docs/
│   ├── CONTRACT.md         Architecture, module I/O contract, and scope boundary
│   ├── DECISION-GUIDE.md   Competition triage workflow & troubleshooting guide
│   └── MASTER-TASKLIST.md  Task specifications and acceptance criteria
└── LICENSE                 MIT License
```

## License

Released under the [MIT License](LICENSE).
