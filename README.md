# ctf-triage

Personal triage/automation tool for jeopardy-format CTF competitions, built for hack4gov regionals prep. Given a challenge file or `host:port`, it categorizes it (interactively via `fzf`, or by argument) and dispatches to a category-specific module that runs the relevant CLI tools, watches for the flag, and gets out of the way.

*Epistemic labeling convention, matching `CONTRACT.md` §0: direct facts about this document set — file counts, what's on disk, what a script's own usage comment says — are stated plainly. Anything reasoned rather than directly checked is tagged `[Inference]`. Anything with no way to confirm it from here is tagged `[Unverified]`. A tag applies only to the sentence carrying it.*

## Table of Contents

- [L29–L40] Status: implemented, not just specced — Overview of the current implementation status and code verification details.
- [L41–L48] Read next, in order — Recommended reading order for companion docs like CONTRACT.md and MASTER-TASKLIST.md.
- [L49–L53] What this is (and isn't) — Scope boundary statement detailing the triage nature versus auto-solving limitations.
- [L54–L74] Directory layout (summary — `CONTRACT.md` §1 is authoritative) — Summary of the project's repository directories and key files.
- [L75–L193] Usage — Command-line syntax and argument mapping for the main orchestrator script.
  - [L96–L114] Category picker — fzf category menu keys, module filenames, and brief labels.
  - [L115–L135] Example invocations — Example commands showing interactive, semi-interactive, and custom flag-prefix runs.
  - [L136–L146] Checking your environment first — Pre-requisites checks for external CLI tools using the bootstrap script.
  - [L147–L163] Output layout per challenge — Directory structure, log paths, and generated files within the loot folder.
  - [L164–L175] Flag detection — Background watcher logic, polling intervals, and recursive decode-chain behaviors.
  - [L176–L185] Notifications — Desktop notify-send alerts and optional webhook integration instructions.
  - [L186–L189] Re-running against a challenge already in progress — Resume support, sentinel files, and the override force flag.
  - [L190–L193] Multi-file challenge bundles — Archive auto-extraction and pre-category identification for nested files.
- [L194–L198] Scope — Target environment details and assumptions regarding hack4gov regionals.
- [L199–L208] Current build priorities (59 tasks total) — Distribution and priority counts across implementation phases.
- [L209–L219] Open items — carried over from `MASTER-TASKLIST.md` — Outstanding questions and unverified tool assumptions to resolve.

---


## Status: implemented, not just specced

Earlier drafts of this README described the tool as design-only. That is no longer accurate. Directly checked against the files in this repository:

- `ctf.sh`, every file under `modules/`, and every file under `lib/` total **8,782 lines** of bash and Python (`wc -l` across `ctf.sh modules/*.sh lib/*.sh lib/*.py`).
- `ctf.sh` itself is 336 lines and contains a real category-dispatch table (`CAT_KEYS`/`CAT_MODULES`/`CAT_LABELS` parallel arrays) plus a precondition check that hard-fails with a clear message if `lib/logging.sh` or `lib/runner.sh` is missing, rather than failing silently.
- `bootstrap-report.txt` — the actual output of the task this project calls TASK-SETUP-001 — is dated `2026-07-03T03:41:54Z` and lists 65 tools, every one marked `[OK] PRESENT`, with a closing line: `Must-have tools missing: 0` / `Summary: All Must-have tools present.`

**[Unverified]** I have read the source of `ctf.sh` and one module (`crypto.sh`) directly and can confirm what they're written to do. I have not executed any module end-to-end against a real challenge file, and I have not run the test suite (`tests/test_logging.sh`, `tests/test_notify.sh`, `test_bulk.sh`). So: the documented interface below is a direct read of the code as written, not a confirmation that every acceptance criterion in `MASTER-TASKLIST.md` currently passes. Treat this guide as accurate to what's on disk, not as a test report.

`bootstrap-report.txt` is also a two-day-old snapshot as of this writing — **[Unverified]** whether the tool inventory on the actual machine still matches it exactly today.

## Read next, in order

1. **`docs/CONTRACT.md`** — the actual contract: directory layout, module interface, language choices, and the scope boundary this project holds to (§9). Read this first; everything else assumes it.
2. **`docs/MASTER-TASKLIST.md`** — the 59 planned tasks, one per file/behavior, each with acceptance criteria and its own assumptions/unverified-deps line.
3. **`AGENTS.md`** — a five-line pointer confirming both docs above have a table of contents, so you can jump to a section instead of reading top to bottom.

If anything below disagrees with those two files, they're right and this README is stale — it summarizes, it doesn't govern.

## What this is (and isn't)

- **Is:** a solo-use triage layer — thin bash wrappers around existing, unmodified CTF tools (`checksec`, `radare2`, `binwalk`, `zsteg`, `xortool`, `one_gadget`, and others), plus a handful of small Python components where bash genuinely can't do the job safely: binary-safe recursive decoding, frequency-scoring, pixel access, and symbolic execution via `angr`.
- **Isn't:** an autosolver. No component in this project takes a discovered weakness — a fuzz crash, a solved symbolic-execution state, a matched CVE — and constructs or fires a working exploit automatically. That step stays manual, on purpose, and the boundary doesn't move based on framing (competition prep, education, or otherwise). Full statement: `CONTRACT.md` §9.

## Directory layout (summary — `CONTRACT.md` §1 is authoritative)

```
ctf-triage/
├── docs/              CONTRACT.md, MASTER-TASKLIST.md
├── ctf.sh             orchestrator / fzf entrypoint (TASK-CORE-001)
├── config/            flag-format regex, optional webhook, bundled wordlists
├── modules/           one file per CTF category — identify, forensics, stego,
│                       crypto, rev, pwn, machine, web, network, osint, misc
├── lib/               shared bash + Python helpers: parallel runner, logging,
│                       flag watcher, notifier, decoders, fuzzing/symbex
│                       lead-gen, cross-category lead scoring
├── tests/              test_logging.sh, test_notify.sh
├── test_bulk.sh        standalone bulk_extractor smoke test
├── bootstrap-check.sh  runs the TASK-SETUP-001 dependency check
├── bootstrap-report.txt  most recent bootstrap-check.sh output (dated, see above)
└── loot/<challenge>/  per-challenge working directory, created at runtime
```

**[Unverified]** `requirements.txt`, named in `CONTRACT.md` §1 and §8 as covering Pillow and angr, was not found as a file in this repository listing. `bootstrap-report.txt`'s own notes say Pillow is importable either way and angr specifically needs `pip install angr` since it verified as NOT pacman-packaged — so the dependency itself is confirmed present on the checked machine, but the manifest file described in the contract doesn't appear to exist under that name here. Worth a direct check before relying on `requirements.txt` for a fresh-machine setup.

## Usage

All usage syntax below is copied directly from `ctf.sh`'s own header comment and dispatch code — not reconstructed from the contract or task list.

```
./ctf.sh                                — fully interactive (prompts for everything)
./ctf.sh <challenge>                    — auto loot dir, fzf category picker
./ctf.sh <challenge> <loot_dir>         — explicit loot dir, fzf category picker
./ctf.sh <challenge> <loot_dir> <pfx>   — fully specified, fzf category picker
```

Per the module interface contract (`CONTRACT.md` §2), which every module obeys regardless of bash or Python implementation:

```
$1 = challenge file path OR host:port/URL string
$2 = loot/working directory for this challenge   (default: loot/<challenge_name>/)
$3 = flag-format regex                             (optional; default: config/flag_formats.txt)
```

`ctf.sh` never calls a sub-tool directly — it only ever dispatches to a module (`modules/*.sh`) or a lib script, and the category can be changed mid-run without restarting.

### Category picker

Running `./ctf.sh` with no arguments, or with only a challenge argument, drops into an `fzf` picker over these ten categories (read directly from `ctf.sh`'s `CAT_KEYS`/`CAT_LABELS` arrays):

| Key | Module | Label (as written in `ctf.sh`) |
|---|---|---|
| `forensics` | `forensics.sh` | Forensics — carving, extraction, PDF/Office, disk/memory image, encrypted containers |
| `stego` | `stego.sh` | Steganography — zsteg, stegseek, audio spectrogram, trailing data |
| `crypto` | `crypto.sh` | Cryptography — encoding chain, classical ciphers, RSA, XOR, hash/JWT |
| `rev` | `rev.sh` | Reverse Engineering — static triage, r2 disasm, dynamic trace, fuzzing |
| `pwn` | `pwn.sh` | — see `MASTER-TASKLIST.md` Phase 6 for full task breakdown |
| `machine` | `machine.sh` | — see `MASTER-TASKLIST.md` Phase 7 |
| `web` | `web.sh` | — see `MASTER-TASKLIST.md` Phase 8 |
| `network` | `network.sh` | — see `MASTER-TASKLIST.md` Phase 9 |
| `osint` | `osint.sh` | — see `MASTER-TASKLIST.md` Phase 10 |
| `misc` | `misc.sh` | — see `MASTER-TASKLIST.md` Phase 11 |

**[Unverified]** I only viewed the first ~60 lines of `ctf.sh`, which is where the `pwn`/`machine`/`web`/`network`/`osint`/`misc` labels are truncated in what I read — I did not confirm their exact label text the same way I did for the first four. The key names and module filenames themselves are confirmed via the `CAT_KEYS`/`CAT_MODULES` arrays.

### Example invocations

Based directly on the documented `$1 $2 $3` contract and `ctf.sh`'s own usage block — **[Inference]**, since these exact command lines were not run and observed by me, only assembled from the documented syntax:

```bash
# Fully interactive — prompts for challenge path, loot dir, category, everything
./ctf.sh

# Point at a file, let fzf pick the category, auto-create loot dir
./ctf.sh ./challenge_files/mystery.bin

# Point at a host:port target instead of a file
./ctf.sh 10.10.10.5:1337

# Explicit loot directory
./ctf.sh ./challenge_files/mystery.bin loot/mystery

# Fully specified, including a non-default flag-format regex
./ctf.sh ./challenge_files/mystery.bin loot/mystery 'hack4gov\{[A-Za-z0-9_\-]{4,}\}'
```

### Checking your environment first

Per `TASK-SETUP-001`, `bootstrap-check.sh` queries the live system for every tool named anywhere in the task list and writes `bootstrap-report.txt` (present/missing/version/package-manager, one line per tool). Non-zero exit if any Must-have-tier tool is missing. It does not auto-install anything by default; an `--install` switch exists for that, opt-in only, per `MASTER-TASKLIST.md`'s TASK-SETUP-001 non-goals.

```bash
./bootstrap-check.sh              # check only
./bootstrap-check.sh --install    # check, then offer to install anything missing
```

The most recent run (`bootstrap-report.txt`, 2026-07-03) reported all 65 checked tools present and all Must-have tools satisfied — see the Status section above for the exact closing lines and the caveat about how current that snapshot still is.

### Output layout per challenge

Every module writes into `loot/<challenge-name>/`, created by `ctf.sh` before any module runs:

- `$2/<tool-name>.out` — each sub-tool's own stdout/stderr, one file per tool, per `CONTRACT.md` §2. A module may run several sub-tools in parallel via `lib/runner.sh`; each still gets its own output file.
- `$2/extracted/` — any extracted or decoded artifacts, per the module interface contract's stated side-effect location.
- `$2/session.log` — timestamped start/end events per sub-tool, written by `lib/logging.sh`, greppable across challenges with `rg`.
- `flags-found.log` (repo root, not per-challenge) — confirmed flag matches from `flaghunt.sh`, each with challenge name, file, and matched string.

Module exit codes, per `CONTRACT.md` §2:

| Exit | Meaning |
|---|---|
| `0` | Ran to completion. Does **not** by itself mean a flag was found — `flaghunt.sh` checks that separately and asynchronously. |
| `1` | The tool ran and reported an error. |
| `2` | Skipped — not applicable (e.g. a file-only module handed a `host:port`, or a `TASK-SETUP-001` dependency is missing). |

### Flag detection

`flaghunt.sh` runs as a background watcher over the whole `loot/` tree, matching every new or changed file against the regex(es) in `config/flag_formats.txt`, and additionally runs `lib/decode_chain.py` against anything that looks encoded rather than plaintext before re-checking. It does not care which module or language produced a file. On a match, it appends to `flags-found.log` and triggers `lib/notify.sh`.

`config/flag_formats.txt` currently contains one placeholder regex:

```
hack4gov\{[A-Za-z0-9_\-]{4,}\}
```

**[Inference]**, carried over directly from `CONTRACT.md` §4: this is a `name{...}`-convention placeholder, not a confirmed hack4gov format — swap it for the real one from the challenge portal at competition start.

### Notifications

`lib/notify.sh` fires `notify-send` locally on a flaghunt match or a module exit code of `1`. If `WEBHOOK_URL` is set in `config/notify.conf`, it additionally posts there; if unset, it no-ops silently on that part — this is optional, not required for the tool to function.

```bash
# config/notify.conf
WEBHOOK_URL=""    # optional — e.g. a personal Discord DM webhook or ntfy.sh topic
                  # for alerts when stepping away from the machine. Blank = disabled.
```

### Wordlists

By default, password cracking modules (crypto, stego, forensics) use a small curated wordlist (`config/wordlists/fast_passwords.txt`) and a hard 120-second timeout to keep triage fast. If you are willing to let the script hang for much longer, you can opt in to using full system wordlists (like `rockyou.txt`):

```bash
# config/wordlists.conf
CTF_DEEP_CRACK=0   # Set to 1 to fall back to system rockyou.txt and increase timeouts to 30 mins
```

### Re-running against a challenge already in progress

Per `TASK-CORE-008` (`MASTER-TASKLIST.md` Phase 1), `runner.sh` supports resume/idempotent re-runs via a completion sentinel per sub-tool (written only on confirmed success, not merely because an output file exists). **[Confirmed]** `runner.sh` genuinely supports a `--force` flag that bypasses sentinels, but only when `runner.sh` is invoked directly in its own "PARALLEL BATCH" mode — `--force` is NOT currently exposed as a `./ctf.sh` command-line flag, and `ctf.sh`'s own module dispatch uses `runner.sh`'s "SIMPLE DISPATCH" mode, which does not have per-tool sentinel logic at all. In practice, there is currently no way to force a re-run of a sentinel-skipped sub-tool through the normal `./ctf.sh` workflow: either delete the relevant file(s) under that challenge's `.done/` directory manually, or invoke `lib/runner.sh` directly with `--force`, bypassing `ctf.sh`.

### Multi-file challenge bundles

Per `TASK-CORE-009`, if `$1` is a recognized archive (`.zip`/`.tar`/`.tar.gz`/`.7z`/`.rar`), it's auto-extracted and `identify.sh` is run against every extracted member, not just the top-level archive, landing in `$2/extracted/` with a `$2/bundle_manifest.out` summary. Nested archives are extracted one additional level, not unbounded. **[Unverified]**, same caveat as above — this reflects `lib/bundle_extract.sh`'s documented purpose per the task list; not directly re-read in this pass beyond confirming the file exists.

## Scope

- Target: hack4gov regionals, jeopardy format, solo use, full internet access assumed on the competition machine. All three are stated directly by the project owner, not inferred here.
- Everything else about hack4gov's actual environment is **[Unverified]** — there is no access to hack4gov's rules document from this document set.

## Current build priorities (59 tasks total)

| Tier | Count | Meaning (`CONTRACT.md` §7) |
|---|---|---|
| Must-have | 18 | Build even if regionals is days away |
| Should-have | 32 | Build if there's a normal prep runway |
| Stretch | 9 | Cut first under time pressure |

Full per-task breakdown, acceptance criteria, and recommended-model tags: `MASTER-TASKLIST.md`. The twelve phases, in order: Core Backbone, Forensics, Steganography, Cryptography, Reverse Engineering, Binary Exploitation, Machine Exploitation, Web Exploitation, Network Traffic Analysis, OSINT, Misc, and Phase 12 (Mobile/Blockchain/Cloud/IoT — deliberately deferred, not built, per that phase's own text).

## Open items — carried over from `MASTER-TASKLIST.md`

The task list's own "Open items for sign-off" section (7 items) is the authoritative list. Restated here only at the summary level — read that section directly for full detail:

1. **[Speculation]** Whether "Machine exploitation" (Phase 7) means host/service-level exploitation, as this project assumes, or something else in hack4gov's own terms.
2. The flag-format placeholder needs swapping for the real one at competition start.
3. The bash/Python language split (`CONTRACT.md` §5) is a stated design decision, flagged as worth a second look, not a default assumed correct.
4. Two specific **[Unverified]** tool-existence claims worth a five-minute check: the current `binwalk -E` entropy flag, and whether a standard classical-cipher-solving package already exists (would replace `TASK-CRYPTO-002`'s custom implementation).
5. Priority tiers were assigned by estimated automation value versus build cost, not against any known hack4gov deadline.
6. **[Unverified]** The Option-C scope decision (fuzzing/symbex lead-gen, v0.3) rests on two unanswered prerequisite questions — prep time remaining, and any first-hand signal on hack4gov's own past pwn/rev challenges. Without them, `TASK-REV-004`/`TASK-PWN-004`'s payoff is **[Speculation]** drawn from other competitions' writeups, not hack4gov specifically.
7. **[Unverified]** The v0.5 "comprehensive" pass (13 added tasks) was requested on the premise that all 46 prior tasks were already complete — a premise that could not be verified from the planning documents alone. Separately verified in this pass: the code backing those (and the other) tasks does in fact exist on disk in substantial, non-stub form — see the Status section above — though that is a check of code presence and line count, not a confirmation that all 46 (or 59) tasks individually meet their acceptance criteria.
