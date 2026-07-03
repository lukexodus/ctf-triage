# ctf-triage — Master Task List

**Companion doc:** `CONTRACT.md` — read that first. This list assumes its interface, directory layout, language-choice table, and labeling conventions.
**Total tasks:** 46 — 1 bootstrap + 7 core-backbone + 38 spread across all 10 named categories. (v0.3: +3 tasks — TASK-REV-004, TASK-PWN-004, TASK-CORE-007 — added for the Option-C fuzzing/symbex lead-generation scope. See CONTRACT.md §9.)
**Legend:** Must-have / Should-have / Stretch — see CONTRACT.md §7. Where a task's "Assumptions" line just says "per CONTRACT.md §0," no task-specific surprise applies beyond the standard unverified-tool-name caveat.
**Recommended model** *(added v0.4)*: one of Gemini Flash High / Gemini Pro High / Sonnet Thinking / Opus Thinking per task — rubric in CONTRACT.md §10. **[Unverified]/[Inference], stated once here rather than 46 times:** this is a reasoned complexity/stakes judgment, not a benchmarked comparison between these four specific model configurations on this kind of work — treat each line as a starting default, not a settled fact.

---

## Table of Contents

- [L36–L152] Phase 1 — Core Backbone — Core infrastructure tasks defining the dependency check, orchestrator, universal triage, process parallelization, logging, flag watcher, and notification scripts.
  - [L38–L51] TASK-SETUP-001 — Dependency bootstrap & check — Validates CLI tool availability and versions, producing a bootstrap report to resolve unverified package manager dependencies.
  - [L52–L65] TASK-CORE-001 — ctf.sh orchestrator — Main interactive CLI entry point dispatching category choices to specific modules via fzf selections.
  - [L66–L79] TASK-CORE-002 — identify.sh — Fast universal triage script running basic type, exif, binwalk scans, and hash checks on files.
  - [L80–L93] TASK-CORE-003 — runner.sh — Shared library executing sub-tool processes in parallel with timeouts and aggregated exit statuses.
  - [L94–L107] TASK-CORE-004 — logging.sh — Timestamped logger writing module operations to stdout and session log files for post-run greppability.
  - [L108–L121] TASK-CORE-005 — flaghunt.sh — Background watcher polling loot directories to regex-match flag patterns, calling recursive decoding for encodings.
  - [L122–L135] TASK-CORE-006 — notify.sh — Sends desktop notifications and optional webhooks on flag matches or module execution errors.
  - [L136–L152] TASK-CORE-007 — Cross-category lead scoring *(added v0.3)* — Aggregates and ranks triage, fuzzing, and symbolic execution results into a prioritized list of findings.
- [L153–L212] Phase 2 — Forensics — Signature carving, file extraction, PDF/Office document analysis, and Sleuthkit/Volatility3 disk and memory image triage.
- [L213–L272] Phase 3 — Steganography — Zsteg and Python bit-plane tools, stegseek passphrase brute-forcing, audio spectrogram rendering, and trailing data analysis.
- [L273–L346] Phase 4 — Cryptography — Recursive encoding decoder, Vigenere/classical cipher scoring solvers, RsaCtfTool weak-key attacks, xortool multi-key XOR, and JWT/hash cracking.
- [L347–L407] Phase 5 — Reverse Engineering — UPX/packer identification, headless Radare2 disassembly dumps, runnability-checked strace/ltrace dynamic tracing, and time-boxed background fuzzing passes.
- [L408–L468] Phase 6 — Binary Exploitation — Checksec protections, Libc matching/patching, one_gadget enumeration, pwntools skeleton scaffolding, and angr symbolic execution reachability reporting.
- [L469–L516] Phase 7 — Machine Exploitation — Target-scoped Nmap service scans, Searchsploit local CVE correlation, and rate-limited default credential checks.
- [L517–L590] Phase 8 — Web Exploitation — Whatweb technology fingerprinting, Ffuf path enumeration, Nikto/Wpscan vulnerability scanning, exposed .git/backup extraction, and parameter mapping.
- [L591–L636] Phase 9 — Network Traffic Analysis — Tshark protocol/conversation stats, automatic object/credential extraction, and optional Zeek structured connection logging.
- [L637–L682] Phase 10 — OSINT — Exiftool metadata map links, Crt.sh certificate transparency lookups, and username search correlation leads.
- [L683–L728] Phase 11 — Misc — Recursive encoding fallback sweeps, shared web/git artifact checklist checks, and Zbarimg/esolang heuristic detection.
- [L729–L742] Open items for sign-off — Design decisions, assumptions on categories, tool confirmations, and priority tiers requiring manual review.

---


## Phase 1 — Core Backbone

### TASK-SETUP-001 — Dependency bootstrap & check
**Objective:** Query the live system for every tool named anywhere in this task list and report present/missing/version, resolving every "unverified" tool assumption once, for real, before anything else relies on it.
**Preconditions:** None.
**Implementation:** bash.
**Inputs:** A generated tool manifest covering every CLI tool named in Phases 1–11 (pacman packages, `gem` for zsteg, and pip for any Python dependency not pacman-packaged — see CONTRACT.md §5, §8).
**Outputs:** `bootstrap-report.txt` — one line per tool: present/missing/version/package-manager. Non-zero exit if any Must-have-tier tool is missing.
**Acceptance Criteria:**
- Running on a fresh machine produces a report covering every tool referenced in Phases 1–11, including the Ruby/gem check for zsteg.
- Missing Must-have tools are visually distinct from missing Should-have/Stretch tools in the report.
**Non-Goals:** Does not auto-install anything by default — installing security tooling unattended deserves a deliberate flag, not a silent side effect. Offers an `--install` switch (shells out to `pacman -S` / `gem install` / `pip install --break-system-packages` per package, matching whichever manager the check step found it under) as opt-in only.
**Assumptions / Unverified Deps:** This task's entire purpose is resolving that uncertainty — see CONTRACT.md §0. Also confirms whether `python-pillow` and `angr` are pacman-packaged or need a venv (CONTRACT.md §8) — [Unverified] as of this revision, neither has actually been checked against a live repo listing; that check is this task's job, not something assumed here.
**Priority:** Must-have.
**Recommended model:** Sonnet Thinking — Tier 3 (foundational — every other task assumes its output).

### TASK-CORE-001 — ctf.sh orchestrator
**Objective:** Single entrypoint — takes a challenge file/target and flag prefix, drives an fzf category+hint picker, and dispatches to the matching module via `lib/runner.sh`.
**Preconditions:** TASK-CORE-002, TASK-CORE-003, TASK-CORE-004 exist as callable libs.
**Implementation:** bash.
**Inputs:** CLI args, or interactive fzf picks if none given; writes selections into `$2/manifest.txt`.
**Outputs:** Always spawns `identify.sh` first, then the chosen module; creates `loot/<challenge>/` before invoking anything.
**Acceptance Criteria:**
- Running with no args drops into an fzf category picker rather than erroring.
- A category can be overridden mid-run without restarting (re-picks and re-dispatches).
**Non-Goals:** Does not parse tool output itself — that's `flaghunt.sh`'s job.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Sonnet Thinking — Tier 3 (foundational orchestrator, stateful mid-run dispatch).

### TASK-CORE-002 — identify.sh
**Objective:** Universal first pass, run regardless of chosen category — `file`, `exiftool`, `binwalk` (quick non-extracting scan + entropy via `-E`), and hashes (md5/sha1/sha256) — so a miscategorized challenge gets caught immediately.
**Preconditions:** None beyond the contract.
**Implementation:** bash.
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/identify.out`.
**Acceptance Criteria:**
- Completes in low single-digit seconds on a typical small challenge file — this is meant to be instant, not thorough; thoroughness is the category module's job.
- High-entropy regions (from binwalk's entropy scan) are called out distinctly, since that's the strongest pre-category signal available ("this might be stego/crypto/compressed").
**Non-Goals:** Does not extract or carve — that's TASK-FORENSICS-002.
**Assumptions / Unverified Deps:** [Inference] Relies on `binwalk -E` for entropy — flag noted in CONTRACT.md §5, confirm the exact flag via TASK-SETUP-001 or `binwalk --help`. Otherwise per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Gemini Pro High — Tier 2 (universal first pass, but mechanical).

### TASK-CORE-003 — runner.sh
**Objective:** Shared lib for running several sub-tools in parallel with per-tool timeouts, so one slow/hung tool doesn't stall a whole module.
**Preconditions:** None.
**Implementation:** bash, using GNU `parallel`. [Inference] Chosen over a hand-rolled `xargs -P` + `timeout` loop and over a Python `concurrent.futures` runner: `parallel`'s built-in `--timeout` and joblog are purpose-built for exactly this and are better-tested than anything hand-rolled here would be; a Python runner would add an interpreter layer around a step that's pure process orchestration, no benefit for the added complexity.
**Inputs:** A list of (command, timeout, output-file) tuples from the calling module.
**Outputs:** Each command's output redirected per contract; a joblog of which commands completed/errored/timed out.
**Acceptance Criteria:**
- A deliberately-hung dummy command is killed at its timeout and the rest of the batch still completes.
- Batch exit status aggregates per the module's 0/1/2 scheme (any Must-run sub-tool erroring → module reports 1).
**Non-Goals:** Does not retry failed commands automatically.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0 (assumes `parallel` is pacman-packaged, which is very standard).
**Priority:** Must-have.
**Recommended model:** Sonnet Thinking — Tier 3 (foundational — timeout + exit-code aggregation shared by every module).

### TASK-CORE-004 — logging.sh
**Objective:** Consistent, timestamped logging across every module so `loot/` output is greppable after the fact.
**Preconditions:** None.
**Implementation:** bash.
**Inputs:** log level, message, source.
**Outputs:** Appends to `$2/session.log`, plus stdout when run interactively.
**Acceptance Criteria:**
- Every module's run includes at minimum a start/end timestamp per sub-tool.
- Format is stable enough to `rg` across multiple challenges' `session.log` files for a specific tool name or error.
**Non-Goals:** Not a replacement for each tool's raw `.out` file — a summary layer on top.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Gemini Flash High — Tier 1 (straightforward logging function).

### TASK-CORE-005 — flaghunt.sh
**Objective:** Background watcher over the `loot/` tree that `rg`-matches every new/changed file against the flag-format regex, and additionally runs `decode_chain.py` against any blob that looks encoded rather than plaintext before re-checking.
**Preconditions:** TASK-CORE-004 (logging), `lib/decode_chain.py` (CONTRACT.md §5).
**Implementation:** bash for the watch loop and `rg` pass; calls `decode_chain.py` (Python) for the decode-and-recheck step.
**Inputs:** `config/flag_formats.txt`, the `loot/` directory tree.
**Outputs:** Appends confirmed matches to `flags-found.log` with challenge name, file, and matched string; triggers `lib/notify.sh`.
**Acceptance Criteria:**
- A flag written into any loot file is caught within one polling interval.
- A base64-encoded flag inside an otherwise-plaintext tool-output file is still caught via the decode-chain pass.
**Non-Goals:** Does not attempt cryptographic attacks needing key search (RSA, XOR-key brute) — only reversible encodings. Attacks are the crypto module's job.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Sonnet Thinking — Tier 3 (foundational — this is the actual flag-finding mechanism).

### TASK-CORE-006 — notify.sh
**Objective:** Fires `notify-send` (and optionally a webhook POST) on a flaghunt match or a module exiting 1.
**Preconditions:** TASK-CORE-005 as primary caller.
**Implementation:** bash (`curl` for the optional webhook).
**Inputs:** event type, message.
**Outputs:** Desktop notification; optional HTTP POST to `WEBHOOK_URL`.
**Acceptance Criteria:**
- Works with `WEBHOOK_URL` unset — local notification only, no error.
- Webhook payload is readable directly in Discord/a phone notification without extra formatting.
**Non-Goals:** Does not manage webhook creation — one-time manual setup if wanted at all.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have (genuinely optional now that it's solo — desktop notification alone likely covers most of the value).
**Recommended model:** Gemini Flash High — Tier 1 (simple notifier wrapper).

### TASK-CORE-007 — Cross-category lead scoring *(added v0.3)*
**Objective:** Aggregate signal from TASK-REV-002 (suspicious function names surfaced from disassembly), TASK-REV-004 (fuzzing crash leads), and TASK-PWN-004 (symbolic-execution reachability leads) into one ranked, human-readable list per challenge — so leads surface by likely relevance instead of sitting as three separate flat files that need manual cross-referencing.
**Preconditions:** Runs against whichever of TASK-REV-002 / TASK-REV-004 / TASK-PWN-004 actually produced output for a given challenge — does not require all three.
**Implementation:** Python, stdlib only. [Inference] A weighted-scoring pass across heterogeneous signal types (a named function string, a crash count, a solved-vs-unsolved symbolic constraint) is a small data-processing task, not orchestration — same reasoning already applied to `classical_cipher.py`/`decode_chain.py` in CONTRACT.md §5, not a new precedent.
**Inputs:** Whichever of `$2/r2_analysis.out`, `$2/fuzz_summary.out`, `$2/symbex_report.out` exist for the challenge.
**Outputs:** `$2/leads_ranked.out`.
**Acceptance Criteria:**
- Runs to completion (exit 0) with only a subset of its three possible input files present, rather than requiring all three.
- Each ranked entry states which underlying tool(s) it came from and why it scored where it did — an unexplained ranking number is not more useful than the flat file list it replaces.
- The scoring weights are documented in-file as a stated design decision, not presented as a validated model. [Unverified] No real hack4gov challenge has been run through this yet, so whether the ranking actually tracks real relevance is unconfirmed.
**Non-Goals:** Does not remove or hide the underlying per-tool output files — a ranked index on top of the raw data, not a replacement for it.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have — part of the Option-C build (CONTRACT.md §9), not a v0.2 baseline requirement. Its value depends on TASK-REV-004/TASK-PWN-004 actually running and producing leads worth ranking.
**Recommended model:** Sonnet Thinking — Tier 3 (real weighted-scoring algorithm design).

---

## Phase 2 — Forensics

### TASK-FORENSICS-001 — Static triage pass
**Objective:** Deeper static pass than `identify.sh` — full `exiftool`, `binwalk -e` (actual extraction, not just scan), and a per-chunk entropy map for spotting embedded/compressed regions.
**Preconditions:** TASK-CORE-002, TASK-CORE-003.
**Implementation:** bash.
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/exiftool.out`, `$2/binwalk.out`, `$2/extracted/*`.
**Acceptance Criteria:**
- Any file binwalk recognizes as embedded gets extracted to `$2/extracted/`, not just logged.
- Output distinguishes "signature found" from "signature found AND successfully extracted."
**Non-Goals:** Does not attempt to interpret extracted files — that's routed back through `identify.sh` recursively or left for manual review.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Gemini Pro High — Tier 2 (conditional extraction-vs-signature logic).

### TASK-FORENSICS-002 — Carving & extraction pass
**Objective:** File carving for cases binwalk's signature scan misses or a filesystem is corrupted/headerless — `foremost` and `scalpel` for carving, `bulk_extractor` for emails/URLs/credit-card-pattern/crypto-key artifacts.
**Preconditions:** TASK-FORENSICS-001.
**Implementation:** bash.
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/foremost/`, `$2/scalpel/`, `$2/bulk_extractor.out`.
**Acceptance Criteria:**
- Runs only if TASK-FORENSICS-001 didn't already fully account for the file's contents (avoids redundant carving on a file binwalk already extracted cleanly).
- `bulk_extractor`'s feature files are summarized (counts per artifact type), not just dumped raw.
**Non-Goals:** Does not attempt filesystem repair.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Pro High — Tier 2 (conditional dedup + summarization).

### TASK-FORENSICS-003 — Document format handlers
**Objective:** Format-specific analysis for PDF (`pdfid`, `pdf-parser`, `peepdf`) and Office documents (`oletools` — `olevba`, `oleid`), conditional on file type detected by `identify.sh`.
**Preconditions:** TASK-CORE-002 (for file-type detection).
**Implementation:** bash.
**Inputs:** `$1`/`$2` per contract; only invoked if `identify.sh` flagged a matching MIME type.
**Outputs:** `$2/pdfid.out`, `$2/oletools.out`, etc. (only the relevant subset per file type).
**Acceptance Criteria:**
- Exits 2 (skipped) cleanly if the file isn't PDF/Office format, rather than erroring.
- Flags macro-bearing Office documents distinctly (common CTF trick: flag hidden in a VBA macro string).
**Non-Goals:** Does not render/execute macros — static analysis only.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Pro High — Tier 2 (conditional dispatch by file type).

### TASK-FORENSICS-004 — Disk/memory image triage
**Objective:** `sleuthkit` (`mmls`, `fls`) for disk images; `volatility3` for memory dumps — conditional on file signature.
**Preconditions:** TASK-CORE-002.
**Implementation:** bash.
**Inputs:** `$1`/`$2` per contract; only invoked if `identify.sh` flagged a disk/memory image signature.
**Outputs:** `$2/mmls.out`, `$2/fls.out`, or `$2/volatility3/` (profile detection + a small set of common plugins: `pslist`, `filescan`, `dumpfiles`).
**Acceptance Criteria:**
- Correctly routes disk images to sleuthkit and memory dumps to volatility3 based on signature, not file extension alone.
- volatility3's initial run auto-detects the OS profile rather than requiring it as a manual argument.
**Non-Goals:** Does not run volatility3's full plugin suite by default (this is genuinely slow) — a curated fast subset first, with a documented way to expand it manually.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0. [Unverified] Exact current volatility3 plugin names aren't confirmed here — worth a version check, since these have changed between volatility2 and volatility3.
**Priority:** Should-have.
**Recommended model:** Sonnet Thinking — Tier 3 (profile/plugin routing + doc-flagged version uncertainty).

---

## Phase 3 — Steganography

### TASK-STEGO-001 — Image stego sweep (zsteg + Python supplement)
**Objective:** Run `zsteg` as the primary tool against PNG/BMP inputs, then `lib/stego_lsb.py` as a supplementary sweep for bit-plane combinations or container formats zsteg doesn't cover.
**Preconditions:** None beyond the contract.
**Implementation:** bash wrapper calling `zsteg` (Ruby), then `stego_lsb.py` (Python + Pillow) — see CONTRACT.md §5.
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/zsteg.out`, `$2/stego_lsb.out`.
**Acceptance Criteria:**
- zsteg runs first and its output is checked before the Python supplement runs, since it's the faster, more battle-tested pass.
- The Python supplement is clearly labeled in its own output as "supplementary, not exhaustive" rather than implying full coverage.
**Non-Goals:** [Unverified] How much marginal value the Python supplement adds beyond zsteg isn't established — this task explicitly does not promise to catch everything zsteg misses, only to check a documented set of additional bit-plane/channel combinations.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0 — zsteg specifically needs `gem`, not `pacman` (flagged in CONTRACT.md §5).
**Priority:** Must-have.
**Recommended model:** Gemini Pro High — Tier 2 (bash/Ruby/Python sequencing across tools).

### TASK-STEGO-002 — steghide/stegseek passphrase attempts
**Objective:** Try `stegseek` first (fast, wordlist-based steghide cracker), falling back to `steghide` directly with a small curated wordlist if stegseek isn't applicable.
**Preconditions:** None beyond the contract.
**Implementation:** bash.
**Inputs:** `$1`/`$2` per contract; a small curated wordlist from `config/wordlists/`, not a full rockyou-scale list (time-boxed for competition use).
**Outputs:** `$2/stegseek.out`.
**Acceptance Criteria:**
- Time-boxed — does not run an unbounded wordlist attack that could consume the whole competition window; a documented cutoff (e.g. top 10k common passwords) is the default, with a manual escalation path documented for genuinely promising leads.
- Clearly reports "no passphrase found in wordlist" as distinct from "not steghide-encoded at all."
**Non-Goals:** Does not attempt a full rockyou-scale brute force by default.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Pro High — Tier 2 (fallback + time-box logic).

### TASK-STEGO-003 — Audio stego checks
**Objective:** Render a spectrogram (via `sox` or `ffmpeg`) for visual inspection — a surprising number of audio-stego challenges hide text/images directly in the spectrogram — plus a basic LSB check on WAV files.
**Preconditions:** None beyond the contract.
**Implementation:** bash for spectrogram rendering; reuses `stego_lsb.py`'s bit-extraction logic for the WAV LSB check rather than duplicating it.
**Inputs:** `$1`/`$2` per contract; only invoked if `identify.sh` flagged an audio MIME type.
**Outputs:** `$2/spectrogram.png`, `$2/audio_lsb.out`.
**Acceptance Criteria:**
- Spectrogram render uses a high enough resolution/contrast setting that spectrogram-hidden text is actually legible, not just technically present.
- Exits 2 cleanly on non-audio input.
**Non-Goals:** Does not attempt audio steganalysis beyond LSB and visual spectrogram inspection (e.g. no echo-hiding detection — a genuinely deep rabbit hole with low probability of appearing in a regional-tier competition).
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Pro High — Tier 2 (reuses stego_lsb.py, moderate wrapping).

### TASK-STEGO-004 — Appended/trailing-data interpretation
**Objective:** Re-examine TASK-FORENSICS-001's binwalk output specifically through a "hidden flag" lens rather than a "hidden file" lens — trailing bytes after a recognized format's expected end are a classic simple-stego trick.
**Preconditions:** TASK-FORENSICS-001.
**Implementation:** bash.
**Inputs:** TASK-FORENSICS-001's `binwalk.out` and `extracted/` directory for this challenge.
**Outputs:** `$2/trailing_data.out` — a filtered, stego-focused summary of forensics' binwalk findings.
**Acceptance Criteria:**
- Does not re-run binwalk — purely reinterprets output already produced by TASK-FORENSICS-001, avoiding duplicate work.
- Flags trailing data even when it's small enough that binwalk's own summary might not call it out prominently.
**Non-Goals:** Does not perform new extraction — that's already TASK-FORENSICS-001's job.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Flash High — Tier 1 (pure reinterpretation of existing output, no new logic).

---

## Phase 4 — Cryptography

### TASK-CRYPTO-001 — Encoding auto-decode chain
**Objective:** Recursively detect and decode common reversible encodings (base16/32/58/64/85, rot-N, gzip/zlib) — the same logic `flaghunt.sh` calls, exposed here as its own module entry point for direct use against a challenge's raw ciphertext.
**Preconditions:** `lib/decode_chain.py` exists (shared with TASK-CORE-005).
**Implementation:** Python, stdlib only (`base64`, `binascii`, `codecs`, `gzip`, `zlib`) — see CONTRACT.md §5 for why.
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/decode_chain.out` — the full decode path taken (e.g. "base64 -> gzip -> plaintext"), not just the final result, so a partial success is still visible.
**Acceptance Criteria:**
- Recursion has a hard depth limit (e.g. 6 layers) and a per-attempt entropy gate, so it terminates rather than looping on data that merely resembles an encoding.
- Reports the full decode path taken, not just a final yes/no.
**Non-Goals:** Does not attempt encodings that need a key/password (that's XOR/classical-cipher/RSA territory below).
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Sonnet Thinking — Tier 3 (recursive algorithm with termination logic, shared by 2 callers).

### TASK-CRYPTO-002 — Classical cipher sweep
**Objective:** Caesar (all 25 shifts), Vigenère (key-length detection via index of coincidence, then key search), and simple substitution (frequency-based scoring), each scored against English letter/n-gram frequency to auto-rank candidate plaintexts.
**Preconditions:** None beyond the contract.
**Implementation:** Python, stdlib only (`collections.Counter`) — see CONTRACT.md §5.
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/classical_cipher.out` — top-N candidate plaintexts per cipher type, ranked by score, not just the single best guess (scoring isn't perfect; showing the top few avoids hiding a correct-but-not-top-ranked answer).
**Acceptance Criteria:**
- Vigenère key-length detection is reported explicitly, so a human can sanity-check it even if the full key search doesn't land on readable plaintext.
- Runtime stays well under a minute for typical CTF-length ciphertext (hundreds of characters, not megabytes).
**Non-Goals:** Does not attempt polyalphabetic ciphers beyond Vigenère (e.g. no Playfair/Hill cipher solver) — flagged as a gap, not silently skipped.
**Assumptions / Unverified Deps:** [Unverified] No confirmed existing standard package for this specific combination was identified — worth a quick check before building from scratch; if one exists, wrapping it beats this custom implementation. Otherwise per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Sonnet Thinking — Tier 3 (real statistical algorithm design (IoC, frequency scoring)).

### TASK-CRYPTO-003 — RSA weak-key attack pass
**Objective:** Run `RsaCtfTool`'s local attack suite (common modulus, Wiener, Fermat, small-e, Bleichenbacher, etc.) against provided RSA parameters, then query factordb.com for the modulus if local attacks don't factor it.
**Preconditions:** None beyond the contract. Requires internet access for the factordb step (confirmed available).
**Implementation:** bash wrapping `RsaCtfTool` (external, already Python-based) + `curl`/`jq` for the factordb.com API query.
**Inputs:** `$1`/`$2` per contract; expects `n`/`e`/`c` (and optionally other params) parseable from the challenge file.
**Outputs:** `$2/rsactftool.out`, `$2/factordb.out`.
**Acceptance Criteria:**
- factordb query only runs if local RsaCtfTool attacks didn't already succeed, avoiding an unnecessary network call.
- Handles the common case of parameters given as a Python/text dump rather than a clean key file — a lightweight parser extracts n/e/c from loose text.
**Non-Goals:** Does not implement new RSA attacks beyond what RsaCtfTool already covers.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Pro High — Tier 2 (wraps RsaCtfTool + light text parsing).

### TASK-CRYPTO-004 — XOR analysis
**Objective:** Wrap `xortool` for single-byte and repeating-key XOR key-length/key detection against English-scored plaintext.
**Preconditions:** None beyond the contract.
**Implementation:** bash wrapping `xortool` (existing external tool — see CONTRACT.md §5 for why this isn't custom Python).
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/xortool.out`.
**Acceptance Criteria:**
- Reports candidate key length(s) even when the top-scored plaintext isn't correct, so a human can retry with a manually-supplied key length.
- Falls back to a manual single-byte XOR sweep (reusing `classical_cipher.py`'s English-scoring function rather than duplicating it) if `xortool` itself isn't applicable to the input format.
**Non-Goals:** Does not attempt XOR against a known-plaintext crib beyond what `xortool` already supports natively.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Pro High — Tier 2 (wraps xortool + fallback reuse).

### TASK-CRYPTO-005 — Hash/JWT quick-attempt pass
**Objective:** Identify hash type (`hash-identifier` or `hashid`), attempt a time-boxed `hashcat`/`john` run against the small curated wordlist (not a full rockyou-scale attack), and separately check JWTs for algorithm-confusion (`alg: none`, RS256→HS256) and weak-secret vulnerabilities.
**Preconditions:** None beyond the contract.
**Implementation:** bash.
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/hash_id.out`, `$2/hashcat.out` (if applicable), `$2/jwt_check.out` (if input is JWT-shaped).
**Acceptance Criteria:**
- Hash-cracking attempt is hard time-boxed (e.g. 60 seconds against the small wordlist) — this is meant to catch trivially-weak hashes, not to be a real cracking session.
- JWT check explicitly reports which specific weakness (if any) applies, not just "vulnerable"/"not vulnerable."
**Non-Goals:** Does not attempt GPU-accelerated large-scale hash cracking — out of scope for a triage tool.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Stretch.
**Recommended model:** Gemini Pro High — Tier 2 (known, bounded hash/JWT checks).

---

## Phase 5 — Reverse Engineering

### TASK-REV-001 — Static triage
**Objective:** `file`, `checksec`, `strings -n 8`, and packer/language identification (UPX via `upx -t`, PyInstaller via known byte signatures, .NET/Java bytecode via magic bytes) — the read-only pass every rev challenge starts with.
**Preconditions:** None beyond the contract.
**Implementation:** bash.
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/checksec.out`, `$2/strings.out`, `$2/packer_id.out`.
**Acceptance Criteria:**
- UPX-packed binaries are flagged with the specific recommended unpack command, not just "packed: yes."
- .NET/Java detection routes to a documented note pointing at the right decompiler (ILSpy/dnSpy for .NET, a Java decompiler for .class/.jar) rather than attempting x86 disassembly on bytecode.
**Non-Goals:** Does not unpack or decompile automatically — flags what's needed, leaves the actual unpacking/decompiling as a deliberate next step.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Gemini Pro High — Tier 2 (signature-based packer/language ID).

### TASK-REV-002 — Headless disassembly dump
**Objective:** Batch `radare2` (`r2 -qc 'aaa; afl; pdf @@ sym.*' -`) or equivalent headless-analysis dump to a readable text file, so a first skim doesn't require opening a GUI disassembler.
**Preconditions:** TASK-REV-001 (confirms the binary isn't packed/bytecode first, since disassembling a packed binary directly is close to useless).
**Implementation:** bash.
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/r2_analysis.out`.
**Acceptance Criteria:**
- Skips automatically (exit 2) if TASK-REV-001 flagged the binary as packed or non-native bytecode, rather than producing a useless dump.
- Output is organized by function, with `main` and any suspicious-looking function names (e.g. containing "flag", "check", "win") surfaced first.
**Non-Goals:** Does not attempt automatic vulnerability detection — this is a readability aid, not a static analyzer.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Pro High — Tier 2 (r2 batch command + output reorganization).

### TASK-REV-003 — Dynamic trace wrapper
**Objective:** `strace`/`ltrace` wrapper for binaries that are actually runnable in the local environment (matching architecture, no missing shared libraries).
**Preconditions:** TASK-REV-001.
**Implementation:** bash.
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/strace.out` or `$2/ltrace.out`.
**Acceptance Criteria:**
- Checks runnability (architecture match via `file`, `ldd` for missing libraries) before attempting to execute anything, and reports why it skipped if it can't run.
- Times out the traced process rather than risking a hang if the binary waits on unexpected input.
**Non-Goals:** Does not attempt cross-architecture emulation (e.g. no automatic QEMU setup) — flags architecture mismatch and stops.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Stretch.
**Recommended model:** Gemini Pro High — Tier 2 (simple check, but gates TASK-REV-004/TASK-PWN-004).

### TASK-REV-004 — Fuzzing lead-generator (afl++/honggfuzz wrapper) *(added v0.3)*
**Objective:** Time-boxed background fuzzing pass over a runnable binary, using `afl++` or `honggfuzz`, producing a deduplicated, human-reviewable list of crashing inputs. Surfaces candidate leads only — does not analyze root cause or act on any crash. This is the "Option A" component from the automation-scope tradeoff review (CONTRACT.md §9).
**Preconditions:** TASK-REV-001 (binary isn't packed/bytecode), TASK-REV-003's runnability check (architecture match, no missing libs) — reused rather than re-implemented.
**Implementation:** bash wrapper around the external fuzzer binary (CONTRACT.md §5, §9).
**Inputs:** `$1`/`$2` per contract; a time budget (config-driven, default capped — see Acceptance Criteria); an optional seed corpus directory (defaults to a single short input if none given).
**Outputs:** `$2/fuzz/crashes/` (deduplicated crashing inputs), `$2/fuzz_summary.out` (unique-crash count, run duration, coverage stat if the fuzzer reports one).
**Acceptance Criteria:**
- Skips (exit 2) cleanly if TASK-REV-003 determined the binary isn't locally runnable — fuzzing a binary that can't execute here isn't meaningful.
- Time budget is hard-capped by default rather than running indefinitely. [Inference] An unbounded fuzz run risks consuming the entire challenge window with no output — a concern already raised in the automation-scope review. The specific default cap is a design decision to be tuned once real timing data exists, not a verified-correct number.
- Crashes are deduplicated (by crash-address or stack-hash, whichever the chosen fuzzer exposes) before being written out — a raw, non-deduplicated crash directory is noise, not a lead.
**Non-Goals:** Does not analyze *why* an input crashes the binary, does not classify the crash as exploitable, and does not generate or fire an exploit. Root-cause analysis and exploit development stay manual — see CONTRACT.md §9.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0 — `afl++`/`honggfuzz` package availability is unverified until TASK-SETUP-001 runs. [Speculation] Whether hack4gov's actual pwn/rev binaries are shallow enough for this to plausibly find something within a jeopardy-length window is unconfirmed — flagged as an open question in the automation-scope review and still unanswered as of this revision.
**Priority:** Should-have. [Inference] Not Must-have: this is the higher-build-cost, higher-risk path from the tradeoff table, added alongside continued category-deepening rather than in place of it — its absence doesn't block a working triage tool the way a Must-have task's would.
**Recommended model:** Sonnet Thinking — Tier 3 (budget + crash-dedup logic, genuinely novel here).

---

## Phase 6 — Binary Exploitation

### TASK-PWN-001 — checksec + libc fingerprint + patch
**Objective:** Run `checksec` for protections (NX/PIE/canary/RELRO), fingerprint the provided libc version if one is given, and patch the binary to use the provided libc/loader (`pwninit`-style) so local testing matches the remote environment.
**Preconditions:** None beyond the contract.
**Implementation:** bash.
**Inputs:** `$1`/`$2` per contract; optionally a provided `libc.so` alongside the binary.
**Outputs:** `$2/checksec.out`, `$2/libc_version.out`, a patched binary in `$2/extracted/`.
**Acceptance Criteria:**
- Patching only runs if a libc file is actually provided — doesn't guess or download a libc automatically (version mismatches here cause more confusion than they save time).
- Reports protections in plain language, not just raw checksec output (e.g. "no stack canary — stack smashing is viable" alongside the raw flags).
**Non-Goals:** Does not attempt exploitation itself.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Sonnet Thinking — Tier 3 (patching logic, foundational for TASK-PWN-002/003).

### TASK-PWN-002 — one_gadget enumeration
**Objective:** Run `one_gadget` against the provided libc to enumerate one-shot shell-spawning gadget offsets, ready to reference if the exploit strategy calls for one.
**Preconditions:** TASK-PWN-001 (needs the libc to already be identified).
**Implementation:** bash.
**Inputs:** The libc path from TASK-PWN-001.
**Outputs:** `$2/one_gadget.out`.
**Acceptance Criteria:**
- Skips (exit 2) cleanly if no libc was provided.
- Output includes each gadget's constraint conditions, not just the offset (a gadget is only usable if its register/stack constraints are satisfiable).
**Non-Goals:** Does not evaluate which gadget is actually reachable from a given bug — that's manual exploit-development work.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Pro High — Tier 2 (wraps one_gadget, structured parsing).

### TASK-PWN-003 — pwntools exploit-skeleton scaffold generator
**Objective:** Generate a starter `exploit.py` using `pwntools` conventions (connect/local toggle, libc/binary paths pre-filled from TASK-PWN-001's findings), so exploit development starts from a working scaffold instead of a blank file.
**Preconditions:** TASK-PWN-001.
**Implementation:** bash (heredoc that writes out a Python template — the generator itself doesn't need to be Python, only its output does).
**Inputs:** Binary path, libc path (if any), and a host:port placeholder for the remote target.
**Outputs:** `$2/extracted/exploit.py`.
**Acceptance Criteria:**
- Generated script runs as-is (connects locally, does nothing exploit-specific yet) without syntax errors.
- Includes a commented toggle between local and remote (`context.local`/pwntools' `args.REMOTE`-style pattern) pre-wired.
**Non-Goals:** Does not generate any actual exploit logic — purely scaffolding.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Stretch.
**Recommended model:** Gemini Flash High — Tier 1 (static template generation).

### TASK-PWN-004 — angr symbolic-execution reachability report *(added v0.3)*
**Objective:** Run `angr`-based symbolic execution against a runnable binary to enumerate reachable program states worth manual attention (e.g. states reaching a function whose name suggests relevance — "win," "flag," "check" — or states reaching a crash), formatted as a readable report. This is the "Option A" symbolic-execution component from the automation-scope tradeoff review (CONTRACT.md §9) — not an automatic exploit generator; it stops at "here are paths worth looking at."
**Preconditions:** TASK-REV-001, TASK-REV-003's runnability check.
**Implementation:** Python (`angr` is a Python library; no bash equivalent exists — CONTRACT.md §5).
**Inputs:** `$1`/`$2` per contract; a time/state-count budget to bound exploration.
**Outputs:** `$2/symbex_report.out` — reachable target states, the input constraints angr solved for each (if solvable), and any states it gave up on due to path explosion.
**Acceptance Criteria:**
- State-count and/or time budget is hard-capped by default. [Inference] `angr`'s symbolic execution is documented in the security-tooling community as prone to path explosion on anything beyond small, simple binaries — stated as [Inference] from general tool behavior, not a benchmark run against hack4gov's own binaries, since none have been seen.
- Report distinguishes "reachable, with a concrete input angr solved for" from "reachable, but angr could not fully solve the path" — collapsing those two into one bucket would overstate confidence.
- Skips (exit 2) if TASK-REV-003 already determined the binary isn't runnable in this environment.
**Non-Goals:** Does not construct or fire an exploit from a solved state — hands off a solved-input candidate for manual review and continuation. Same boundary as TASK-REV-004; see CONTRACT.md §9.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0 — `angr` package availability is unverified until TASK-SETUP-001 runs (also see CONTRACT.md §8 on its packaging weight relative to Pillow). Same hack4gov-binary-shape caveat as TASK-REV-004 applies: unconfirmed whether this pays off against hack4gov's actual challenges specifically, as opposed to the general CTF-binary envelope angr is documented to handle.
**Priority:** Should-have, same reasoning as TASK-REV-004 — part of the Option-C build, not a v0.2 baseline requirement.
**Recommended model:** Opus Thinking — Tier 4 (hardest algorithmic task in this list — symbolic execution + path-explosion management).

---

## Phase 7 — Machine Exploitation

**[Speculation] reminder:** this phase assumes "machine exploitation" means host/service-level exploitation (enumerate a live box, find a foothold) as distinct from single-binary pwn — see CONTRACT.md §0. If that's wrong, this phase needs rework, not patching.

### TASK-MACHINE-001 — Scoped service enumeration
**Objective:** `nmap` service/version enumeration against a competition-provided host, strictly scoped to that target.
**Preconditions:** None beyond the contract.
**Implementation:** bash.
**Inputs:** `$1` = host (this task only applies to the host:port input case, not a file).
**Outputs:** `$2/nmap.out`.
**Acceptance Criteria:**
- Refuses to run (exit 2, with a clear message) if `$1` doesn't parse as a host/IP — a hard guard against accidentally scanning the wrong thing.
- Default scan is a fast, common-port pass first, with a documented (not automatic) escalation to a full port range if time allows.
**Non-Goals:** Never scans anything beyond the exact target given for this challenge — this is a hard operating rule, not a preference.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Sonnet Thinking — Tier 3 (safety-critical scope guard, real-world consequences if wrong).

### TASK-MACHINE-002 — Version/CVE correlation
**Objective:** Cross-reference TASK-MACHINE-001's fingerprinted service versions against `searchsploit`'s local exploit-db mirror.
**Preconditions:** TASK-MACHINE-001.
**Implementation:** bash.
**Inputs:** Parsed service/version strings from `nmap.out`.
**Outputs:** `$2/searchsploit.out`.
**Acceptance Criteria:**
- Only queries versions actually detected by nmap, not a blind sweep of every known CVE.
- Distinguishes exact version matches from "same product, different version" near-matches, since the latter needs more caution before trying.
**Non-Goals:** Does not attempt any listed exploit automatically.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Pro High — Tier 2 (nmap-output parsing + match logic).

### TASK-MACHINE-003 — Curated default-credential check
**Objective:** Try a small, curated list of well-known default credentials against services identified by TASK-MACHINE-001 (e.g. admin/admin on a detected web login) — explicitly not a heavy bruteforce.
**Preconditions:** TASK-MACHINE-001.
**Implementation:** bash.
**Inputs:** Service list from `nmap.out`; a small curated credential list from `config/wordlists/`.
**Outputs:** `$2/default_creds.out`.
**Acceptance Criteria:**
- Hard-capped attempt count and rate limit per service — this is meant to catch genuinely lazy defaults, not to be a credential-stuffing tool.
- Every attempt is logged with timestamp and target, so there's a clear record of what was tried against the competition's shared infrastructure.
**Non-Goals:** Does not attempt a real wordlist-scale bruteforce — that risks locking accounts or triggering rate limits that affect other competitors on shared infrastructure.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Stretch.
**Recommended model:** Sonnet Thinking — Tier 3 (touches shared competition infrastructure).

---

## Phase 8 — Web Exploitation

### TASK-WEB-001 — Tech fingerprint + headers pass
**Objective:** `whatweb` for technology fingerprinting plus a raw headers dump, against a competition-provided URL only.
**Preconditions:** None beyond the contract.
**Implementation:** bash.
**Inputs:** `$1` = URL.
**Outputs:** `$2/whatweb.out`, `$2/headers.out`.
**Acceptance Criteria:**
- Refuses to run against anything that isn't a well-formed URL provided as `$1` — same hard-scoping rule as the machine module.
- Flags security-relevant header absences (missing CSP, missing HttpOnly on cookies) distinctly.
**Non-Goals:** Never touches any URL beyond the exact one given for this challenge.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Sonnet Thinking — Tier 3 (safety-critical scope guard, same stakes as TASK-MACHINE-001).

### TASK-WEB-002 — Scoped content discovery
**Objective:** `ffuf` directory/file brute force, starting with a small, fast wordlist and only escalating to a larger one if time allows and the first pass found something worth following up on.
**Preconditions:** TASK-WEB-001.
**Implementation:** bash.
**Inputs:** URL, a tiered set of wordlists in `config/wordlists/` (small/fast first).
**Outputs:** `$2/ffuf.out`.
**Acceptance Criteria:**
- First pass completes in well under a minute against a typical target.
- Filters out the target's default 404 response pattern automatically (ffuf's `-fs`/response-size filtering), rather than reporting every path as a hit.
**Non-Goals:** Does not run the largest available wordlists by default — a documented manual escalation path exists, not an automatic one.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Gemini Pro High — Tier 2 (tiered wordlist escalation logic).

### TASK-WEB-003 — Known-vuln quick scan
**Objective:** `nikto` general scan, plus a CMS-specific scanner (`wpscan` for WordPress, etc.) triggered automatically if TASK-WEB-001 fingerprinted a matching CMS.
**Preconditions:** TASK-WEB-001.
**Implementation:** bash.
**Inputs:** URL; CMS type from `whatweb.out` if detected.
**Outputs:** `$2/nikto.out`, `$2/wpscan.out` (conditional).
**Acceptance Criteria:**
- CMS-specific scanner only runs if a CMS was actually fingerprinted — no wasted time running wpscan against a non-WordPress site.
- Findings are deduplicated against what TASK-WEB-001 already reported (header-based findings especially overlap between whatweb and nikto).
**Non-Goals:** Does not attempt exploitation of any finding.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Pro High — Tier 2 (conditional CMS dispatch + dedup).

### TASK-WEB-004 — Source/config disclosure checks
**Objective:** Check for exposed `.git` (auto-run `git-dumper` if found), `.env`, and common backup-filename patterns (`backup.zip`, `index.php.bak`, etc.) — a very common easy-points category in jeopardy web challenges.
**Preconditions:** TASK-WEB-001.
**Implementation:** bash.
**Inputs:** URL.
**Outputs:** `$2/git_check.out`, `$2/extracted/` (dumped `.git` contents if exposed), `$2/backup_files.out`.
**Acceptance Criteria:**
- `.git` exposure check is a single lightweight request before committing to a full `git-dumper` run, avoiding wasted time against sites where it's clearly not exposed.
- Dumped `.git` history is automatically checked for the flag pattern (calls `flaghunt.sh`'s watched directory) since flags in git history are a very common pattern.
**Non-Goals:** Does not attempt to brute-force backup filenames beyond the curated common-pattern list.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Gemini Pro High — Tier 2 (conditional git-dumper trigger).

### TASK-WEB-005 — Manual-testing parameter report
**Objective:** Passively enumerate parameters (from forms, URLs found during TASK-WEB-002, and any API-looking endpoints) into a single report that flags likely injection points worth manual testing — this task explicitly does not test them.
**Preconditions:** TASK-WEB-001, TASK-WEB-002.
**Implementation:** bash.
**Inputs:** Discovered URLs/forms from prior web tasks.
**Outputs:** `$2/parameters.out` — a plain list of endpoint + parameter name + apparent type (numeric ID, search string, filename, etc.).
**Acceptance Criteria:**
- Report is organized by "likely worth testing first" (numeric IDs, filename-looking params) vs. lower-priority.
- Does not send any payload beyond what TASK-WEB-002's crawl already generated — purely a report over already-collected data.
**Non-Goals:** Does not perform SQLi/XSS/SSRF testing itself — flags leads for a human, consistent with pwn/rev staying manual for the actual exploitation step.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Pro High — Tier 2 (passive report generation + prioritization).

---

## Phase 9 — Network Traffic Analysis

### TASK-NETWORK-001 — Protocol/conversation stats pass
**Objective:** `tshark` protocol hierarchy and conversation statistics dump — the fastest way to get oriented in an unfamiliar pcap.
**Preconditions:** None beyond the contract.
**Implementation:** bash.
**Inputs:** `$1` = pcap/pcapng file.
**Outputs:** `$2/tshark_stats.out`.
**Acceptance Criteria:**
- Surfaces unusual/uncommon protocols prominently (most CTF pcaps bury the interesting traffic in an otherwise-normal capture).
- Reports top talkers (by byte count and packet count) as a starting point for follow-up filtering.
**Non-Goals:** Does not extract objects/credentials — that's TASK-NETWORK-002.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Gemini Pro High — Tier 2 (stats dump + surfacing logic).

### TASK-NETWORK-002 — Object/credential carving from pcap
**Objective:** `tshark --export-objects` for file/object extraction across HTTP/SMB/etc., plus a credential-pattern grep (basic auth headers, form POST bodies with password fields, FTP/Telnet cleartext) across reassembled streams.
**Preconditions:** TASK-NETWORK-001.
**Implementation:** bash.
**Inputs:** `$1` = pcap file.
**Outputs:** `$2/extracted/` (carved objects), `$2/credentials.out`.
**Acceptance Criteria:**
- Extracted objects are automatically routed back through `identify.sh` (a carved file might itself be a stego/forensics challenge nested inside the pcap).
- Credential grep covers at minimum HTTP Basic Auth, HTML form fields named password/pass/pwd, and FTP/Telnet cleartext login sequences.
**Non-Goals:** Does not attempt to decrypt TLS traffic (no automatic key-log-file handling) unless one is explicitly provided alongside the pcap.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Gemini Pro High — Tier 2 (credential-pattern grep, known patterns).

### TASK-NETWORK-003 — Zeek structured-log generation
**Objective:** Run `zeek` (if installed) over the pcap for structured connection/protocol logs — useful when tshark's raw output is too noisy for a specific investigation.
**Preconditions:** TASK-NETWORK-001.
**Implementation:** bash.
**Inputs:** `$1` = pcap file.
**Outputs:** `$2/zeek/` (conn.log, http.log, etc.).
**Acceptance Criteria:**
- Skips (exit 2) cleanly if zeek isn't installed, rather than erroring the whole module.
- Log output is left in zeek's native format rather than reformatted — the value here is Zeek's own structured fields, not a custom wrapper.
**Non-Goals:** Does not write custom Zeek scripts for challenge-specific detection.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0 — zeek is a heavier install than most tools here; TASK-SETUP-001 should report it as an optional/Stretch dependency, not block on it.
**Priority:** Stretch.
**Recommended model:** Gemini Flash High — Tier 1 (thin wrapper, skip-if-missing).

---

## Phase 10 — OSINT

### TASK-OSINT-001 — Metadata + reverse-search prep
**Objective:** `exiftool` against any provided image/document (GPS, camera model, author, software), plus generating ready-to-open reverse-image-search URLs (Google, Yandex, TinEye) — not auto-scraping search results, since interpreting them is a judgment call.
**Preconditions:** None beyond the contract.
**Implementation:** bash.
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/exiftool.out`, `$2/search_urls.out`.
**Acceptance Criteria:**
- GPS coordinates, if present, are converted to a directly-clickable map link, not left as raw decimal-degree EXIF fields.
- Generated search URLs open the actual reverse-image-search results page, not just the search engine's homepage.
**Non-Goals:** Does not scrape or interpret search engine results — OSINT judgment calls stay manual.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Flash High — Tier 1 (exiftool wrap + URL templating).

### TASK-OSINT-002 — Domain/infra lookups
**Objective:** Automated `whois`, `dig` (A/MX/TXT/NS records), and a `crt.sh` certificate-transparency query for any domain-shaped hint given in a challenge.
**Preconditions:** None beyond the contract.
**Implementation:** bash (`curl` for the crt.sh API).
**Inputs:** A domain string (from `$1` or a hint file).
**Outputs:** `$2/whois.out`, `$2/dig.out`, `$2/crtsh.out`.
**Acceptance Criteria:**
- crt.sh results are deduplicated and sorted (the raw API often returns many near-duplicate certificate entries) before writing to output.
- TXT records are checked specifically for flag-shaped content — occasionally the whole answer is just sitting in a TXT record.
**Non-Goals:** Does not attempt a subdomain brute-force beyond what crt.sh's certificate history already surfaces.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Flash High — Tier 1 (lookup wrap + light dedup/sort).

### TASK-OSINT-003 — Username correlation leads
**Objective:** Run a Sherlock-style username-correlation tool across common platforms, explicitly presented as leads to manually verify, not confirmed identity matches.
**Preconditions:** None beyond the contract.
**Implementation:** bash.
**Inputs:** A username string (from `$1` or a hint file).
**Outputs:** `$2/username_search.out`.
**Acceptance Criteria:**
- Output is explicitly labeled "unverified leads" in its own header — a username match on a platform is not proof of identity, and the output format should not imply otherwise.
- Rate-limits requests to avoid getting the tool's requests blocked mid-run.
**Non-Goals:** Does not attempt to log into or interact with any matched account.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Stretch.
**Recommended model:** Gemini Flash High — Tier 1 (thin wrapper, rate-limit + labeling).

---

## Phase 11 — Misc

### TASK-MISC-001 — Kitchen-sink pass
**Objective:** For challenges that don't cleanly fit a category, run `file`/`strings` plus `decode_chain.py`'s full encoding sweep against the raw input — reusing the crypto module's library rather than duplicating it.
**Preconditions:** `lib/decode_chain.py` (TASK-CRYPTO-001).
**Implementation:** bash calling into `decode_chain.py`.
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/kitchen_sink.out`.
**Acceptance Criteria:**
- Reuses `decode_chain.py` directly (function/module import if invoked from another Python context, or as a subprocess call from bash) rather than reimplementing any decode logic.
- Explicitly logged as "generic fallback pass" so it's clear this isn't a substitute for picking the right category module once more is known about the challenge.
**Non-Goals:** Does not attempt anything category-specific (that's what the other 10 modules are for).
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Must-have.
**Recommended model:** Gemini Pro High — Tier 2 (reuses decode_chain.py, no new logic).

### TASK-MISC-002 — Hidden-artifact checklist
**Objective:** Check for `.git`/`.svn` exposure and common backup-filename patterns when a directory or site is given but the challenge isn't explicitly categorized as web — shares logic with TASK-WEB-004 rather than duplicating it.
**Preconditions:** TASK-WEB-004's git/backup-check logic, refactored into a shared function if both tasks need it.
**Implementation:** bash.
**Inputs:** A path or URL.
**Outputs:** `$2/hidden_artifacts.out`.
**Acceptance Criteria:**
- Calls the same underlying check as TASK-WEB-004 rather than maintaining a second copy of the same logic.
- Applies the same target-scoping rule as the web/machine modules if given a URL.
**Non-Goals:** Does not duplicate TASK-WEB-004's implementation — this task exists for the case where "misc" is picked instead of "web" from the category list, not to add new capability.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Should-have.
**Recommended model:** Gemini Flash High — Tier 1 (reuses TASK-WEB-004's logic, no new design).

### TASK-MISC-003 — Esoteric-format checklist
**Objective:** QR/barcode decode via `zbarimg`, plus a lightweight heuristic flag for esolang source (Brainfuck/Malbolge-style character-set detection — these are recognizable by their restricted character set even without full parsing).
**Preconditions:** None beyond the contract.
**Implementation:** bash for `zbarimg`; the esolang character-set heuristic is simple enough to be a one-line `grep`/`tr` character-class check, not worth a Python script.
**Inputs:** `$1`/`$2` per contract.
**Outputs:** `$2/zbarimg.out`, `$2/esolang_check.out`.
**Acceptance Criteria:**
- QR decode runs automatically if `identify.sh` flagged an image MIME type, not just on manual invocation.
- Esolang heuristic clearly states it's a character-set-based guess, not a confirmed language identification.
**Non-Goals:** Does not attempt to execute/interpret any detected esolang code.
**Assumptions / Unverified Deps:** Per CONTRACT.md §0.
**Priority:** Stretch.
**Recommended model:** Gemini Flash High — Tier 1 (one-line heuristic + thin wrapper).

---

## Open items for sign-off

A short list of the judgment calls made while writing this document set, gathered in one place rather than left scattered through 46 tasks:

1. **[Speculation] "Machine exploitation" interpretation** (Phase 7) — treated as host/service-level exploitation. Confirm or correct once hack4gov's actual category descriptions are known.
2. **Flag format placeholder** (`config/flag_formats.txt`) — a generic `name{...}` guess, not hack4gov's real format. Swap it in at competition start.
3. **Language split** (CONTRACT.md §5) — bash for orchestration/wrapping, Python for the tasks needing binary-safe/algorithmic work (`decode_chain.py`, `classical_cipher.py`, `stego_lsb.py`, `lead_score.py`) or with no bash equivalent (`symbex_report.py`). Flagged as a real evaluation, not a default, but still worth a look before committing.
4. **[Unverified] Two specific tool-existence claims** worth a five-minute check before building on them: whether `binwalk -E` is the correct current entropy flag, and whether a standard package already exists for classical-cipher auto-solving (would replace TASK-CRYPTO-002 with a wrapper task instead of custom code).
5. **Priority tiers** (Must/Should/Stretch, CONTRACT.md §7) — assigned by estimated automation value versus build cost, not by any known timeline to regionals. If there's a hard deadline, worth saying so — the tiers are the same either way, but which ones are realistic to actually finish isn't.
6. **[Unverified] Option-C scope decision (v0.3, CONTRACT.md §9)** — TASK-REV-004, TASK-PWN-004, and TASK-CORE-007 were added on explicit instruction ("I want both") choosing Option C from the automation-scope tradeoff review. That review named two questions as prerequisites to an actual recommendation, and neither has been answered:
   - How much prep time is left before regionals.
   - Any first-hand signal (teammate, coach, prior competitor, direct experience) on what hack4gov's own pwn/rev challenges have actually looked like.
   
   Without those, TASK-REV-004's and TASK-PWN-004's payoff estimates rest on [Speculation] drawn from *other* competitions' writeups (RVCExIITB, Ingehack, generic student CTFs — see `Claude-Project_context_and_background_documentation.md`), not on anything confirmed about hack4gov itself. This is not a reason the tasks were withheld — they're in the list, at Should-have — but it is the reason they're Should-have and not Must-have, and it's why their entries carry [Speculation] tags on the "will this actually find something" question rather than a confident claim either way.
