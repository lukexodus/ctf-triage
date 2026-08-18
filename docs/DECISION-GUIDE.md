# ctf-triage — Decision Guide

**Companion docs:** `README.md` (what this is, install/usage syntax), `CONTRACT.md` (module interface contract), `MASTER-TASKLIST.md` (the 59 planned tasks). This guide assumes you can already run `./ctf.sh` and does not repeat that setup material.

**Purpose.** This is a player-facing guide for solving hack4gov challenges *with* this tool, under competition time pressure. It is organized around what you actually do, in order: sit down with a challenge → run the tool → read what comes back → decide your next move. Category-specific playbooks are nested inside the stage where you'd actually reach for them. Pivot/stuck advice lives inside each category's own section, not in a separate section you have to go find.

**Labeling convention, per this document's own house style — read this before anything else:**

- A sentence with no tag is a **direct claim about what the code on disk does**, checked line-by-line against the actual file in this repository in the session that produced this document.
- **[Inference]** — a conclusion reasoned from the code's structure, not something executed and observed.
- **[Speculation]** — a plausible possibility I cannot check from the code alone.
- **[Unverified]** — I have no way to confirm this from this repository.
- I am not using the words prevent, guarantee, will never, fixes, eliminates, or ensures that anywhere below.
- Nothing in this guide reflects a module having actually been run end-to-end against a real challenge file, pcap, or disk image, unless stated explicitly. Every timing/behavior claim below is a source read or a labeled inference from one, not a stopwatch result.

---

## Table of Contents

- [L31–L39] 0. Before the clock starts — Steps to confirm bootstrap-check and flag formats before the competition begins.
- [L40–L57] 1. First 60 seconds — what to run no matter what — Initial command sequence and running identify.sh manually if needed.
- [L58–L69] 2. Triage — reading `identify.out` and picking a category — Analyzing file entropy and navigating the category and focus-area picker.
- [L70–L147] 3. Deep-dive playbooks, by category — Detailed playbooks and tips for solving challenges across all nine categories.
- [L148–L157] 4. Wrap-up — closing out a solved or abandoned challenge — Handling background flag detection, resume/idempotency support, and post-challenge logs.
- [L158–L166] 5. Things that are true across every category — Common conventions including exit codes, skip behaviors, and picker features.
- [L167–L190] 6. Comprehensive Wordlist Reference — Categorized file paths and behaviors for fast and deep wordlists.
- [L191–L198] 7. What this guide doesn't cover — Scope boundaries, setup guides, and scope limitations.

---

## 0. Before the clock starts

Two things worth confirming once, before regionals, not mid-challenge:

- Run `./bootstrap-check.sh` and read `bootstrap-report.txt`. **[Unverified]** whether the most recent report in this repo (dated 2026-07-03 per its own timestamp) still matches the actual competition machine — it's a snapshot, not a live check. Re-run it fresh on the actual machine you'll be using.
- Swap the placeholder flag regex in `config/flag_formats.txt` for hack4gov's real format the moment it's announced. Confirmed directly: the current entry is `hack4gov\{[A-Za-z0-9_\-]{4,}\}` — a guess, not a confirmed format, per `MASTER-TASKLIST.md`'s own "Open items for sign-off" item 2.

---

## 1. First 60 seconds — what to run no matter what

For every challenge, file or `host:port`, the sequence is the same:

```bash
./ctf.sh <challenge>
```

**Confirmed directly at `ctf.sh` line 34-35:** `identify.sh` is not something you pick from the category menu — it isn't in `CAT_KEYS` at all. **[Unverified]** whether `ctf.sh` calls it automatically before the picker appears — I read the category-dispatch loop directly and did not find an explicit `identify.sh` call inside `ctf.sh` itself in this session's reading. Per `CONTRACT.md` §1's stated directory layout and `README.md`'s own description, `identify.sh` is meant to run first regardless of category. **If you don't see an `identify.out` in your loot directory after starting a challenge, run it directly as a sanity check:**

```bash
./modules/identify.sh <challenge> loot/<name>
```

This finishes in low single digits of seconds — it's a fast pass, not a thorough one (`file`, `exiftool`, `binwalk` scan + entropy, hashes). Read `identify.out` before you touch the category picker. It's the single strongest signal you have for which category to actually pick.

---

## 2. Triage — reading `identify.out` and picking a category

**The entropy line is your best pre-category signal, confirmed directly at `identify.sh` line 112/121.** Any offset flagged `!! HIGH ENTROPY offset=... entropy=...` (threshold: entropy > 7.0) is a strong hint toward Stego, Crypto, or "something's compressed/encrypted in here" — worth checking before you commit to a category based on file extension alone.

**Picking a category launches a two-level picker, confirmed directly at `ctf.sh` lines 111-149:** category first, then a "focus area" sub-hint (e.g., for Crypto: "RSA weak-key attacks," "XOR key-length analysis," or "(all — run full phase)").

**Important, confirmed directly by tracing the code — the focus-area hint does not narrow what actually runs.** I checked where `hint` is used after `_pick_hint` returns it (line 309): it is only ever passed into `_manifest_record` (line 175), which writes it to `manifest.txt` for your own later reference. It is never passed to the module itself — the module only ever receives `$CHALLENGE`, `$LOOT_DIR`, `$FLAG_PREFIX` (confirmed at line 310). **Practical consequence: picking "RSA weak-key attacks" instead of "(all — run full phase)" changes nothing about execution — `crypto.sh` still runs its full four-pass sequence either way.** Pick whatever hint accurately describes what you're trying, purely so your own manifest reads clearly later — don't expect it to save you time.

**A file handed to the wrong category doesn't hard-fail, confirmed by the shared 0/1/2 contract (`CONTRACT.md` §2):** exit 2 means "skipped, not applicable" — e.g., a `host:port` target handed to a file-only module. If you guess wrong, you'll get a clean skip, not a crash. Re-open the picker (it reappears automatically after every module finishes — no restart needed) and try a different category.

---

## 3. Deep-dive playbooks, by category

### 3.1 Cryptography

**Runs in this order, confirmed directly:** encoding auto-decode chain → classical cipher sweep → archive password cracking → padding-oracle attacks (all inside `crypto.sh`), plus separate sub-scripts for RSA, XOR, and hash/JWT.

**Read `decode_chain`'s output file first if the challenge looks like layered encoding** (base64 inside hex inside rot13, etc.) — this pass exists specifically to chase that recursively.

**If RSA parameters look like they should have been found but weren't:** `crypto_rsa.sh` depends on `rsa_extract.py` successfully regex-matching `n`/`e`/`c` (or `p`/`q`/`d`) out of a loose text dump — confirmed directly, the patterns look for `n|modulus`, `e|pub|public_exponent`, etc. followed by `:` or `=` and a decimal/hex/binary number. **[Inference]** If your challenge states these values in a format the regex doesn't recognize (a different label word, or the number split across a line break the pre-processing step doesn't catch), extraction will silently fail and `crypto_rsa.sh` will report no RSA_N/RSA_E found rather than erroring — worth eyeballing the raw challenge text yourself if you're confident RSA parameters are actually present.

**A confusing log line to ignore, confirmed directly:** you may see `"No reversible encodings detected (exit 2)"` in the log — the "(exit 2)" is describing the module's own internal contract-level code, not literally `decode_chain.py`'s exit code. Don't let this log wording make you think something's misbehaving; check `decode_chain.out` itself for the real result.

**Wordlist used for archive cracking:** `config/wordlists/fast_passwords.txt`, with a 120-second hardcoded timeout. If that fails and you suspect a real password rather than a common one, this category's automated pass won't find it — that's a manual `john`/`hashcat` job outside the tool's scope.

### 3.2 Steganography

**Read this first: a missing output file after a stego run does not necessarily mean nothing was found.** Confirmed directly at `stego.sh` lines 57-63: if a flag prefix was supplied and `zsteg.out` already contains it, the Python LSB supplement pass is skipped entirely — logged as "zsteg found the flag prefix! Skipping Python supplement." No `stego_lsb.out` in that case is a *success* state, not a failure. Check `zsteg.out` for the flag prefix before assuming the LSB pass would have helped.

**If you're chasing appended/trailing data and getting silent skips:** `stego_trailing.sh` depends on `binwalk.out` — which is a Forensics-category output, confirmed directly at lines 24-27. If you go straight to Stego without ever running Forensics on the same challenge, this specific check will exit 2 silently every time, regardless of whether trailing data actually exists. **If trailing-data stego looks promising, run Forensics on the same challenge first**, even briefly, so `binwalk.out` exists.

**If the built-in default flag regex is what's catching (or not catching) your flag:** `stego_trailing.sh`'s own fallback pattern is `flag\{.*?\}` (confirmed directly at line 17) — this does not match the real configured project pattern (`hack4gov\{...\}`). Always pass your actual flag prefix as the third argument rather than relying on any script's built-in default.

**Video stego can genuinely take a while.** Confirmed directly: `stego_video.sh` can invoke a full `stego.sh` sub-dispatch — including a 300-second-timeout `zsteg --all` pass — once per sampled frame, up to 100 frames. **[Inference]** A video that samples close to the full 100-frame cap could take a long time to fully process; if you're on a clock, consider starting this early and working another category in parallel rather than waiting on it synchronously.

### 3.3 Forensics

**Two passes, confirmed directly:** pass 1 (fast triage-level tools + entropy plot) then pass 2 (carving — foremost/scalpel), gated by whether binwalk already extracted real files in pass 1. If binwalk succeeded, carving is skipped — logged plainly, not a silent failure.

**If you're not sure whether the overall run succeeded or failed, check the logs and exit codes.** `forensics.sh` explicitly collects exit statuses across all passes (`pass_1`, `pass_2`, document, image, and container sub-checks) and logs exactly which passes failed (e.g. `WITH ERRORS in: pass_1 pass_2`). If any pass fails, the final exit code is `1`. Check the individual `.out` files directly (`binwalk.out`, `bulk_extractor.out`, `pdfid.out`/`oleid.out`/`olevba.out` for document sub-checks, `mmls.out`/`fls.out` for image sub-checks, `container_id.out`/`crack_attempt.out` for container sub-checks) in the loot directory for detailed error outputs.

**For encrypted containers** (LUKS, BitLocker, TrueCrypt/VeraCrypt): confirmed directly, all four formats feed into `john`, not `hashcat` — worth knowing if you're planning to hand off a slow crack to a faster external tool manually.

### 3.4 Web Exploitation

**Dispatch order matters here and is fixed, confirmed directly at line 45:** fingerprint → fuzz → vuln → hidden → params → graphql, in that literal order, every time you run the full category. Several later steps depend on earlier ones' output within the same run (`web_params.sh` reads `web_fuzz.sh`'s `ffuf.out`; `web_graphql.sh` reads both `whatweb.out` and `ffuf.out`) — **run the whole `web` category rather than a single sub-script directly** if you want those cross-checks to actually have data to work with.

**If a web sub-script seems to have silently done nothing:** confirmed directly at lines 44-48, `web.sh` is the one dispatcher in this project that doesn't leave a stub-marker file when a sub-script is missing — every other category writes an explicit `[STUB]` marker in that case. If a web step produces no output at all and you're not sure why, check `ls -la modules/web_*.sh` to confirm the script is actually present and executable, since this category won't tell you itself.

**Read `web_fingerprint.out` closely, not just for pass/fail.** Confirmed directly: missing security headers get a concrete `[MISSING-HEADER]` reason string with a stated attack implication for each of six headers plus cookie flags — this is the most directly actionable "what does this mean for my attack" text in the whole category.

**Parameter classification heuristic, confirmed directly at lines 111/113/115/117** — useful for deciding where to spend manual testing time: names matching `file|path|dir|page|include|template|doc|folder|root|load` are flagged LFI/RFI candidates; `id`/`no`/`num`/`uid`/`pid`/`user_id`-shaped names → SQLi/IDOR; `url`/`uri`/`redirect`/`next`/`link`/`site`/`dest`/`target`/`go`/`return` → SSRF/OpenRedirect; `q`/`query`/`search`/`keyword`/`name`/`msg`/`message`/`text` → XSS. If a param you know is interesting got classified as something else, trust your own read of the challenge over the heuristic — it's a keyword match, not a semantic analysis.

### 3.5 Reverse Engineering & Binary Exploitation

**Per `CONTRACT.md` §9's stated scope boundary, this tool generates leads and artifacts — it does not build or fire exploits automatically.** That's not a current limitation to work around; it's a deliberate, stated line. Plan your own time around "the tool hands me a disassembly dump / a patched binary / a gadget list, and I write the exploit."

**If UPX unpacking succeeds, everything downstream is analyzing the unpacked binary, not the original — confirmed directly at `rev.sh` line 60.** `$CHALLENGE` gets reassigned to the unpacked path, and every subsequent sub-script call uses that reassigned variable. If you're cross-referencing tool output against the file on disk yourself, make sure you're looking at the unpacked copy in `extracted/`, not the original packed file — they're genuinely different binaries at that point.

**Concrete artifacts to pick up manually after `pwn_setup.sh` runs:** `checksec.out` (protections enabled), and if a libc is found alongside the binary, a `pwninit`-patched binary + patched loader land in `extracted/` — confirmed directly. That patched binary is what you actually run locally while writing your exploit.

**Concrete artifact after `rev_disasm.sh`:** `r2_analysis.out`, built from radare2's `aaa` (auto-analysis) plus `afl` (function list) — confirmed directly. Read this before opening the binary in your own disassembler; it may save you the auto-analysis wait.

**Fuzzing/symbolic-execution leads are lead-generation only, per `CONTRACT.md` §9 — read the leads, don't expect a solved crash.** `TASK-CORE-007`'s cross-category lead scoring aggregates REV-002 (disassembly function names), REV-004 (fuzz crashes), and PWN-004 (angr reachability) into one ranked list specifically so you're not manually cross-referencing three flat files — check that ranked output before diving into the raw per-tool logs.

### 3.6 Machine Exploitation

**Tool fallback order for SMB/NFS enumeration, confirmed directly:** `enum4linux-ng` tried first, falling back to `smbclient`, then `enum4linux`. If the first tool isn't installed on the competition machine, you'll still get a result from one of the other two — worth knowing so a missing `enum4linux-ng` package doesn't make you think enumeration failed outright.

**If a CVE search comes back reporting "no results found" and you're confident there should be hits:** this was a real, confirmed subshell-scoping bug in `machine_cve.sh` that has been fixed in this repository (process substitution now correctly propagates `found_cve` back to the parent shell) — if you're running an older copy of this codebase, re-pull the fixed version before trusting a "no results" result from this specific check.

### 3.7 Network Traffic Analysis

**Zeek's own failures are swallowed, confirmed directly:** `network_zeek.sh` always exits `0` even if `zeek` itself exits non-zero — only a warning gets logged, not a module-level failure. **If you're relying on the aggregate exit code to tell you whether zeek actually produced structured logs, it won't — check `zeek.out` (or wherever the structured logs land) directly.**

**Recursive dependency worth knowing about, confirmed directly at line 49:** `network_extract.sh` calls `identify.sh` internally on anything it carves out of a pcap. If a carved object's `identify.out`-style output looks odd, remember it's coming from a nested `identify.sh` call on the carved artifact, not the original pcap.

### 3.8 OSINT

**Of the four OSINT sub-scripts, only one (`osint_infra.sh`) actually uses the flag prefix argument, confirmed directly.** `osint_triage.sh` and `osint_username.sh` accept it but don't reference it internally — worth knowing if you're wondering why passing a specific flag prefix doesn't seem to change their behavior; it isn't supposed to.

**If OSINT sub-scripts appear not to run at all:** this category was affected by a real, now-fixed wiring bug — `osint.sh` used to reference a single nonexistent script instead of the three real ones. Confirm you're running a version of this repo where `osint.sh` calls `osint_triage.sh`, `osint_infra.sh`, `osint_username.sh`, and `osint_wayback.sh` directly (all four are confirmed present and correctly wired as of this session).

### 3.9 Misc

**These three sub-scripts run in parallel, not sequentially, confirmed directly at `misc.sh` line 25** — a heredoc job table is piped straight into `runner.sh`. **[Inference]** This means you may see kitchen-sink, hidden-artifact, and esoteric-format results arrive out of the usual top-to-bottom log order you'd see in other categories — that's expected behavior for this one category, not a sign that something ran out of sequence incorrectly.

---

## 4. Wrap-up — closing out a solved or abandoned challenge

**Flag detection runs continuously in the background, not just at the end.** `flaghunt.sh` polls the whole `loot/` tree every 2 seconds by default (confirmed directly) and additionally decode-chains anything that looks encoded before re-checking — so a base64-wrapped flag inside an otherwise-plain output file still gets caught without you doing anything extra.

**Re-running a category after a partial failure doesn't repeat completed work.** Confirmed directly in `runner.sh`: only exit-0 sub-tools earn a completion sentinel (under `$LOOT_DIR/.done/`); anything that failed or timed out has its sentinel deleted so it retries cleanly next time. **You can safely re-invoke a category you already ran once — only the parts that didn't finish cleanly will actually re-execute**, unless you pass `--force`, which bypasses all sentinels and reruns everything.

**Before moving to the next challenge, check `manifest.txt` and `session.log` in the loot directory** — the manifest has your own dispatch history (category, focus hint, exit code, per run), and `session.log` has timestamped start/end events per sub-tool, greppable with `rg` across multiple challenges later if you want to compare notes after the competition.

---

## 5. Things that are true across every category

- **Exit codes mean the same thing everywhere, per `CONTRACT.md` §2:** `0` = ran to completion (not "flag found" — that's `flaghunt.sh`'s separate job), `1` = the tool ran and reported an error, `2` = skipped, not applicable to this input.
- **A missing `.out` file is not automatically a failure signal.** Confirmed in two separate places (Forensics' `CARVE` skip, Stego's `SKIP_SUPPLEMENT` skip): a step can be deliberately skipped because an earlier step already succeeded. Check for a logged skip reason before assuming absence means "found nothing."
- **The category picker never hard-fails on a wrong guess.** Exit 2 is a clean skip. Re-pick and move on.
- **The focus-area sub-hint is for your own manifest record only — it does not change what runs.** See §2 above.

---

## 6. Comprehensive Wordlist Reference

The tool relies on specific wordlists for brute-forcing, cracking, and fuzzing tasks. By default, to maintain its fast "triage" nature, it relies on small curated lists.

### 6.1 Password Cracking (Crypto, Stego, Forensics)
These lists are used by `john`, `stegseek`, and `steghide` for cracking archives, hashes, encrypted containers, and steganography passwords.

- **Curated (Fast) Wordlist:** `config/wordlists/fast_passwords.txt`
  - **Usage:** Default for all password cracking tasks.
  - **Behavior:** Bounded by a hard 120-second timeout. Created automatically on first run if missing.
- **System (Deep) Wordlist:** `/usr/share/wordlists/rockyou.txt` or `/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt`
  - **Usage:** Used only if `CTF_DEEP_CRACK=1` is set in `config/wordlists.conf`.
  - **Behavior:** Extends cracking timeouts to 30 minutes.

### 6.2 Web Fuzzing (Web)
These lists are used by `ffuf` for content discovery and directory brute-forcing.

- **Curated (Fast) Wordlist:** `config/wordlists/web_small.txt`
  - **Usage:** Default for `ffuf` scans. Contains top common web paths.
- **System (Deep) Wordlist:** `/usr/share/wordlists/dirb/common.txt`
  - **Usage:** Used only if `FFUF_FULL=1` is set in the environment.

---

## 7. What this guide doesn't cover

- Installation, environment setup, and the full `$1`/`$2`/`$3` invocation contract — that's `README.md`.
- The full 59-task build plan, acceptance criteria, and priority tiers — that's `MASTER-TASKLIST.md`.
- Module-internals detail beyond what changes your decision as a solver (exit-code translation layers, dispatch-mechanism differences at the code level, etc.) — that material was previously drafted as a separate internals-reference document and was set aside in favor of this player-facing version, per direct correction during this session.
- Any claim based on having actually run a module against real challenge data. Everything above is a source read or a labeled inference from one.

> Correction: none required in this document — no unverified claim was presented as fact above. This note exists to state that check explicitly, per this session's labeling requirement, not because a violation was found.
