# ctf-triage — Contract

**Status:** Draft v0.5 — a "make it comprehensive" pass added 13 tasks across 9 existing phases (archive-password cracking, padding-oracle/hash-length-extension attacks, video stego, UPX auto-unpack, a format-string static heuristic, SMB/NFS enumeration, GraphQL introspection, USB-HID reconstruction, historical-snapshot lookup, resume support, and multi-file bundle handling), plus a new Phase 12 listing four categories (Mobile, Blockchain, Cloud, IoT) considered and deliberately deferred rather than half-specced. Full list and caveats: `MASTER-TASKLIST.md`, "Open items for sign-off," item 7. This pass was requested on the stated premise that all 46 prior tasks were already built — **[Unverified]**, since no code or test output has been shared in the conversation that produced this revision; treated as a given premise for scope purposes, not confirmed. Nothing about v0.3's Option-C scope (§9) or v0.4's model-recommendation rubric (§10) changed in this pass — both remain as previously stated.
**Companion doc:** `MASTER-TASKLIST.md`
**Scope:** hack4gov regionals prep — jeopardy CTF, solo use, full internet access assumed available on the competition machine (both stated directly by the user, not inferred).

## Table of Contents

- [L23–L36] 0. How to read this document (and the task list) — Guidance on distinguishing design decisions from checkable claims, unverified tools, and environment assumptions.
- [L37–L79] 1. Directory layout — Complete repository directory structure mapping orchestrator, config, module scripts, and output loot folders.
- [L80–L100] 2. Module interface contract — Standard inputs, outputs, exit codes, and side effects required for all modules and scripts.
- [L101–L104] 3. Task ID scheme — Unique task identifier structure and numbering preservation policy.
- [L105–L118] 4. Config schemas — Required formats and placeholders for flag regex patterns and notification webhook configurations.
- [L119–L134] 5. Language choice per component — Logic split rules, using bash for tool wrapping and Python for unsafe/algorithmic modules.
- [L135–L138] 6. Notification — Trigger conditions and webhook execution behavior for flag discovery and error alerts.
- [L139–L144] 7. Priority tiers (used throughout MASTER-TASKLIST.md) — Criteria definitions for Must-have, Should-have, and Stretch tasks.
- [L145–L150] 8. Python component packaging — Dependency rules and package manager selection heuristics for external libraries.
- [L151–L159] 9. Scope boundary: lead-generation only (added v0.3) — Limits automated fuzzing and symbolic execution to surfacing leads without automated exploitation.
- [L160–L174] 10. Recommended model per task (added v0.4) — Complexity-based model routing mapping specific Gemini, Sonnet, and Opus variants to tasks.

---

## 0. How to read this document (and the task list)

Everything in this pair of documents is one of two things:

1. **A design decision or convention** — a proposal to run with. Not a factual claim, so not individually tagged [Inference]/[Speculation]; just stated as a decision, open to being overruled.
2. **A claim about how something is or will behave** — tool availability, tool behavior, competition environment. These ARE checkable, and are tagged where they appear.

Two blanket notes instead of repeating them across every task:

- **[Inference] — tool availability.** Every task below that names a specific CLI tool assumes that tool is installed or installable via pacman/blackarch (or gem, for the one Ruby exception noted in §5). None of these package names have been checked against a live repo listing while writing this document. TASK-SETUP-001 exists specifically to check them for real, against the actual machine — that's a more reliable check than anything looked up in advance. Until that task has run, treat every tool name here as unverified.
- **[Unverified] — hack4gov specifics.** There is no access to hack4gov's actual rules document. Jeopardy format, solo use, and internet access are what the user stated directly, so those are treated as given. Anything else about the competition environment not stated directly is unverified and this doc doesn't assume it.

One interpretation is flagged individually because it's a genuine guess, not boilerplate: **[Speculation] "Machine exploitation"** isn't a fully standardized CTF category name. This doc treats it as host/service-level exploitation (enumerate a live box, find a foothold) as distinct from "binary exploitation" (single provided binary, local pwn). If hack4gov means something else by it, Phase 7 of the task list needs a rewrite, not a patch.

## 1. Directory layout

```
ctf-triage/
├── docs/
│   ├── CONTRACT.md               # this file
│   └── MASTER-TASKLIST.md
├── ctf.sh                        # orchestrator / fzf entrypoint
├── config/
│   ├── flag_formats.txt
│   ├── notify.conf               # optional webhook, personal convenience only
│   └── wordlists/                # small curated lists, bundled in-repo
├── modules/                      # all obey the same contract; bash unless noted
│   ├── identify.sh
│   ├── forensics.sh
│   ├── stego.sh
│   ├── crypto.sh
│   ├── rev.sh
│   ├── pwn.sh
│   ├── machine.sh
│   ├── web.sh
│   ├── network.sh
│   ├── osint.sh
│   └── misc.sh
├── lib/
│   ├── runner.sh                 # parallel exec + timeouts (GNU parallel); + resume/sentinel support (v0.5)
│   ├── logging.sh
│   ├── flaghunt.sh                # background watcher; calls decode_chain.py
│   ├── notify.sh                  # notify-send + optional webhook
│   ├── decode_chain.py            # Python — recursive encoding detection
│   ├── classical_cipher.py        # Python — Caesar/Vigenère/substitution
│   ├── stego_lsb.py               # Python + Pillow — LSB supplement to zsteg
│   ├── fuzz_leadgen.sh            # bash — afl++/honggfuzz wrapper, lead-gen only (§9)
│   ├── symbex_report.py           # Python — angr reachability report, lead-gen only (§9)
│   ├── lead_score.py              # Python, stdlib only — ranks REV-002/REV-004/PWN-004 output
│   └── bundle_extract.sh          # bash — multi-file archive pre-processing (v0.5, TASK-CORE-009)
├── requirements.txt               # Pillow + angr; decode_chain.py/classical_cipher.py/lead_score.py are stdlib-only
└── loot/
    └── <challenge-name>/
```

No `claims/`, no per-user namespacing under `loot/` — both were team-coordination mechanisms that don't apply to solo use.

## 2. Module interface contract

Every file under `modules/` and every script under `lib/` obeys this contract, regardless of whether it's implemented in bash or Python. `ctf.sh` never calls a sub-tool directly — only a module or lib script.

```
Input:   $1 = path to challenge artifact, OR host:port / URL string
         $2 = working/loot directory for this challenge
         $3 = flag-format prefix — a literal string, NOT a regex (optional;
         defaults to config/flag_formats.txt; see that file's own
         comment for why it stores full regexes while $3 itself only
         ever carries a literal prefix derived from them)

Output:  each sub-tool's stdout/stderr -> $2/<tool-name>.out
         exit 0 = ran to completion (does not mean flag was found — flaghunt
                  checks that separately, asynchronously)
         exit 1 = tool ran, reported an error
         exit 2 = skipped, not applicable (e.g. a file-only module handed a
                  host:port, or a dependency from TASK-SETUP-001 is missing)

Side effect: extracted/decoded artifacts -> $2/extracted/
```

A module may run several sub-tools internally (in parallel via `lib/runner.sh`), as long as each sub-tool's output lands in its own `$2/<tool-name>.out` file. `flaghunt.sh` doesn't care which module or language produced a file — it just watches the whole `loot/` tree.

## 3. Task ID scheme

`TASK-<MODULE>-<NNN>`, zero-padded 3 digits. Modules: `SETUP`, `CORE`, `FORENSICS`, `STEGO`, `CRYPTO`, `REV`, `PWN`, `MACHINE`, `WEB`, `NETWORK`, `OSINT`, `MISC`. IDs are never reused once this document set is treated as final — a removed task leaves a documented gap rather than a reused number, so nothing built against an old ID silently points at something else later. (This first draft has no gaps yet; the discipline starts applying from here forward.)

## 4. Config schemas

`config/flag_formats.txt` — one regex per line:
```
hack4gov\{[A-Za-z0-9_\-]{4,}\}
```
[Inference] Placeholder pattern using the common `name{...}` convention seen across most jeopardy CTFs — swap in the real one from the challenge portal at competition start. Nothing here confirms hack4gov's actual flag format.

`config/notify.conf`:
```bash
WEBHOOK_URL=""    # optional — e.g. a personal Discord DM webhook or ntfy.sh topic
                  # for alerts when stepping away from the machine. Blank = disabled.
```

## 5. Language choice per component

| Component | Language | Reasoning |
|---|---|---|
| `ctf.sh`, all `modules/*.sh`, `runner.sh`, `logging.sh`, `notify.sh` | bash | Orchestration/dispatch and thin wrapping of existing CLI tools. The bottleneck is always the wrapped tool, not the shell around it — Python would add boilerplate here for no measurable benefit. |
| `lib/decode_chain.py` | Python, stdlib only | Recursive multi-encoding detection needs to hold and re-test arbitrary binary data; bash string variables are NUL-unsafe and cannot do this correctly. Used by both `flaghunt.sh` and `TASK-CRYPTO-001` — one implementation, two callers. |
| `lib/classical_cipher.py` | Python, stdlib only | Frequency-scoring against 26 Caesar shifts or a Vigenère key search needs real data structures (`collections.Counter`); no third-party dependency needed. |
| `lib/stego_lsb.py` | Python + Pillow | Bit-plane/pixel access has no reasonable bash equivalent. This is a **supplement to zsteg**, not a replacement — zsteg already covers most standard LSB patterns on PNG/BMP; this fills gaps zsteg misses, not a primary tool. |
| `lib/fuzz_leadgen.sh` | bash | Same reasoning as the rest of the orchestration layer — this is process management (launch `afl++`/`honggfuzz`, enforce the time budget, collect and dedupe the crash directory) around an existing tool, not a reimplementation of fuzzing logic itself. |
| `lib/symbex_report.py` | Python | `angr` is a Python library with no CLI/bash equivalent — using it at all means calling it from Python. |
| `lib/lead_score.py` | Python, stdlib only | Weighted scoring across heterogeneous signal types (a named function string, a crash count, a solved-vs-unsolved symbolic constraint) needs real data structures, same reasoning already applied to `classical_cipher.py`'s use of `collections.Counter` — not a new precedent. |
| `lib/bundle_extract.sh` | bash | Archive-format dispatch and calling out to `unzip`/`tar`/`7z`/`unrar` is orchestration, same as the rest of `lib/` — no algorithmic work happens in this file itself. |
| `xortool`, `RsaCtfTool`, `zsteg`, and every other named CLI tool in the task list | *(external, unmodified)* | Wrapped from bash rather than reimplemented — [Inference] each already exists as a maintained tool doing exactly this job; reimplementing would cost build time for no accuracy gain. |

Reconsidered and rejected during this pass: custom Python for XOR analysis (wrap `xortool` instead) and for entropy detection ([Inference] `binwalk -E` already does this — flag unverified pending TASK-SETUP-001).

## 6. Notification

`lib/notify.sh` fires on two triggers: a flaghunt match, or a module exiting 1 (an error worth a human look). Uses `notify-send` locally always; posts to `WEBHOOK_URL` additionally if set in `config/notify.conf`. No-ops silently if the webhook isn't configured — optional, not required for the tool to function.

## 7. Priority tiers (used throughout MASTER-TASKLIST.md)

- **Must-have** — build this even if regionals is days away.
- **Should-have** — build if there's a normal prep runway.
- **Stretch** — nice to have, cut first under time pressure.

## 8. Python component packaging

`decode_chain.py` and `classical_cipher.py` use only the standard library (`base64`, `binascii`, `codecs`, `gzip`, `zlib`, `collections`) — no environment setup needed beyond a Python 3 interpreter. `stego_lsb.py` needs Pillow, listed in `requirements.txt`. [Inference] `python-pillow` is very likely available as a pacman package on Arch rather than needing pip at all — TASK-SETUP-001 should check pacman first and only fall back to a project-local venv + pip if it isn't packaged.

`symbex_report.py` needs `angr`, which gets added to `requirements.txt` alongside Pillow. [Unverified] Whether `angr` is available as a pacman/blackarch package or needs pip is not checked as of this revision — angr has a substantially larger dependency tree than Pillow (it pulls in its own disassembly/emulation backends), so [Inference] a pip install is more likely to be needed here than for Pillow, but that is a guess based on the package's general complexity, not a check against a live repo listing. TASK-SETUP-001's scope already covers resolving this for real.

## 9. Scope boundary: lead-generation only (added v0.3)

This project wraps and orchestrates fuzzing (`afl++`/`honggfuzz`) and symbolic execution (`angr`) for pwn/rev, per the Option-C decision recorded in the Status line above. The boundary on that work, stated once here so it doesn't need repeating in every task:

- **In scope:** running the fuzzer/symbex tool, collecting and deduplicating its output, and ranking/reporting what it found for a human to read. TASK-REV-004, TASK-PWN-004, and TASK-CORE-007 in `MASTER-TASKLIST.md` cover this.
- **Out of scope, held as a hard line rather than a preference:** anything that takes a crash or a solved symbolic-execution state and constructs, launches, or fires a working exploit automatically. That step stays manual. This line does not move based on framing (competition prep, education, or otherwise) — it's a boundary on the category of tooling itself, not a judgment about intended use.

If a future revision proposes a task that crosses that line, it needs a new contract section, not a quiet addition to an existing module.

## 10. Recommended model per task (added v0.4)

**Framing note, stated once here rather than 46 times:** I cannot verify a performance ranking between Gemini Flash High, Gemini Pro High, Sonnet Thinking, and Opus Thinking on this specific kind of bash/Python CTF-tooling work — no benchmark comparing these four specific configurations against each other on this task type has been checked. **[Unverified].** What follows is a reasoned complexity/stakes rubric — a judgment call about which tasks need more careful reasoning versus which are mechanical — mapped onto the four given options in the order a general "more capability for harder problems" heuristic would suggest. That mapping is **[Inference]**, not a confirmed benchmark result. Treat every "Recommended model" line in `MASTER-TASKLIST.md` as a starting default to override based on actual results, not a settled fact.

Two layers, kept separate so neither is mistaken for the other:
1. **The complexity/stakes tier a task falls into** — this is a judgment call about the task itself, argued from its objective/acceptance-criteria text, and is reasonably defensible on its own terms.
2. **Which named model "belongs" to which tier** — this assumes a general capability ordering across these four options that has not been benchmarked here. If that assumption is wrong, the tier assignments in `MASTER-TASKLIST.md` may still be a reasonable difficulty ranking even if the specific model attached to each tier isn't the right pick.

**Tier 1 → Gemini Flash High.** Single-purpose, minimal branching, well-specified from an existing tool's CLI/output format, low blast-radius if subtly wrong (affects one output file, nothing else depends on it).

**Tier 2 → Gemini Pro High.** Moderate conditional/parsing/sequencing logic across one or more tools, still fundamentally wrap-and-orchestrate rather than original algorithm or security-logic design.

**Tier 3 → Sonnet Thinking.** At least one of: genuine algorithm/statistics design (not just wrapping an external tool), foundational/shared-infrastructure code that several other tasks depend on, or elevated correctness stakes because a bug could affect something outside the local environment (shared competition infrastructure, or another task's precondition check).

**Tier 4 → Opus Thinking.** Reserved for the task combining the highest algorithmic novelty with the highest cost of a subtle mistake. Deliberately kept to a single task in this revision — `TASK-PWN-004` — rather than used as a general "important task" label; diluting this tier across many tasks would make it meaningless as a signal.
