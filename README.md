# ctf-triage

Personal triage/automation tool for jeopardy-format CTF competitions, built for hack4gov regionals prep. Given a challenge file or `host:port`, it categorizes it (interactively via `fzf`, or by argument) and dispatches to a category-specific module that runs the relevant CLI tools, watches for the flag, and gets out of the way.

*A framing note before anything else, per this project's own convention (CONTRACT.md §0): this file mixes direct facts about the current document set — task counts, directory structure, what has and hasn't been built — with inline-tagged inferences and unverified claims about the external environment (hack4gov's actual rules, tool availability on the competition machine). Each tag applies only to the sentence it's attached to; nothing here chains an unverified claim into a later "fact" without re-flagging it.*

**Status:** Spec at v0.5, 59 tasks total. The 46 original tasks are reported complete by the project owner — **[Unverified]** from this document set alone, since no code or test output accompanies these three files; treated as a given premise, not something confirmed here. The 13 tasks added in v0.5 (see `MASTER-TASKLIST.md` Phase 12 and "Open items," item 7) are definitely not yet built — they didn't exist before this revision. That distinction is a direct statement about this project's own history, not a guess.

## Read next, in order

1. **`docs/CONTRACT.md`** — the actual contract: directory layout, module interface, language choices, and the scope boundary this project holds to (§9). Read this first; everything else assumes it.
2. **`docs/MASTER-TASKLIST.md`** — the 59 planned tasks, one per file/behavior, each with acceptance criteria and its own assumptions/unverified-deps line.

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
├── requirements.txt   Pillow + angr; every other Python file is stdlib-only
└── loot/<challenge>/  per-challenge working directory, created at runtime
```

## Planned usage (not yet functional)

Per `TASK-CORE-001`: running `./ctf.sh` with no arguments is planned to drop into an interactive `fzf` category picker rather than erroring; given a challenge file or `host:port`, it's planned to run `identify.sh` first and then dispatch to the matching module. That's the design target from `CONTRACT.md` §2 and `MASTER-TASKLIST.md` Phase 1. [Inference] The exact CLI flag syntax beyond a bare path/target argument isn't fully specified in either document yet — I'm not inventing one here to make this section look more finished than the spec actually is. Worth deciding before `TASK-CORE-001` is built, not after.

## Scope

- Target: hack4gov regionals, jeopardy format, solo use, full internet access assumed on the competition machine. All three are stated directly, not inferred.
- Everything else about hack4gov's actual environment is **[Unverified]** — there is no access to hack4gov's rules document. `config/flag_formats.txt`'s regex is an **[Inference]** placeholder using a common `name{...}` convention, meant to be swapped for the real one at competition start.

## Current build priorities (59 tasks total)

| Tier | Count | Meaning (`CONTRACT.md` §7) |
|---|---|---|
| Must-have | 18 | Build even if regionals is days away |
| Should-have | 32 | Build if there's a normal prep runway |
| Stretch | 9 | Cut first under time pressure |

The Should-have count includes the three v0.3 additions — `TASK-REV-004`, `TASK-PWN-004`, `TASK-CORE-007` — fuzzing/symbolic-execution lead-generation for pwn/rev, added per an explicit scope decision to build both that automation and the original category-deepening plan, rather than one or the other. That decision was made without either of its two stated prerequisite questions answered. So those three tasks' actual payoff is **[Speculation]**, not a confident claim in either direction. Detail: `MASTER-TASKLIST.md`, "Open items for sign-off," item 6.

The v0.5 pass added 13 more tasks — closing gaps like archive-password cracking and multi-file bundle handling that a "completely comprehensive" review surfaced — plus a Phase 12 naming four categories (Mobile, Blockchain, Cloud, IoT) that were considered and **deliberately not** built out, since their relevance to hack4gov specifically is **[Speculation]** and each would need its own dedicated sub-phase to do properly rather than a single bolted-on task.

## Open before build starts

Full list: `MASTER-TASKLIST.md`, "Open items for sign-off" (7 items). The two with the largest effect on what's actually worth building next:

1. Prep time remaining before regionals — changes which Should-have tasks are realistic to finish.
2. Any first-hand signal on hack4gov's own past pwn/rev challenges — the one thing that would turn `TASK-REV-004`/`TASK-PWN-004` from [Speculation] into an actual recommendation, in either direction.

Item 7 is procedural rather than a build-priority question: it records that the v0.5 expansion was requested on an [Unverified] premise (all 46 original tasks reported complete) and names four new tasks whose *tool name*, not just tool availability, still needs a real check.