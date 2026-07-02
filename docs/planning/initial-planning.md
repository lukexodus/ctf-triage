This is a solid idea, and it fits the same pattern as your existing bash/fzf tooling — a dispatcher that takes a small amount of human-provided context (category, flag prefix, hints) and automates the repetitive triage work so you can spend your limited competition time on the actual reasoning. I'll give you my assessment first, then a proposed architecture.

## My assessment

[Inference] Full auto-solve is not realistic for most categories. Crypto, reverse engineering, and binary exploitation almost always require a human to read code, spot a weakness, and decide on an approach — those are reasoning tasks, not enumeration tasks. Where automation earns its keep is **recon and triage**: running the 15 things a experienced player would run by hand anyway (file, strings, exiftool, binwalk, checksec, nc probes, etc.) in parallel, before you've even opened the file. That's the same value proposition as autorecon-style tools in pentesting — not "solve for me," but "hand me the map."

So I'd frame this project's real goal as: **minimize time-to-first-lead**, not "minimize time-to-flag." The flag-grep automation is the one place where genuine automation is achievable and valuable (see below).

## Core architecture

```
ctf-triage/
├── ctf.sh                  # main orchestrator / fzf entrypoint
├── config/
│   └── flag_formats.txt    # regex patterns per competition, e.g. hack4gov{.*}
├── modules/
│   ├── identify.sh         # universal first pass, always runs
│   ├── forensics.sh
│   ├── crypto.sh
│   ├── stego.sh
│   ├── rev.sh
│   ├── pwn.sh
│   ├── web.sh
│   ├── network.sh
│   └── osint.sh
├── lib/
│   ├── flaghunt.sh          # background grep-everything-for-flag-format
│   ├── logging.sh
│   └── runner.sh            # parallel exec w/ timeouts
└── loot/<challenge_name>/   # per-challenge working dir, timestamped
```

**Flow:**
1. You run `ctf.sh` with the file/target, a flag-prefix regex, and (via fzf) pick category + optional hints.
2. `identify.sh` always runs first — `file`, `exiftool`, `binwalk -e`, entropy check (`ent` or a quick Python Shannon entropy calc), hashes. This alone often tells you the category was misfiled (e.g., "stego" challenge that's actually forensics on a corrupted header).
3. Based on category selection (not auto-detection — I'd resist the urge to make this fully automatic; a human picking the category from the challenge portal is more reliable than heuristics), the matching module runs its checklist in parallel with per-tool timeouts.
4. Every tool's stdout/stderr is written to `loot/<challenge>/<tool>.out`.
5. `flaghunt.sh` runs continuously in the background (or as a final pass) with `grep -rE` across the whole loot directory against your flag-format regex, plus common encodings (base64, hex, rot13) it decodes-then-greps.
6. fzf gives you a live picker over the output files so you can jump straight to whichever tool produced something interesting, similar to your prompt-library UX.

## Per-category tool chains (examples, not exhaustive)

- **Forensics**: `exiftool`, `binwalk -e`, `foremost`/`scalpel`, `volatility3` (if memory dump), `bulk_extractor`, `pdf-parser`/`pdfid` for PDFs
- **Stego**: `zsteg`, `steghide` (dictionary-assisted), `stegseek`, `stegsolve`-equivalent CLI (or note it needs GUI), LSB extraction script, spectrogram check for audio (`sox`/`audacity` batch)
- **Crypto**: `CyberChef` magic-recipe equivalent (there's a CLI, or self-host), auto base-detection (base32/58/64/85), classical cipher solvers (`RsaCtfTool` for RSA-specific weak-key attacks), `xortool` for XOR
- **Rev**: `file`, `checksec`, `strings -n 8`, quick `ghidra`/`radare2` headless auto-analysis dump, `strace`/`ltrace` if runnable
- **Pwn**: `checksec`, `pwninit`, libc version fingerprinting (`pwn checksec` + `one_gadget` if libc provided)
- **Web**: `whatweb`, `nikto` (careful — only against the provided competition target, never anything else), `wpscan` if CMS-fingerprinted, directory brute (`ffuf`/`gobuster` with a small fast wordlist first)
- **Network**: `tshark` batch stats, protocol hierarchy dump, `NetworkMiner`-equivalent extraction of files/creds from pcap, `zeek` logs
- **OSINT**: mostly not automatable safely/reliably — I'd keep this as a checklist/prompt tool rather than a script (reverse image search, metadata pull, username correlation via manual lookups)

[Inference] Given blackarch is your base, almost everything above is already packaged (`pacman -S <tool>` or in the blackarch repo group), so the build is mostly glue code, not tool installation.

## The one genuinely high-leverage automation: flag hunting

Since you know the flag prefix in advance, a background watcher that:
- greps every new file dropped into `loot/` against the format regex
- auto-tries common decodings (base64/hex/rot13/gzip) on any blob that doesn't match plaintext but looks encoded (entropy heuristic)
- pops a fzf notification/desktop notify (`notify-send`, fits Hyprland) the instant a match is found

...is the part that actually saves clock time regardless of category, because you stop manually re-grepping every tool's output.

## What I'd build first

1. `identify.sh` + `flaghunt.sh` + the fzf shell — this alone is useful immediately and is category-agnostic.
2. Forensics + stego modules (highest tool-count-to-reasoning ratio, so automation pays off most).
3. Network module (pcap triage is very mechanical).
4. Crypto module last, since most crypto challenges need bespoke reasoning per-challenge and the "automatic" part is really just "try the 10 most common weaknesses and bail to human judgment."

[Speculation] Pwn and rev will likely always be the modules with the lowest automation ROI for you, since they're the categories where deep manual analysis matters most — I'd keep those modules thin (just environment setup + checksec + initial disassembly dump) rather than trying to build an auto-exploit pipeline.

If this direction works for you, I can help scaffold `ctf.sh`, `identify.sh`, and `flaghunt.sh` as a starting point — those three give you a working triage loop you can extend module-by-module during practice rounds before regionals.

---

Good call to lock the meta-approach before generating specs for 10 categories — that's exactly the kind of decision that's expensive to redo once written. Let me ground the hack4gov-specific assumptions first instead of guessing, then reason through sequencing, then ask you the couple of things only you can answer.## What's confirmed about Hack4Gov (and what isn't)

Hack4Gov is a real, ongoing competition — an annual initiative led by DICT's Cybersecurity Bureau and the Philippine National Computer Emergency Response Team (NCERT/CERT-PH), aimed at building practical cybersecurity skills through simulated attack environments. Structurally, it runs as Provincial → Regional → National tiers, so "regionals" sits between a provincial/school-level qualifier and the national finals.

Category-wise, this lines up with what you already told me: recent regionals have run Web Exploitation, Digital Forensics, and OSINT, and a separate national-qualifying leg listed web exploitation, forensics, and reverse engineering as a "time-sensitive gauntlet" format — consistent with jeopardy-style, point-per-challenge scoring rather than attack-defense: one regional recap notes members completing challenges worth a fixed point value each. Format is also short — one regional ran a single day from 10:00 a.m. to 5:00 p.m. — a ~7-hour window, which matters for how much you should lean on automation (every minute of manual re-grepping is a real cost at that timescale).

Team size: most recaps describe teams of four, though one winning team fielded three plus a mentor. [Inference] Hack4Gov appears to run on small fixed teams rather than solo entries, but I don't know your specific team's arrangement — see the question below.

Region: [Inference] Region 3 covers Central Luzon, and a past Region 3 regional was held at the Subic Bay Exhibition and Convention Center — if your regionals follows that pattern, this is likely your region. I cannot verify this is your specific 2026 event, venue, or date.

On the things that actually change how I'd design the tool — **whether contestant machines get general internet access, whether pre-built tooling/scripts are allowed at all, and any specific banned-tool list** — I do not have access to that information. Nothing in what I found addresses rules mechanics at that level of detail, and I'm not going to guess at something this consequential.

## How I'm labeling things from here

Per your preferences: recommendations and proposed conventions below are judgment calls, not factual claims — I'm presenting them as options for you to confirm or override, so they're not individually tagged [Inference] (that tag is reserved for factual/predictive claims about how something _is_, not proposals about what we _should do_). Where I do assert something that could be checked and is right or wrong, it's labeled, and each unverified step is labeled on its own rather than one tag covering a chain of reasoning. If I slip and state something as fact that turns out to be a guess, flag it and I'll say so directly.

## Sequencing: neither pure task-list-first nor pure skeleton-first

My recommendation is a short **contract** step before the task list, not after it. Reasoning: every self-contained task spec (forensics module, stego module, etc.) has to make assumptions about _how it talks to the orchestrator_ — what arguments it receives, where it writes output, how flaghunt knows to watch that output. If that interface isn't nailed down first, you either bake inconsistent assumptions into 10+ separate specs, or you write the specs generically and end up re-touching all of them once the real interface is decided. That's the same category of problem as dangling cross-references between spec docs — cheap to avoid up front, expensive to reconcile after the fact.

So: **Contract → Master Task List → Skeleton/code** (the skeleton itself, and likely the actual implementation, happens later — probably task-by-task, plausibly via an agentic coding tool working off the task list directly, since that's exactly the format self-contained tasks are good for).

## Draft module contract (Phase 0)

```
Module contract — draft, open to revision

Input:   $1 = path to challenge artifact, OR host:port / URL string
         $2 = working/loot directory for this challenge
         $3 = flag-format regex (optional override of config default)

Output:  each sub-tool's stdout/stderr → $2/<tool-name>.out
         exit 0 = completed normally (flaghunt checks output separately)
         exit 1 = tool ran, reported an error
         exit 2 = skipped — not applicable (e.g. file-only module given a host:port)

Side effect: extracted/decoded artifacts → $2/extracted/
```

Directory layout, extending what I sketched last time:

```
ctf-triage/
├── docs/
│   ├── CONTRACT.md          # this interface, formalized
│   └── MASTER-TASKLIST.md   # the task backlog
├── ctf.sh
├── config/flag_formats.txt
├── modules/{identify,forensics,stego,network,web,crypto,pwn,rev,osint,misc}.sh
├── lib/{flaghunt,logging,runner}.sh
└── loot/<challenge_name>/
```

## Proposed task-spec template

|Field|Purpose|
|---|---|
|ID|`TASK-<MODULE>-<NNN>` (e.g. `TASK-STEGO-003`)|
|Title|One line|
|Objective|What it achieves, why it's needed|
|Preconditions|Other TASK-IDs or contract elements it depends on|
|Inputs|Exact args/files/env vars consumed|
|Outputs|Exact files + exit codes produced, per the contract|
|Acceptance Criteria|Concrete, testable "done" conditions|
|Non-Goals|What it explicitly does not cover, to keep scope from drifting into other tasks|
|Assumptions / Unverified Deps|Anything relied on but not confirmed — tool availability, package name, competition rule — tagged [Inference]/[Unverified]|
|Priority Tier|Which phase, how critical for regionals readiness|

That last field operationalizes your epistemic-labeling requirement at the task level for the whole project, not just this chat — every task that assumes a package name or a rule I haven't verified carries that flag forward until someone checks it.

## Proposed phase order

1. **Phase 0** — Contract (this doc, formalized)
2. **Phase 1** — Core backbone: `ctf.sh` orchestrator, `identify.sh`, `flaghunt.sh`, `runner.sh`/`logging.sh`, plus a `TASK-SETUP-001` dependency-check/bootstrap task. Runs regardless of category.
3. **Phase 2** — Forensics + Stego (highest tool-count-to-reasoning ratio, per our first pass)
4. **Phase 3** — Web + Network (recon-heavy, mechanical, scoped strictly to competition-provided targets)
5. **Phase 4** — Crypto (most bespoke reasoning per challenge, so "automatic" mainly means trying common weaknesses before bailing to you)
6. **Phase 5** — Pwn + Rev (thin: environment setup, `checksec`, initial disassembly dump — deep exploitation stays manual)
7. **Phase 6** — OSINT + Misc (checklist references, not real automation — both categories resist a fixed pipeline by nature)

## Defaults I'm running with unless you say otherwise

- Matching the bash/fzf/ripgrep conventions from your existing prompt-library setup rather than introducing a new toolchain style
- Challenges are downloadable files for forensics/crypto/stego/rev/osint/misc, and live remote services (nc/http) for pwn/web/network [Inference — standard jeopardy-CTF convention, not confirmed for Hack4Gov specifically]
- Web/network modules only ever touch competition-provided targets, never anything else

## Before I write the real list

Two things change its shape a lot, and one thing I can't infer from search: