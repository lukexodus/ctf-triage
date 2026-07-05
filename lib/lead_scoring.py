#!/usr/bin/env python3
"""
lib/lead_scoring.py — TASK-CORE-007
Cross-category lead scoring for CTF Triage.

Aggregates signal from:
  TASK-REV-002 : r2_analysis.out  — suspicious/high-interest function names
  TASK-REV-004 : fuzz_summary.out — unique crash counts from afl-fuzz / honggfuzz
  TASK-PWN-004 : symbex_report.out — angr reachability tags

Produces: $LOOT_DIR/leads_ranked.out

Usage:
    python3 lead_scoring.py <loot_dir>

Exit codes:
    0  leads file written (may be empty if no signal was found in any input)
    1  loot_dir not found or no input files present at all
    2  I/O error writing the output file

--- Design Decision: Scoring Weights ---
These weights are heuristic. They encode one specific priority order:
  • A solved symbolic-execution path (angr gave you the concrete input) is the
    highest-value lead because it is immediately testable: paste the bytes in and
    the binary should reach the target state.
  • A fuzzer crash is strong but requires exploitation to turn into a flag.
  • An unsolved reachable symbex state (path found, constraints unsatisfiable) is
    between the two: you know the code path is real but you still need to reverse
    the constraint manually.
  • A high-interest function name from the disassembler is weaker: the function
    might be relevant but hasn't been shown to be reachable at all.
  • A known-vulnerable primitive (strcpy, gets, …) is flagged but scored lower;
    presence alone doesn't confirm exploitability.

[Unverified] No real hack4gov challenge has been run through this yet, so whether
the ranking actually tracks real relevance is unconfirmed.  Adjust the WEIGHTS dict
based on your own experience — the constant names are self-describing.
"""

import argparse
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any

# ── Scoring weights ────────────────────────────────────────────────────────────
WEIGHTS: dict[str, int] = {
    "symbex_solved":      100,  # angr reached target AND produced concrete input
    "fuzz_crash":          80,  # confirmed crash (each unique crash file)
    "symbex_unsolved":     50,  # angr reached target but constraints unsatisfiable
    "r2_high_interest":    60,  # function name matches win/flag/shell/…
    "r2_vuln_primitive":   35,  # known-dangerous call (gets, strcpy, sprintf, …)
    "r2_other_named":      15,  # non-standard function that survived r2's filter
}

# ── Patterns for r2_analysis.out ─────────────────────────────────────────────
# Actual format from rev_disasm.sh:
#   Prioritized Functions: sym.win sym.check_flag …       (header line)
#   >>> Function: sym.win                                   (section marker)
#   [pdf disassembly …]
#
# We extract function names from the "Prioritized Functions:" header and
# from the ">>> Function:" markers throughout the body.

_R2_PRIORITIZED_RE = re.compile(r'^Prioritized Functions:\s*(.+)', re.IGNORECASE)
_R2_FUNC_MARKER_RE = re.compile(r'^>>>\s*Function:\s*(\S+)')

# Sub-patterns for scoring within a function name
_HIGH_INTEREST_NAMES = re.compile(
    r'(win|flag|check|shell|secret|backdoor|success|correct|solve|bypass|getflag)',
    re.IGNORECASE
)
_VULN_PRIMITIVES = re.compile(
    r'\b(gets|strcpy|strcat|sprintf|scanf|vsprintf|memcpy)\b',
    re.IGNORECASE
)

# ── Patterns for fuzz_summary.out ────────────────────────────────────────────
# Actual format from rev_fuzz.sh:
#   === TASK-REV-004: Fuzzing Summary (afl-fuzz) ===
#   Duration: 60s
#   Unique Crashes Found: 3
#   Crashes saved to: /path/to/crashes
#
_FUZZ_CRASH_COUNT_RE = re.compile(r'Unique Crashes Found:\s*(\d+)', re.IGNORECASE)
_FUZZ_TOOL_RE = re.compile(r'=== TASK-REV-004:.+\((.+)\)\s*===')

# ── Patterns for symbex_report.out ───────────────────────────────────────────
# Actual format from lib/symbex.py:
#   [REACHABLE_SOLVED]   0x401230  win
#     Input: b'\x41\x42…'
#   [REACHABLE_UNSOLVED] 0x401240  check_flag
#   [REACHABLE]          … (legacy tag — treat as SOLVED)
#   [EXPLOSION]          … (path explosion — informational)
#   [SKIPPED]            … (not reached — informational, not a lead)

_SYMBEX_SOLVED_RE = re.compile(
    r'^\s*\[REACHABLE_SOLVED\](.+)|'
    r'^\s*\[REACHABLE\](.+)',   # legacy tag
)
_SYMBEX_UNSOLVED_RE = re.compile(r'^\s*\[REACHABLE_UNSOLVED\](.+)')
_SYMBEX_INPUT_RE = re.compile(r'^\s+Input:\s*(.+)')

# ── Lead dataclass (plain dict to stay stdlib-only) ──────────────────────────
def _lead(source: str, content: str, score: int, reason: str,
          extra: str = "") -> dict[str, Any]:
    return {
        "source":  source,
        "content": content,
        "score":   score,
        "reason":  reason,
        "extra":   extra,
    }


# ── Parser: r2_analysis.out ───────────────────────────────────────────────────
def parse_r2(path: str) -> tuple[list[dict], bool]:
    """Return (leads, file_was_present)."""
    if not os.path.isfile(path):
        return [], False

    leads: list[dict] = []
    seen_funcs: set[str] = set()

    # First pass: collect ALL function names from the section markers.
    # The "Prioritized Functions:" header already marks the high-priority ones,
    # so we use it to give those a bonus.
    prioritized: set[str] = set()

    with open(path, "rb") as fh:
        for raw in fh:
            line = raw.decode("utf-8", errors="replace").rstrip()

            # Header: "Prioritized Functions: sym.win sym.check …"
            m = _R2_PRIORITIZED_RE.match(line)
            if m:
                for name in m.group(1).split():
                    if name and name != "None":
                        prioritized.add(name)
                continue

            # Section marker: ">>> Function: sym.win"
            m = _R2_FUNC_MARKER_RE.match(line)
            if m:
                name = m.group(1).strip()
                if not name or name in seen_funcs:
                    continue
                seen_funcs.add(name)

                # Score the name
                if _HIGH_INTEREST_NAMES.search(name):
                    score  = WEIGHTS["r2_high_interest"]
                    reason = (
                        f"Function name matches high-interest pattern "
                        f"(win/flag/shell/check/…) — this is the kind of function "
                        f"angr symbex also targets; worth inspecting the disassembly"
                    )
                elif _VULN_PRIMITIVES.search(name):
                    score  = WEIGHTS["r2_vuln_primitive"]
                    reason = (
                        f"Function name matches a known-dangerous primitive "
                        f"— confirm the call site for input-length constraints"
                    )
                else:
                    score  = WEIGHTS["r2_other_named"]
                    reason = (
                        f"Non-standard function surfaced by r2's analysis pass "
                        f"— lower priority; cross-check with disassembly body"
                    )

                # Bonus: was it in the Prioritized set?
                if name in prioritized:
                    score = max(score, WEIGHTS["r2_high_interest"])
                    reason += " [also in r2 Prioritized Functions list]"

                leads.append(_lead(
                    source  = "r2_analysis (TASK-REV-002)",
                    content = name,
                    score   = score,
                    reason  = reason,
                ))

    return leads, True


# ── Parser: fuzz_summary.out ─────────────────────────────────────────────────
def parse_fuzz(path: str) -> tuple[list[dict], bool]:
    """Return (leads, file_was_present).
    Produces ONE lead per unique crash: the lead summarises the whole crash set
    because individual crash inputs live in the crashes/ directory, not this file.
    """
    if not os.path.isfile(path):
        return [], False

    crash_count = 0
    fuzzer_name = "unknown fuzzer"

    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = _FUZZ_CRASH_COUNT_RE.search(line)
            if m:
                crash_count = int(m.group(1))
            m2 = _FUZZ_TOOL_RE.search(line)
            if m2:
                fuzzer_name = m2.group(1).strip()

    if crash_count == 0:
        return [], True   # file present but no crashes — not a lead

    leads = []
    for i in range(1, crash_count + 1):
        leads.append(_lead(
            source  = f"fuzz_summary (TASK-REV-004 / {fuzzer_name})",
            content = f"Unique crash #{i} of {crash_count} "
                      f"— input saved in loot/fuzz/crashes/",
            score   = WEIGHTS["fuzz_crash"],
            reason  = (
                f"Fuzzer ({fuzzer_name}) triggered a unique crash. "
                f"Each crash is a distinct execution path that caused the process "
                f"to die — strong evidence of memory corruption worth exploiting. "
                f"Triage order: inspect crash inputs in fuzz/crashes/ with a "
                f"debugger (gdb -x crash_input ./binary)."
            ),
        ))

    return leads, True


# ── Parser: symbex_report.out ─────────────────────────────────────────────────
def parse_symbex(path: str) -> tuple[list[dict], bool]:
    """Return (leads, file_was_present)."""
    if not os.path.isfile(path):
        return [], False

    leads: list[dict] = []
    pending_input: str | None = None   # next line might be an Input: line

    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stripped = line.rstrip()

            # Attach a concrete input to the previous SOLVED lead
            if pending_input is not None:
                m = _SYMBEX_INPUT_RE.match(stripped)
                if m and leads:
                    leads[-1]["extra"] = f"Concrete input: {m.group(1).strip()}"
                pending_input = None

            m = _SYMBEX_SOLVED_RE.search(stripped)
            if m:
                detail = (m.group(1) or m.group(2) or "").strip()
                leads.append(_lead(
                    source  = "symbex_report (TASK-PWN-004)",
                    content = stripped,
                    score   = WEIGHTS["symbex_solved"],
                    reason  = (
                        "angr reached a target state (function name matched "
                        "win/flag/check/…) AND solved the path constraints to "
                        "produce a concrete stdin input — paste it directly into "
                        "the binary to verify reachability."
                    ),
                    extra   = "",
                ))
                pending_input = "yes"   # sentinel: look for Input: on the next line
                continue

            m = _SYMBEX_UNSOLVED_RE.search(stripped)
            if m:
                leads.append(_lead(
                    source  = "symbex_report (TASK-PWN-004)",
                    content = stripped,
                    score   = WEIGHTS["symbex_unsolved"],
                    reason  = (
                        "angr reached a target state but could NOT solve the path "
                        "constraints — the execution path exists but a concrete "
                        "trigger input requires manual constraint analysis."
                    ),
                ))
                continue

    return leads, True


# ── Report writer ─────────────────────────────────────────────────────────────
def write_report(
    loot_dir: str,
    leads: list[dict],
    sources_present: dict[str, bool],
    sources_tried: list[str],
) -> int:
    """Write leads_ranked.out.  Returns 0 on success, 2 on I/O error."""
    out_path = os.path.join(loot_dir, "leads_ranked.out")
    now = datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    lines: list[str] = []
    w = lines.append

    w("=== TASK-CORE-007: Cross-Category Ranked Leads ===")
    w(f"Generated : {now}")
    w(f"Loot dir  : {loot_dir}")
    w("")
    w("Input files:")
    for src, path in sources_tried:
        status = "FOUND" if sources_present.get(src) else "not present"
        w(f"  [{status:12s}]  {path}")
    w("")
    w("Scoring weights (heuristic — unvalidated against real challenges):")
    for name, val in WEIGHTS.items():
        w(f"  {name:<25s} = {val}")
    w("")
    w("NOTE: Raw per-tool files are NOT replaced — this is a ranked index.")
    w("      Always cross-reference leads against the underlying .out file.")
    w("=" * 60)
    w("")

    if not leads:
        w("No leads found across the available input files.")
        w("This may mean: no crashes, no high-interest functions, no reachable")
        w("target states — or simply that none of the three input files exist yet.")
    else:
        w(f"Total leads : {len(leads)}")
        w(f"(Sorted by score, highest first)")
        w("")
        for rank, lead in enumerate(leads, start=1):
            w(f"[{rank:>3}]  Score {lead['score']:>3}  |  {lead['source']}")
            w(f"       Lead    : {lead['content']}")
            w(f"       Why     : {lead['reason']}")
            if lead.get("extra"):
                w(f"       Extra   : {lead['extra']}")
            w("")

    try:
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        return 0
    except OSError as exc:
        print(f"lead_scoring.py: cannot write {out_path}: {exc}", file=sys.stderr)
        return 2


# ── Entry point ───────────────────────────────────────────────────────────────
def main() -> int:
    parser = argparse.ArgumentParser(
        prog="lead_scoring.py",
        description="TASK-CORE-007: aggregate rev/pwn leads into a ranked report",
    )
    parser.add_argument("loot_dir", help="Challenge loot directory")
    args = parser.parse_args()

    loot_dir = args.loot_dir
    if not os.path.isdir(loot_dir):
        print(f"lead_scoring.py: not a directory: {loot_dir}", file=sys.stderr)
        return 1

    r2_path    = os.path.join(loot_dir, "r2_analysis.out")
    fuzz_path  = os.path.join(loot_dir, "fuzz_summary.out")
    symbex_path = os.path.join(loot_dir, "symbex_report.out")

    sources_tried = [
        ("r2",     r2_path),
        ("fuzz",   fuzz_path),
        ("symbex", symbex_path),
    ]

    r2_leads,     r2_present     = parse_r2(r2_path)
    fuzz_leads,   fuzz_present   = parse_fuzz(fuzz_path)
    symbex_leads, symbex_present = parse_symbex(symbex_path)

    sources_present = {
        "r2":     r2_present,
        "fuzz":   fuzz_present,
        "symbex": symbex_present,
    }

    if not any(sources_present.values()):
        print("lead_scoring.py: none of the three input files exist — exit 1",
              file=sys.stderr)
        return 1

    all_leads = r2_leads + fuzz_leads + symbex_leads
    all_leads.sort(key=lambda x: x["score"], reverse=True)

    return write_report(loot_dir, all_leads, sources_present, sources_tried)


if __name__ == "__main__":
    sys.exit(main())
