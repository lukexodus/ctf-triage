#!/usr/bin/env python3
"""
lib/lead_scoring.py — TASK-CORE-007
Cross-category lead scoring for CTF Triage.

Aggregates signal from:
- TASK-REV-002: r2_analysis.out (suspicious functions)
- TASK-REV-004: fuzz_summary.out (crashes)
- TASK-PWN-004: symbex_report.out (symbolic execution reachability)

Produces: leads_ranked.out in the same directory.
Usage: python3 lead_scoring.py <challenge_loot_dir>
"""

import argparse
import os
import re
from collections import defaultdict
from typing import List, Dict, Any

# ── Design Decision: Scoring Weights ──────────────────────────────────────────
# These weights are heuristic based on expected relevance.
# They can be adjusted once real hack4gov challenges are tested.
WEIGHTS = {
    "symbex_reachable": 100,  # A mathematically proven path to a target state is gold.
    "fuzz_crash": 80,         # An actual segfault is a very strong lead, though requires exploitation.
    "r2_suspicious_high": 60, # Functions like 'system', 'exec', 'win', 'get_flag'
    "r2_suspicious_med": 40,  # Functions like 'strcpy', 'gets' (vulnerable primitives)
    "r2_suspicious_low": 20,  # Other non-standard functions
    "generic_lead": 10,       # Fallback for unrecognized lead formats
}

# ── Parsers ───────────────────────────────────────────────────────────────────

def parse_r2_analysis(filepath: str) -> List[Dict[str, Any]]:
    """
    Parses r2_analysis.out.
    Expected format: 
    [SUSPICIOUS] func_name: reason...
    [VULN] primitive_name at addr...
    """
    leads = []
    if not os.path.exists(filepath):
        return leads
        
    high_keywords = [b'win', b'system', b'exec', b'shell', b'flag']
    med_keywords = [b'strcpy', b'gets', b'sprintf', b'scanf']
    
    with open(filepath, 'rb') as f:
        for line in f:
            if b'[SUSPICIOUS]' in line or b'[VULN]' in line or b'[LEAD]' in line:
                line_str = line.decode('utf-8', errors='ignore').strip()
                line_lower = line.lower()
                
                if any(kw in line_lower for kw in high_keywords):
                    score = WEIGHTS["r2_suspicious_high"]
                    reason = "High-interest function name/keyword detected in disassembly"
                elif any(kw in line_lower for kw in med_keywords):
                    score = WEIGHTS["r2_suspicious_med"]
                    reason = "Known vulnerable primitive detected"
                else:
                    score = WEIGHTS["r2_suspicious_low"]
                    reason = "Suspicious function/pattern flagged by r2"
                    
                leads.append({
                    "source": "r2_analysis",
                    "content": line_str,
                    "score": score,
                    "reason": reason
                })
    return leads


def parse_fuzz_summary(filepath: str) -> List[Dict[str, Any]]:
    """
    Parses fuzz_summary.out.
    Expected format: 
    [CRASH] payload... -> segfault...
    """
    leads = []
    if not os.path.exists(filepath):
        return leads
        
    with open(filepath, 'rb') as f:
        for line in f:
            if b'[CRASH]' in line or b'SIGSEGV' in line or b'crash detected' in line.lower():
                line_str = line.decode('utf-8', errors='ignore').strip()
                leads.append({
                    "source": "fuzz_summary",
                    "content": line_str,
                    "score": WEIGHTS["fuzz_crash"],
                    "reason": "Fuzzer triggered a crash (possible memory corruption)"
                })
    return leads


def parse_symbex_report(filepath: str) -> List[Dict[str, Any]]:
    """
    Parses symbex_report.out (TASK-PWN-004 / lib/symbex.py).

    Recognised tags (emitted by lib/symbex.py):
      [REACHABLE_SOLVED]   — path reached AND angr produced a concrete stdin input
      [REACHABLE_UNSOLVED] — path reached but constraints could not be fully solved
      [REACHABLE]          — legacy tag (treated as SOLVED for backwards compatibility)

    TASK-PWN-004 AC: these two cases must be distinguished, not collapsed.
    SOLVED scores higher because a concrete input is immediately actionable.
    """
    leads = []
    if not os.path.exists(filepath):
        return leads

    with open(filepath, 'rb') as f:
        for line in f:
            line_lower = line.lower()
            line_str   = line.decode('utf-8', errors='ignore').strip()

            if b'[reachable_solved]' in line_lower or (
                b'[reachable]' in line_lower and b'[reachable_unsolved]' not in line_lower
            ):
                leads.append({
                    "source": "symbex_report",
                    "content": line_str,
                    "score": WEIGHTS["symbex_reachable"],
                    "reason": (
                        "Symbolic execution reached target state AND produced a "
                        "concrete stdin input — immediately testable"
                    ),
                })
            elif b'[reachable_unsolved]' in line_lower or b'found path' in line_lower:
                leads.append({
                    "source": "symbex_report",
                    "content": line_str,
                    "score": WEIGHTS["symbex_reachable"] // 2,   # 50 — path found, no concrete input
                    "reason": (
                        "Symbolic execution reached target state but could not "
                        "fully solve path constraints — manual review needed"
                    ),
                })
    return leads


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Cross-category lead scoring")
    parser.add_argument("loot_dir", help="Challenge loot directory")
    args = parser.parse_args()

    loot_dir = args.loot_dir
    if not os.path.isdir(loot_dir):
        print(f"Error: {loot_dir} is not a directory.")
        return 1

    r2_file = os.path.join(loot_dir, "r2_analysis.out")
    fuzz_file = os.path.join(loot_dir, "fuzz_summary.out")
    symbex_file = os.path.join(loot_dir, "symbex_report.out")
    out_file = os.path.join(loot_dir, "leads_ranked.out")

    # Aggregate leads
    all_leads = []
    all_leads.extend(parse_r2_analysis(r2_file))
    all_leads.extend(parse_fuzz_summary(fuzz_file))
    all_leads.extend(parse_symbex_report(symbex_file))

    if not all_leads:
        # If no leads were found (or files didn't exist/had no matching lines),
        # just exit silently. This matches the AC "Runs to completion with only a subset"
        # and doesn't pollute the directory with an empty file.
        return 0

    # Sort leads by score descending
    all_leads.sort(key=lambda x: x["score"], reverse=True)

    # Write output
    try:
        with open(out_file, "w", encoding="utf-8") as f:
            f.write("=== CROSS-CATEGORY RANKED LEADS ===\n")
            f.write("Aggregated from r2, fuzzing, and symbex outputs.\n")
            f.write("Note: Scores are heuristic. Higher score = more likely relevant.\n\n")
            
            for i, lead in enumerate(all_leads, 1):
                f.write(f"[{i}] Score: {lead['score']} | Source: {lead['source']}\n")
                f.write(f"    Reason:  {lead['reason']}\n")
                f.write(f"    Content: {lead['content']}\n\n")
    except IOError as e:
        print(f"Error writing to {out_file}: {e}")
        return 1

    print(f"lead_scoring: Generated {out_file} with {len(all_leads)} leads.")
    return 0

if __name__ == "__main__":
    exit(main())
