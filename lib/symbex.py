#!/usr/bin/env python3
"""
lib/symbex.py — TASK-PWN-004

angr-based symbolic execution reachability report.

Enumerate reachable program states that reach functions whose names suggest
relevance (win, flag, check, etc.) or that produce crashes. Hard-caps
exploration by time and state count to prevent path explosion.

Outputs symbex_report.out with:
  - [REACHABLE_SOLVED]   — state reached, angr produced a concrete stdin input
  - [REACHABLE_UNSOLVED] — state reached, angr could not fully solve the path constraints
  - [EXPLOSION]          — exploration abandoned at this address due to path explosion
  - [SKIPPED]            — target was not reached within the budget

Usage:
    python3 symbex.py <binary_path> <loot_dir> [--time-limit N] [--state-limit N]

Exit codes:
    0  completed (at least one target state was found)
    1  completed, no target states reached
    2  angr not available, or binary unloadable
"""

import sys
import os
import time
import argparse
import re

# ── Budget defaults (TASK-PWN-004 AC: hard-capped by default) ────────────────
DEFAULT_TIME_LIMIT  = 120    # seconds — per CONTRACT.md §9 automation-scope concern
DEFAULT_STATE_LIMIT = 500    # active states; beyond this angr is thrashing

# ── Interesting function-name patterns (case-insensitive) ─────────────────────
INTERESTING_RE = re.compile(
    r'(win|flag|check|shell|secret|backdoor|success|correct|solve|bypass|getflag)',
    re.IGNORECASE,
)


def _try_import_angr():
    try:
        import angr          # type: ignore
        import claripy       # type: ignore
        return angr, claripy
    except ImportError:
        return None, None


def _find_target_addrs(proj, angr_mod):
    """Return {addr: name} for functions matching INTERESTING_RE."""
    targets = {}
    cfg = None
    try:
        cfg = proj.analyses.CFGFast(normalize=True, show_progressbar=False)
    except Exception:
        pass

    if cfg:
        for func in cfg.kb.functions.values():
            if func.name and INTERESTING_RE.search(func.name):
                targets[func.addr] = func.name
    # Always include libc's 'win' if demangled name is available
    for sym in proj.loader.main_object.symbols:
        if sym.name and INTERESTING_RE.search(sym.name):
            targets[sym.rebased_addr] = sym.name

    return targets


def run_symbex(binary_path: str, loot_dir: str, time_limit: int, state_limit: int):
    angr_mod, claripy = _try_import_angr()
    if angr_mod is None:
        print("symbex.py: angr not importable — exit 2", file=sys.stderr)
        return 2

    out_path = os.path.join(loot_dir, "symbex_report.out")
    os.makedirs(loot_dir, exist_ok=True)

    lines = [
        "=== TASK-PWN-004: angr Symbolic Execution Reachability Report ===",
        f"Binary  : {binary_path}",
        f"Budget  : {time_limit}s / {state_limit} active states",
        f"Started : {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
        "NOTE: [REACHABLE_SOLVED] means angr produced a concrete input; "
              "[REACHABLE_UNSOLVED] means the path was found but constraints unsatisfiable.",
        "",
    ]

    def emit(line):
        lines.append(line)
        print(line, flush=True)

    try:
        proj = angr_mod.Project(binary_path, auto_load_libs=False)
    except Exception as exc:
        emit(f"[ERROR] Could not load binary: {exc}")
        _write(out_path, lines)
        return 2

    emit(f"Loaded binary: arch={proj.arch.name}  entry=0x{proj.entry:x}")

    # ── Identify target addresses ─────────────────────────────────────────────
    target_addrs = _find_target_addrs(proj, angr_mod)
    if not target_addrs:
        emit("[INFO] No interesting functions found by name heuristic. "
             "Will still explore for crashes (SIGSEGV states).")
    else:
        emit(f"[INFO] Target functions ({len(target_addrs)}):")
        for addr, name in target_addrs.items():
            emit(f"  0x{addr:x}  {name}")

    emit("")

    # ── Build initial state ───────────────────────────────────────────────────
    # Use a symbolic stdin of up to 256 bytes (covers most CTF input checks)
    STDIN_LEN = 256
    init_state = proj.factory.full_init_state(
        stdin=angr_mod.SimFile(name="stdin", size=STDIN_LEN),
    )
    init_state.options.add(angr_mod.options.ZERO_FILL_UNCONSTRAINED_MEMORY)
    init_state.options.add(angr_mod.options.ZERO_FILL_UNCONSTRAINED_REGISTERS)

    simgr = proj.factory.simulation_manager(init_state)

    found_results = []   # (addr, name, kind, concrete_input_or_none)
    explosion_addrs = set()
    deadline = time.time() + time_limit

    def _is_target(state):
        return state.addr in target_addrs

    # ── Explore ───────────────────────────────────────────────────────────────
    emit("[INFO] Beginning exploration …")
    step_count = 0

    while simgr.active and time.time() < deadline:
        # Hard state-count cap
        if len(simgr.active) > state_limit:
            top_addrs = {s.addr for s in simgr.active}
            explosion_addrs.update(top_addrs)
            emit(f"[EXPLOSION] State count exceeded {state_limit}. "
                 f"Active addresses: {[hex(a) for a in sorted(top_addrs)][:10]}")
            # Prune to avoid run-away memory use; keep 20 most recent
            simgr.active = simgr.active[-20:]

        # Move forward one step
        try:
            simgr.step()
        except Exception as exc:
            emit(f"[WARN] angr step() raised: {exc}. Stopping.")
            break

        step_count += 1

        # Check for target hits in 'active' stash
        newly_found = [s for s in simgr.active if _is_target(s)]
        for state in newly_found:
            addr = state.addr
            name = target_addrs.get(addr, "unknown")
            try:
                concrete = state.posix.dumps(0)[:256]
                kind = "REACHABLE_SOLVED"
                input_repr = repr(concrete)
            except Exception:
                concrete = None
                kind = "REACHABLE_UNSOLVED"
                input_repr = "(could not solve constraints)"

            found_results.append((addr, name, kind, input_repr))
            emit(f"[{kind}] 0x{addr:x}  {name}")
            emit(f"  Input: {input_repr}")

        # Move target hits out of active so we don't re-process them
        simgr.move(from_stash="active",
                   to_stash="found",
                   filter_func=_is_target)

        # Collect crash states (SIGSEGV/unsat)
        if hasattr(simgr, "unsat"):
            for state in simgr.unsat:
                emit(f"[CRASH] Unsatisfiable state at 0x{state.addr:x}")
                found_results.append((state.addr, "unsat", "REACHABLE_UNSOLVED", "(unsat)"))

        # Emergency: if no active states remain, we're done
        if not simgr.active:
            break

    # ── Timed-out report ──────────────────────────────────────────────────────
    elapsed = time_limit - (deadline - time.time())
    elapsed = max(elapsed, 0)
    if time.time() >= deadline:
        emit(f"[INFO] Time budget ({time_limit}s) exhausted after {step_count} steps.")

    # ── Skipped targets ───────────────────────────────────────────────────────
    found_addrs = {addr for addr, *_ in found_results}
    for addr, name in target_addrs.items():
        if addr not in found_addrs and addr not in explosion_addrs:
            emit(f"[SKIPPED] 0x{addr:x}  {name}  — not reached within budget")

    emit("")
    emit(f"=== Summary ===")
    emit(f"Steps taken     : {step_count}")
    emit(f"Elapsed         : {elapsed:.1f}s")
    emit(f"Targets found   : {len(found_results)}")
    emit(f"Explosion addrs : {len(explosion_addrs)}")
    emit(f"Finished        : {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")

    _write(out_path, lines)
    return 0 if found_results else 1


def _write(path, lines):
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except OSError as exc:
        print(f"symbex.py: could not write report: {exc}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(
        prog="symbex.py",
        description="angr symbolic-execution reachability report (TASK-PWN-004)",
    )
    parser.add_argument("binary",  help="Path to the binary")
    parser.add_argument("loot_dir", help="Loot directory for output")
    parser.add_argument(
        "--time-limit", type=int, default=DEFAULT_TIME_LIMIT, metavar="N",
        help=f"Max seconds to run (default: {DEFAULT_TIME_LIMIT})",
    )
    parser.add_argument(
        "--state-limit", type=int, default=DEFAULT_STATE_LIMIT, metavar="N",
        help=f"Max active states before pruning (default: {DEFAULT_STATE_LIMIT})",
    )
    args = parser.parse_args()

    if not os.path.isfile(args.binary):
        print(f"symbex.py: binary not found: {args.binary}", file=sys.stderr)
        return 2

    return run_symbex(args.binary, args.loot_dir, args.time_limit, args.state_limit)


if __name__ == "__main__":
    sys.exit(main())
