"""
tests/test_contract_and_static.py

External, mechanical static & contract verification gates for ctf-triage:
  1. shellcheck -S warning passes with 0 warnings/errors across all shell scripts.
  2. mypy --ignore-missing-imports passes with 0 errors across all lib/*.py.
  3. 100% of `command -v <tool>` external binaries across ctf.sh/lib/modules
     are tracked in bootstrap-check.sh's MANIFEST.
  4. Zero dead/unwired modules under modules/*.sh.
  5. Zero double-quoted "$(printf '%q' ...)" anti-patterns and zero eval in lib/runner.sh.
  6. All 10 top-level category dispatchers invoke lib/runner.sh.
  7. modules/lead_score.sh follows CONTRACT.md §2 exit codes (2=skipped, 0=ok).
"""

import pathlib
import re
import subprocess
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent


def _all_shell_scripts() -> list[pathlib.Path]:
    return sorted(
        [REPO / "ctf.sh", REPO / "bootstrap-check.sh"]
        + list((REPO / "lib").glob("*.sh"))
        + list((REPO / "modules").glob("*.sh"))
    )


def test_shellcheck_zero_warnings() -> None:
    scripts = [str(p) for p in _all_shell_scripts()]
    res = subprocess.run(
        ["shellcheck", "-S", "warning", "-f", "gcc", *scripts],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"shellcheck warnings/errors:\n{res.stdout}\n{res.stderr}"
    assert res.stdout.strip() == "", f"unexpected shellcheck output:\n{res.stdout}"


def test_mypy_zero_errors() -> None:
    py_files = sorted(str(p) for p in (REPO / "lib").glob("*.py"))
    res = subprocess.run(
        [
            "mypy",
            "--ignore-missing-imports",
            "--follow-imports=skip",
            "--cache-dir",
            str(REPO / ".mypy_cache"),
            *py_files,
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"mypy errors:\n{res.stdout}\n{res.stderr}"


def test_bootstrap_manifest_covers_all_command_v_binaries() -> None:
    bs_text = (REPO / "bootstrap-check.sh").read_text(encoding="utf-8")
    manifest_tools = set(re.findall(r'"[MSX]\|[^|]+\|([^|]+)\|', bs_text))
    assert manifest_tools, "Failed to parse MANIFEST from bootstrap-check.sh"

    cmd_v_pat = re.compile(r"command\s+-v\s+([A-Za-z0-9_.-]+)")
    missing: dict[str, list[str]] = {}
    targets = [REPO / "ctf.sh"] + list((REPO / "lib").glob("*.sh")) + list((REPO / "modules").glob("*.sh"))
    for path in sorted(targets):
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.lstrip().startswith("#"):
                continue
            for tool in cmd_v_pat.findall(line):
                if tool.startswith("$") or tool in ("bash", "sh"):
                    continue
                if tool not in manifest_tools:
                    missing.setdefault(tool, []).append(str(path.relative_to(REPO)))

    assert not missing, f"CLI tools checked via `command -v` missing from bootstrap-check.sh MANIFEST: {missing}"


def test_zero_dead_or_unwired_modules() -> None:
    all_code: dict[str, str] = {}
    for p in _all_shell_scripts() + list((REPO / "lib").glob("*.py")):
        all_code[str(p.relative_to(REPO))] = p.read_text(encoding="utf-8", errors="ignore")

    dead: list[str] = []
    for mod in sorted((REPO / "modules").glob("*.sh")):
        rel = str(mod.relative_to(REPO))
        callers = [k for k, v in all_code.items() if k != rel and mod.name in v]
        if not callers:
            dead.append(rel)

    assert not dead, f"Dead/unwired modules with zero callers: {dead}"


def test_no_double_quoted_printf_q_or_runner_eval() -> None:
    bad_printf: list[str] = []
    pat = re.compile(r'"\$\(printf\s+[\'"]%q[\'"]')
    for p in _all_shell_scripts():
        for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            if pat.search(line):
                bad_printf.append(f"{p.relative_to(REPO)}:{lineno}: {line.strip()}")
    assert not bad_printf, f"Double-quoted printf '%q' bugs found:\n" + "\n".join(bad_printf)

    runner_lines = (REPO / "lib/runner.sh").read_text(encoding="utf-8").splitlines()
    eval_lines = [
        f"lib/runner.sh:{i}: {l.strip()}"
        for i, l in enumerate(runner_lines, 1)
        if not l.lstrip().startswith("#") and re.search(r"\beval\b", l)
    ]
    assert not eval_lines, f"Unsafe eval found in lib/runner.sh:\n" + "\n".join(eval_lines)


def test_all_ten_category_dispatchers_use_runner() -> None:
    categories = [
        "forensics.sh",
        "stego.sh",
        "crypto.sh",
        "rev.sh",
        "pwn.sh",
        "machine.sh",
        "web.sh",
        "network.sh",
        "osint.sh",
        "misc.sh",
    ]
    missing = [
        c for c in categories if "runner.sh" not in (REPO / "modules" / c).read_text(encoding="utf-8")
    ]
    assert not missing, f"Top-level category modules not invoking lib/runner.sh: {missing}"


def test_lead_score_contract_exit_codes() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        loot = pathlib.Path(tmp) / "loot"
        loot.mkdir()
        # Empty loot dir -> exit 2 (skipped per CONTRACT.md §2)
        res_empty = subprocess.run(
            ["bash", str(REPO / "modules/lead_score.sh"), "dummy", str(loot), "H4G{"],
            cwd=tmp,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_empty.returncode == 2, f"Expected exit 2 on empty loot, got {res_empty.returncode}: {res_empty.stderr}"

        # Valid r2_analysis.out -> exit 0 and writes leads_ranked.out
        (loot / "r2_analysis.out").write_text(
            "Prioritized Functions: sym.win sym.main\n>>> Function: sym.win\n    call sym.imp.gets\n",
            encoding="utf-8",
        )
        res_ok = subprocess.run(
            ["bash", str(REPO / "modules/lead_score.sh"), "dummy", str(loot), "H4G{"],
            cwd=tmp,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_ok.returncode == 0, f"Expected exit 0 with r2_analysis.out, got {res_ok.returncode}: {res_ok.stderr}"
        ranked = (loot / "leads_ranked.out").read_text(encoding="utf-8")
        assert "sym.win" in ranked
