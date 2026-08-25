#!/usr/bin/env bash
# lib/runner.sh — TASK-CORE-003 / TASK-CORE-008
#
# Shared executor: runs sub-tools in parallel with per-tool timeouts so one
# slow/hung tool cannot stall the whole module. Implemented with GNU parallel.
#
# ── Two modes ─────────────────────────────────────────────────────────────
#
#  PARALLEL BATCH (primary — used by modules for their internal sub-tools):
#    runner.sh [--jobs N] [--loot DIR] [--joblog FILE] [--force] [job_file | -]
#
#    Job file format (stdin if no file; one job per line):
#      # Lines starting with # are ignored
#      TIMEOUT<TAB>PRIORITY<TAB>OUTFILE<TAB>COMMAND_STRING
#
#      TIMEOUT  : seconds (integer; 0 = no per-job timeout)
#      PRIORITY : must | should | stretch
#      OUTFILE  : path where stdout+stderr of this tool lands
#      COMMAND  : shell command string (bash -c); may contain spaces, not tabs
#
#  SIMPLE DISPATCH (legacy — used by ctf.sh to invoke a whole module):
#    runner.sh <module.sh> <challenge> <loot_dir> [flag_prefix]
#    Detected automatically when $1 is an executable file path.
#
# ── Exit codes (CONTRACT.md §2) ────────────────────────────────────────────
#   0   ran to completion (all must-tools ok; some should/stretch may have failed)
#   1   any must-priority tool failed or was killed by timeout
#   2   all tools skipped (every job exited 2), or no valid jobs found
#
# ── Joblog ─────────────────────────────────────────────────────────────────
#   GNU parallel writes a joblog to $LOOT_DIR/runner_joblog.txt:
#   Seq Host Starttime JobRuntime Send Receive Exitval Signal Command
#
# ── Resume / idempotent re-run (TASK-CORE-008) ────────────────────────────
#   On each successful sub-tool exit (exit 0), runner writes a sentinel file:
#     $LOOT_DIR/.done/<tool-name>   (content: timestamp of last success)
#   On re-run, any job whose sentinel exists is logged as "already done" and
#   skipped (its prior result counts as exit 0 in the batch totals).
#   On failure or timeout, the sentinel is deleted so the tool re-runs cleanly.
#   --force bypasses all sentinels and re-runs every sub-tool unconditionally.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/logging.sh"

_usage() {
    cat >&2 << 'USAGE'
Usage:
  Parallel batch:  runner.sh [--jobs N] [--loot DIR] [--joblog FILE] [--force] [job_file|-]
  Simple dispatch: runner.sh <module.sh> <challenge> <loot_dir> [flag_prefix]

Job file (tab-separated, one job per line):
  TIMEOUT<TAB>PRIORITY<TAB>OUTFILE<TAB>COMMAND_STRING
  PRIORITY: must | should | stretch

Flags:
  --force   bypass completion sentinels and re-run every sub-tool unconditionally

Exit: 0=all-ok  1=must-tool-failed  2=all-skipped
USAGE
}

# ── SIMPLE DISPATCH MODE ─────────────────────────────────────────────────
# Triggered when $1 is an executable file (a module script).
if [[ $# -ge 1 && -f "${1}" && -x "${1}" ]]; then
    SCRIPT="$1"
    CHALLENGE="${2:?runner.sh: missing challenge}"
    LOOT_DIR="${3:?runner.sh: missing loot_dir}"
    FLAG_PREFIX="${4:-}"
    TOOL="$(basename "$SCRIPT" .sh)"
    mkdir -p "$LOOT_DIR"
    log_tool_start "$TOOL" "$CHALLENGE"
    ec=0
    bash "$SCRIPT" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || ec=$?
    log_tool_end "$TOOL" "$ec"
    if [[ "$ec" -eq 1 ]]; then
        NOTIFY="${SCRIPT_DIR}/notify.sh"
        if [[ -x "$NOTIFY" ]]; then
            bash "$NOTIFY" "error" "Module ${TOOL} failed (exit 1) on ${CHALLENGE}" &>/dev/null &
        fi
    fi
    exit "$ec"
fi

# ── PARALLEL BATCH MODE ──────────────────────────────────────────────────
MAX_JOBS="$(nproc 2>/dev/null || echo 4)"
LOOT_DIR="$(pwd)"
JOBLOG=""
JOB_SOURCE=""    # path to job file; empty = read from stdin
FORCE=0          # --force: bypass completion sentinels

while [[ $# -gt 0 ]]; do
    case "$1" in
        --jobs)   MAX_JOBS="$2";  shift 2 ;;
        --loot)   LOOT_DIR="$2";  shift 2 ;;
        --joblog) JOBLOG="$2";    shift 2 ;;
        --force)  FORCE=1;        shift   ;;
        -)        JOB_SOURCE="";  shift   ;;   # explicit stdin
        --)       shift;          break   ;;
        -*)  log_error "runner.sh: unknown option: $1"; _usage; exit 1 ;;
        *)   JOB_SOURCE="$1"; shift ;;
    esac
done

[[ -z "$JOBLOG" ]] && JOBLOG="${LOOT_DIR}/runner_joblog.txt"

# Validate job source
if [[ -n "$JOB_SOURCE" && ! -f "$JOB_SOURCE" ]]; then
    log_error "runner.sh: job file not found: ${JOB_SOURCE}"
    exit 1
fi
if [[ -z "$JOB_SOURCE" && -t 0 ]]; then
    log_error "runner.sh: no job file and stdin is a terminal — nothing to run."
    _usage
    exit 1
fi

# ── Temporary workspace ───────────────────────────────────────────────────
TMP_DIR="$(mktemp -d /tmp/runner.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

RESULTS_DIR="${TMP_DIR}/results"   # per-job exit-code records
SCRIPTS_DIR="${TMP_DIR}/scripts"   # per-job wrapper scripts
SCRIPT_LIST="${TMP_DIR}/scripts.txt"
mkdir -p "$RESULTS_DIR" "$SCRIPTS_DIR"
: > "$SCRIPT_LIST"

# ── Sentinel directory (TASK-CORE-008) ────────────────────────────────────
# All sentinels live under $LOOT_DIR/.done/ so they travel with the loot dir
# and are easy to inspect or wipe manually if needed.
DONE_DIR="${LOOT_DIR}/.done"
mkdir -p "$DONE_DIR"

# ── Job parser ────────────────────────────────────────────────────────────
# Reads from stdin; populates $SCRIPTS_DIR and $SCRIPT_LIST; sets JOB_COUNT.
JOB_COUNT=0

_parse_jobs() {
    local line timeout priority outfile cmd script_file i=0
    # sentinel_skipped accumulates count of jobs pre-skipped by sentinel
    sentinel_skipped=0

    while IFS= read -r line || [[ -n "${line:-}" ]]; do
        # Skip blank lines and comment lines
        [[ -z "${line//[[:space:]]}" || "${line:0:1}" == "#" ]] && continue

        # Split on first three tabs; $cmd gets everything after the third tab
        # (safely handles spaces in the command string)
        IFS=$'\t' read -r timeout priority outfile cmd <<< "$line" || continue

        # Validate all four fields are present
        if [[ -z "${timeout:-}" || -z "${priority:-}" || \
              -z "${outfile:-}"  || -z "${cmd:-}" ]]; then
            log_warn "runner.sh: incomplete job line (skipping): ${line:0:120}"
            continue
        fi

        # Coerce timeout to a non-negative integer
        if ! [[ "$timeout" =~ ^[0-9]+$ ]]; then
            log_warn "runner.sh: bad timeout '${timeout}' → defaulting to 60s"
            timeout=60
        fi

        # ── Sentinel check (TASK-CORE-008) ────────────────────────────────
        # Derive the sentinel name from the outfile basename (strip .out suffix).
        # Using outfile rather than the command string makes the key stable
        # even if flags are tweaked between runs.
        local tool_name sentinel_path
        tool_name="$(basename "${outfile%.*}")"
        sentinel_path="${DONE_DIR}/${tool_name}"

        if [[ "$FORCE" -eq 0 && -f "$sentinel_path" ]]; then
            local sentinel_ts
            sentinel_ts=$(cat "$sentinel_path" 2>/dev/null || echo "unknown")
            log_info "runner.sh: [SKIP] ${tool_name} — sentinel present (completed ${sentinel_ts}); use --force to re-run"
            # Inject a synthetic result that looks like exit 0 so batch totals
            # account for this job correctly.
            i=$((i + 1))
            printf '0\t%s\n' "$priority" > "${RESULTS_DIR}/${i}.result"
            sentinel_skipped=$((sentinel_skipped + 1))
            continue
        fi

        i=$((i + 1))
        script_file="${SCRIPTS_DIR}/${i}.sh"

        # Write a self-contained, safely-quoted wrapper script for this job.
        # printf %q handles arbitrary characters in outfile, cmd, priority.
        {
            printf '#!/usr/bin/env bash\n'
            printf 'OUTFILE=%q\n'     "$outfile"
            printf 'CMD=%q\n'        "$cmd"
            printf 'RESULT=%q\n'     "${RESULTS_DIR}/${i}.result"
            printf 'PRIORITY=%q\n'   "$priority"
            printf 'SENTINEL=%q\n'   "$sentinel_path"
            printf 'mkdir -p "$(dirname "$OUTFILE")" 2>/dev/null\n'
            printf 'ec=0\n'
            if [[ "$timeout" -gt 0 ]]; then
                # --kill-after=5: SIGTERM at N seconds, SIGKILL 5 seconds later
                printf 'timeout --kill-after=5 %d bash -c "eval \\"\$CMD\\"" > "$OUTFILE" 2>&1 || ec=$?\n' \
                    "$timeout"
                printf '[ "$ec" -eq 124 ] && printf "[runner] TIMED OUT after %ds (SIGTERM→SIGKILL)\\n" >> "$OUTFILE" || true\n' \
                    "$timeout"
            else
                printf 'eval "$CMD" > "$OUTFILE" 2>&1 || ec=$?\n'
            fi
            # ── Write / delete sentinel based on exit code ─────────────────
            # Only exit 0 earns a sentinel.  Failure or timeout deletes any
            # stale sentinel so the tool re-runs cleanly next invocation.
            printf 'if [ "$ec" -eq 0 ]; then\n'
            printf '    mkdir -p "$(dirname "$SENTINEL")" 2>/dev/null\n'
            printf '    date -u "+%%Y-%%m-%%dT%%H:%%M:%%SZ" > "$SENTINEL" 2>/dev/null || printf "unknown\\n" > "$SENTINEL"\n'
            printf 'else\n'
            printf '    rm -f "$SENTINEL" 2>/dev/null || true\n'
            printf 'fi\n'
            # Record result: EXIT_CODE<TAB>PRIORITY for aggregation
            printf 'printf "%%s\\t%%s\\n" "$ec" "$PRIORITY" > "$RESULT"\n'
            printf 'exit "$ec"\n'
        } > "$script_file"
        chmod +x "$script_file"
        printf '%s\n' "$script_file" >> "$SCRIPT_LIST"
    done

    JOB_COUNT=$i
}

# Feed the parser
if [[ -n "$JOB_SOURCE" ]]; then
    _parse_jobs < "$JOB_SOURCE"
else
    _parse_jobs    # stdin already redirected or piped by caller
fi

if [[ "$JOB_COUNT" -eq 0 ]]; then
    log_warn "runner.sh: no valid jobs found — exit 2 (all skipped)"
    exit 2
fi

log_info "runner.sh: ${JOB_COUNT} job(s) total (${sentinel_skipped} sentinel-skipped) | max-parallel=${MAX_JOBS} | joblog=${JOBLOG}"

# Ensure loot dir and joblog parent exist before parallel tries to write there
mkdir -p "$LOOT_DIR" "$(dirname "$JOBLOG")"

# ── Execute ───────────────────────────────────────────────────────────────
if command -v parallel &>/dev/null; then
    # GNU parallel:
    #   --halt never      — a failed/timed-out job never aborts remaining jobs
    #   --no-run-if-empty — safety guard for empty script list
    #   --joblog FILE     — machine-readable log: Seq Starttime Runtime Exitval …
    #   bash {}           — each argument is a path to a pre-built wrapper script
    parallel \
        --jobs "$MAX_JOBS" \
        --joblog "$JOBLOG" \
        --halt never \
        --no-run-if-empty \
        bash {} \
        :::: "$SCRIPT_LIST" \
        || true    # parallel exits non-zero when any job fails; we handle below

    log_info "runner.sh: parallel run complete → ${JOBLOG}"
else
    # Serial fallback — timeouts still enforced inside each wrapper script
    log_warn "runner.sh: GNU parallel not installed (install: pacman -S parallel)"
    log_warn "runner.sh: falling back to serial execution — no true parallelism"
    while IFS= read -r script_file; do
        bash "$script_file" || true
    done < "$SCRIPT_LIST"
fi

# ── Aggregate exit codes ──────────────────────────────────────────────────
total=0; ok=0; skipped=0; failed_must=0; failed_should=0
batch_exit=0

for result_f in "${RESULTS_DIR}/"*.result; do
    [[ -f "$result_f" ]] || continue
    total=$((total + 1))

    ec=1; priority=should
    IFS=$'\t' read -r ec priority < "$result_f" || true

    case "${ec:-1}" in
        0) ok=$((ok + 1)) ;;
        2) skipped=$((skipped + 1)) ;;
        *) # failed or timed-out (exit 124)
            case "${priority:-should}" in
                must)
                    failed_must=$((failed_must + 1))
                    batch_exit=1
                    ;;
                should|stretch)
                    failed_should=$((failed_should + 1))
                    ;;
            esac
            ;;
    esac
done

# All jobs skipped → batch reports skipped (exit 2)
[[ "$total" -gt 0 && "$skipped" -eq "$total" ]] && batch_exit=2

log_info "runner.sh: total=${total} ok=${ok} skipped=${skipped} fail_must=${failed_must} fail_should=${failed_should} → exit ${batch_exit}"
exit "$batch_exit"
