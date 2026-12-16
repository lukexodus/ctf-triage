#!/usr/bin/env bash
# lib/flaghunt.sh — TASK-CORE-005
#
# Background watcher over loot/ that rg-matches every new/changed file
# against flag-format regexes, and calls decode_chain.py for encoded blobs.
#
# Usage:
#   flaghunt.sh [--loot DIR] [--root DIR] [--interval N] [--once] [--existing]
#
#   --loot DIR     loot directory to watch  (default: <project-root>/loot)
#   --root DIR     project root — home of flags-found.log  (default: auto-detect)
#   --interval N   poll interval in seconds  (default: 2)
#   --once         scan existing loot once and exit  (useful for testing)
#   --existing     on first start-up, also scan files already in loot/
#
# Outputs:
#   <root>/flags-found.log   — one entry per confirmed match, stable rg-able format
#   <root>/flaghunt.log      — flaghunt's own session log (via logging.sh)
#
# Typical invocation from ctf.sh (background):
#   bash lib/flaghunt.sh --loot "$LOOT_DIR" &
#   FLAGHUNT_PID=$!
#   …
#   kill "$FLAGHUNT_PID"
#
# CONTRACT.md §2 — exit 0/1/2 semantics apply to --once mode only.
# Non-Goals: no cryptographic key search — only reversible encodings (§5).

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/logging.sh"

# ── Defaults ─────────────────────────────────────────────────────────────
PROJECT_ROOT="$(realpath "${SCRIPT_DIR}/..")"
LOOT_DIR="${PROJECT_ROOT}/loot"
FLAG_FORMATS_FILE="${PROJECT_ROOT}/config/flag_formats.txt"
FLAGS_LOG="${PROJECT_ROOT}/flags-found.log"
DECODE_CHAIN="${SCRIPT_DIR}/decode_chain.py"
NOTIFY="${SCRIPT_DIR}/notify.sh"
POLL_INTERVAL=2
MAX_FILE_SIZE=2097152    # 2 MB — direct rg scan ceiling
MAX_DECODE_SIZE=262144   # 256 KB — skip huge hash/log dumps in Python decode_chain pass
MAX_DECODE_FILES="${CTF_FLAGHUNT_MAX_DECODE:-40}"
DECODE_SWEEP_BUDGET="${CTF_FLAGHUNT_BUDGET:-15}"
ONCE=0
INCLUDE_EXISTING=0
FLAG_PREFIX=""

# ── Option parsing ────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --loot)      LOOT_DIR="$(realpath "$2")"; shift 2 ;;
        --root)      PROJECT_ROOT="$(realpath "$2")"
                     FLAGS_LOG="${PROJECT_ROOT}/flags-found.log"
                     FLAG_FORMATS_FILE="${PROJECT_ROOT}/config/flag_formats.txt"
                     shift 2 ;;
        --interval)  POLL_INTERVAL="$2"; shift 2 ;;
        --flag-prefix) FLAG_PREFIX="$2"; shift 2 ;;
        --once)      ONCE=1; INCLUDE_EXISTING=1; shift ;;
        --existing)  INCLUDE_EXISTING=1; shift ;;
        -*)  printf 'flaghunt.sh: unknown option: %s\n' "$1" >&2; exit 1 ;;
        *)   LOOT_DIR="$(realpath "$1")"; shift ;;
    esac
done

# ── Pre-flight checks ─────────────────────────────────────────────────────
for _tool in rg python3; do
    command -v "$_tool" &>/dev/null || {
        printf 'flaghunt.sh: required tool missing: %s\n' "$_tool" >&2; exit 1
    }
done
# Resolve concrete Python interpreter once to avoid per-file shim overhead (e.g. pyenv-exec)
PYTHON_BIN="$(python3 -c 'import sys; print(sys.executable)' 2>/dev/null || command -v python3)"

[[ -f "$FLAG_FORMATS_FILE" ]] || {
    printf 'flaghunt.sh: flag_formats.txt not found: %s\n' "$FLAG_FORMATS_FILE" >&2
    exit 1
}
[[ -f "$DECODE_CHAIN" ]] || {
    printf 'flaghunt.sh: decode_chain.py not found: %s\n' "$DECODE_CHAIN" >&2
    exit 1
}

mkdir -p "$LOOT_DIR" "$(dirname "$FLAGS_LOG")"

# ── Build rg pattern file (comments stripped) ─────────────────────────────
# rg -f does not skip comment lines, so we filter them ourselves.
RG_PATTERNS=$(mktemp)
grep -v '^\s*#' "$FLAG_FORMATS_FILE" | grep -v '^\s*$' > "$RG_PATTERNS"

# ── Logging ───────────────────────────────────────────────────────────────
# Write flaghunt's own session log to the project root (not a challenge subdir)
mkdir -p "${PROJECT_ROOT}"
_LOG_FILE="${PROJECT_ROOT}/flaghunt.log"
{
    printf '# flaghunt.sh session log\n'
    printf '# started : %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf '# host    : %s\n' "$(uname -n)"
    printf '# pid     : %s\n' "$$"
    printf '#\n'
} >> "$_LOG_FILE"
export LOG_SOURCE="flaghunt"

log_info "flaghunt.sh started | loot=${LOOT_DIR} | interval=${POLL_INTERVAL}s"
log_info "flags_log   : ${FLAGS_LOG}"
log_info "flag_formats: ${FLAG_FORMATS_FILE}"

# ── Deduplication: avoid repeat alerts for the same (file, match) ─────────
declare -A _SEEN_MATCHES
declare -A _SEEN_LEADS
LEADS_LOG="${LOOT_DIR}/flag_leads.out"
_NEXT_TMP=""
_DC_STDERR=""
_DC_STDOUT=""
_SCAN_LIST=""
_DC_TOP_LIST=""
_DC_EXT_LIST=""
_DC_MERGED_LIST=""

# ── log_match: record a confirmed flag hit ────────────────────────────────
log_match() {
    local file="$1" match_text="$2" method="$3"
    local ts; ts=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

    # Derive challenge name: first component of the path under loot/
    local rel="${file#"${LOOT_DIR}/"}"
    local challenge="${rel%%/*}"
    [[ -z "$challenge" || "$challenge" == "$rel" ]] \
        && challenge="$(basename "$(dirname "$file")")"

    # Trim very long matches to keep the log readable
    local match_trimmed="${match_text:0:200}"
    local dedup_key="${file}:${match_trimmed}"

    # One alert per (file, match) pair for the lifetime of this process
    [[ -n "${_SEEN_MATCHES[$dedup_key]:-}" ]] && return
    _SEEN_MATCHES["$dedup_key"]=1

    # stable, rg-able format:  [TS]  challenge=...  file=...  match=...  via=...
    local entry="[${ts}]  challenge=${challenge}  file=${file}  match=${match_trimmed}  via=${method}"

    printf '%s\n' "$entry" | tee -a "$FLAGS_LOG"
    log_success "FLAG FOUND via ${method}: ${match_trimmed}  (${file})"

    if [[ -x "$NOTIFY" ]]; then
        bash "$NOTIFY" "flag" "FLAG [${challenge}]: ${match_trimmed}" &>/dev/null &
    fi
}

# ── log_lead: record a partial/fragment flag clue (no alert spam) ─────────
log_lead() {
    local file="$1" lead_text="$2" reason="$3"
    local trimmed="${lead_text:0:200}"
    local key="${file}:${trimmed}"
    [[ -n "${_SEEN_LEADS[$key]:-}" ]] && return
    _SEEN_LEADS["$key"]=1
    local ts; ts=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
    printf '[%s]  reason=%s  file=%s  lead=%s\n' "$ts" "$reason" "$file" "$trimmed" >> "$LEADS_LOG"
}

_decode_one_file() {
    local file="$1"
    _DC_STDERR=$(mktemp)
    _DC_STDOUT=$(mktemp)
    local decode_chain_applied=0

    local dc_args=(--extract --time-budget 3)
    [[ -n "$FLAG_PREFIX" ]] && dc_args+=(--flag-prefix "$FLAG_PREFIX")
    dc_args+=(-- "$file")

    if "$PYTHON_BIN" "$DECODE_CHAIN" "${dc_args[@]}" >"$_DC_STDOUT" 2>"$_DC_STDERR"; then
        decode_chain_applied=1
    fi

    local chain_label
    chain_label=$(grep -m1 '^decode_chain:' "$_DC_STDERR" 2>/dev/null \
                  | sed 's/^decode_chain: //' || true)
    rm -f "$_DC_STDERR"
    _DC_STDERR=""

    # Use the temp file directly for rg matching to avoid NUL truncation in bash variables
    if [[ "$decode_chain_applied" -eq 1 && -s "$_DC_STDOUT" ]]; then
        local decoded_matches
        if decoded_matches=$(rg --no-heading --color=never -f "$RG_PATTERNS" -- "$_DC_STDOUT" 2>/dev/null); then
            while IFS= read -r m; do
                [[ -n "$m" ]] && log_match "$file" "$m" "decoded:${chain_label:-?}"
            done <<< "$decoded_matches"
        fi
    fi
    rm -f "$_DC_STDOUT"
    _DC_STDOUT=""
}

# ── _scan_since: single-pass Python file enumerator + batch rg + budgeted decode ──
_scan_since() {
    local sentinel="$1"
    _SCAN_LIST=$(mktemp)
    _DC_TOP_LIST=$(mktemp)
    _DC_EXT_LIST=$(mktemp)
    _DC_MERGED_LIST=$(mktemp)

    "$PYTHON_BIN" - "$LOOT_DIR" "$sentinel" "$FLAGS_LOG" "${PROJECT_ROOT}/flaghunt.log" "$LEADS_LOG" \
        "$MAX_FILE_SIZE" "$MAX_DECODE_SIZE" "$_SCAN_LIST" "$_DC_TOP_LIST" "$_DC_EXT_LIST" <<'PYEOF'
import os, pathlib, sys

(
    loot_dir, sentinel, flags_log, fh_log, leads_log,
    max_sz_s, max_dec_s, scan_out, top_out, ext_out,
) = sys.argv[1:11]
max_sz = int(max_sz_s)
max_dec = int(max_dec_s)

sent_ns = os.stat(sentinel).st_mtime_ns
skip_exact = {flags_log, fh_log, leads_log}
skip_names = {
    "binwalk_entropy.json", "archive_hash.txt", "container_hash.txt",
    "session.log", "runner_joblog.txt",
}
skip_exts = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp",
    ".mp3", ".mp4", ".wav", ".avi", ".ogg",
    ".gz", ".zip", ".tar", ".7z", ".rar", ".xz",
    ".pyc", ".o", ".so", ".dll", ".exe",
}

all_cand: list[str] = []
top_cand: list[str] = []
ext_cand: list[str] = []

for root, dirs, files in os.walk(loot_dir):
    dirs[:] = sorted(d for d in dirs if d not in (".done", ".runner_logs"))
    for name in sorted(files):
        fpath = os.path.join(root, name)
        if fpath in skip_exact or name in skip_names:
            continue
        if name == "report.xml" and os.path.basename(root) == "bulk_extractor":
            continue
        _, ext = os.path.splitext(name)
        if ext.lower() in skip_exts:
            continue
        try:
            st = os.stat(fpath)
        except OSError:
            continue
        if st.st_mtime_ns <= sent_ns or st.st_size > max_sz:
            continue
        all_cand.append(fpath)
        if st.st_size <= max_dec:
            if os.path.basename(root) == "bulk_extractor" and ext.lower() == ".txt":
                try:
                    has_data = any(
                        ln.strip() and not ln.lstrip().startswith("#")
                        for ln in pathlib.Path(fpath).open("r", encoding="utf-8", errors="ignore")
                    )
                except OSError:
                    has_data = False
                if not has_data:
                    continue
            if "/extracted/" in fpath:
                ext_cand.append(fpath)
            else:
                top_cand.append(fpath)

with open(scan_out, "wb") as f1, open(top_out, "wb") as f2, open(ext_out, "wb") as f3:
    if all_cand:
        f1.write("\0".join(all_cand).encode("utf-8", errors="surrogateescape") + b"\0")
    if top_cand:
        f2.write("\0".join(top_cand).encode("utf-8", errors="surrogateescape") + b"\0")
    if ext_cand:
        f3.write("\0".join(ext_cand).encode("utf-8", errors="surrogateescape") + b"\0")
PYEOF

    if [[ ! -s "$_SCAN_LIST" ]]; then
        rm -f "$_SCAN_LIST" "$_DC_TOP_LIST" "$_DC_EXT_LIST" "$_DC_MERGED_LIST"
        _SCAN_LIST=""; _DC_TOP_LIST=""; _DC_EXT_LIST=""; _DC_MERGED_LIST=""
        return 0
    fi

    # 1. Batch direct rg across 100% of candidate files in one pass
    declare -A _DIRECT_HIT_FILES=()
    local _rf _rm
    while IFS= read -r -d '' _rf && IFS= read -r _rm; do
        _DIRECT_HIT_FILES["$_rf"]=1
        log_match "$_rf" "$_rm" "direct"
    done < <(xargs -0 -r rg -0 --no-heading --with-filename --color=never -f "$RG_PATTERNS" -- < "$_SCAN_LIST" 2>/dev/null || true)

    # 2. Batch partial / split-flag lead check (non-alerting)
    local _lf _lm
    if [[ -n "$FLAG_PREFIX" ]]; then
        while IFS= read -r -d '' _lf && IFS= read -r _lm; do
            [[ -n "${_DIRECT_HIT_FILES[$_lf]:-}" ]] && continue
            log_lead "$_lf" "$_lm" "partial-prefix"
        done < <(xargs -0 -r rg -0 --no-heading --with-filename --color=never -F -- "$FLAG_PREFIX" < "$_SCAN_LIST" 2>/dev/null | head -n 20 || true)
    fi
    while IFS= read -r -d '' _lf && IFS= read -r _lm; do
        [[ -n "${_DIRECT_HIT_FILES[$_lf]:-}" ]] && continue
        log_lead "$_lf" "$_lm" "fragment-clue"
    done < <(xargs -0 -r rg -0 --no-heading --with-filename --color=never -i -e 'flag\s*(fragment|part)' < "$_SCAN_LIST" 2>/dev/null | head -n 20 || true)

    # 3. Decode-chain pass: prioritize top-level tool outputs over extracted blobs, bounded by count & time
    cat "$_DC_TOP_LIST" "$_DC_EXT_LIST" > "$_DC_MERGED_LIST" 2>/dev/null || true
    if [[ -s "$_DC_MERGED_LIST" ]]; then
        local decode_count=0
        local sweep_start elapsed
        sweep_start=$(date +%s)
        while IFS= read -r -d '' f; do
            [[ -n "${_DIRECT_HIT_FILES[$f]:-}" ]] && continue
            elapsed=$(( $(date +%s) - sweep_start ))
            if [[ "$decode_count" -ge "$MAX_DECODE_FILES" || "$elapsed" -ge "$DECODE_SWEEP_BUDGET" ]]; then
                log_info "flaghunt.sh: decode budget reached (files=${decode_count}, elapsed=${elapsed}s) — direct rg already checked all files."
                break
            fi
            decode_count=$((decode_count + 1))
            _decode_one_file "$f"
        done < <(xargs -0 -r rg -0 -l -- '\S{8,}' < "$_DC_MERGED_LIST" 2>/dev/null || true)
    fi

    rm -f "$_SCAN_LIST" "$_DC_TOP_LIST" "$_DC_EXT_LIST" "$_DC_MERGED_LIST"
    _SCAN_LIST=""; _DC_TOP_LIST=""; _DC_EXT_LIST=""; _DC_MERGED_LIST=""
}

# ── Sentinel: tracks the end-of-last-cycle time for find -newer ──────────
SENTINEL=$(mktemp)
_cleanup_flaghunt() {
    rm -f "$SENTINEL" "$RG_PATTERNS" "${_NEXT_TMP:-}" "${_DC_STDERR:-}" "${_DC_STDOUT:-}" \
        "${_SCAN_LIST:-}" "${_DC_TOP_LIST:-}" "${_DC_EXT_LIST:-}" "${_DC_MERGED_LIST:-}"
    log_info "flaghunt.sh stopped (pid=$$)."
}
trap _cleanup_flaghunt EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ "$INCLUDE_EXISTING" -eq 1 ]]; then
    # Epoch → find will return ALL existing files on first scan
    touch -t "197001010000.01" "$SENTINEL"
    log_info "flaghunt.sh: --existing set — will scan all current loot files first"
else
    # "now" → only catch files created/changed AFTER this point
    touch "$SENTINEL"
fi

# ── Main: --once mode ─────────────────────────────────────────────────────
if [[ "$ONCE" -eq 1 ]]; then
    log_info "flaghunt.sh: --once scan of ${LOOT_DIR}…"
    _scan_since "$SENTINEL"
    log_info "flaghunt.sh: --once scan complete."
    exit 0
fi

# ── Main: background watch loop ───────────────────────────────────────────
log_info "flaghunt.sh: watch loop running (interval=${POLL_INTERVAL}s) — send SIGTERM to stop."

while true; do
    _NEXT_TMP=$(mktemp)   # mtime = "now"; becomes the sentinel for the next cycle
    _scan_since "$SENTINEL"
    mv "$_NEXT_TMP" "$SENTINEL"
    _NEXT_TMP=""
    sleep "$POLL_INTERVAL"
done
