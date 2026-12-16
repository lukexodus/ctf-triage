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

# ── Extension skip list ───────────────────────────────────────────────────
_skip_file() {
    local f="$1"
    # Never scan our own output files or runner bookkeeping
    [[ "$f" == "$FLAGS_LOG"                 ]] && return 0
    [[ "$f" == "${PROJECT_ROOT}/flaghunt.log" ]] && return 0
    [[ "$f" == "$LEADS_LOG"                 ]] && return 0
    case "$f" in
        */.done/*|*/.runner_logs/*)                  return 0 ;;
        */binwalk_entropy.json)                      return 0 ;;
        */archive_hash.txt|*/container_hash.txt)     return 0 ;;
        */bulk_extractor/report.xml)                 return 0 ;;
        */session.log|*/runner_joblog.txt)           return 0 ;;
        *.png|*.jpg|*.jpeg|*.gif|*.bmp)              return 0 ;;
        *.mp3|*.mp4|*.wav|*.avi|*.ogg)               return 0 ;;
        *.gz|*.zip|*.tar|*.7z|*.rar|*.xz)            return 0 ;;
        *.pyc|*.o|*.so|*.dll|*.exe)                  return 0 ;;
    esac
    return 1
}

# ── check_file: rg pass → optional decode-chain pass ─────────────────────
check_file() {
    local file="$1"

    [[ -f "$file" && -r "$file" ]] || return
    _skip_file "$file"            && return

    local size
    size=$(stat -c%s "$file" 2>/dev/null || stat -f%z "$file" 2>/dev/null || echo 0)
    [[ "$size" -gt "$MAX_FILE_SIZE" ]] && return

    # ── Direct rg pass ────────────────────────────────────────────────
    local raw_matches
    if raw_matches=$(rg --no-heading --color=never -f "$RG_PATTERNS" -- "$file" 2>/dev/null); then
        while IFS= read -r m; do
            [[ -n "$m" ]] && log_match "$file" "$m" "direct"
        done <<< "$raw_matches"
        return   # direct hit → no need to run decode pass
    fi

    # ── Partial / split-flag lead check (non-alerting) ────────────────
    if [[ -n "$FLAG_PREFIX" ]]; then
        local partial_hits
        if partial_hits=$(rg --no-heading --color=never -F -- "$FLAG_PREFIX" "$file" 2>/dev/null | head -n 5); then
            while IFS= read -r p; do
                [[ -n "$p" ]] && log_lead "$file" "$p" "partial-prefix"
            done <<< "$partial_hits"
        fi
    fi
    local frag_hits
    if frag_hits=$(rg --no-heading --color=never -i -e 'flag\s*(fragment|part)' -- "$file" 2>/dev/null | head -n 5); then
        while IFS= read -r fr; do
            [[ -n "$fr" ]] && log_lead "$file" "$fr" "fragment-clue"
        done <<< "$frag_hits"
    fi

    # ── Fast pre-filter before spawning Python decode_chain ───────────
    [[ "$size" -gt "$MAX_DECODE_SIZE" ]] && return
    # bulk_extractor creates ~50 header-only comment files with zero data lines
    if [[ "$file" == */bulk_extractor/*.txt ]] && ! grep -q -m1 '^[^#[:space:]]' "$file" 2>/dev/null; then
        return
    fi
    # Skip files with no token >= 8 non-whitespace characters
    if ! rg -q '\S{8,}' -- "$file" 2>/dev/null; then
        return
    fi

    # ── Decode-chain pass ─────────────────────────────────────────────
    # decode_chain.py exits 0 if it applied at least one layer of decoding;
    # exits 1 if the input was already plaintext / no encoding detected.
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

    # Use the temp file directly for rg matching to avoid NUL truncation
    # in bash variables (B2 fix)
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

# ── Sentinel: tracks the end-of-last-cycle time for find -newer ──────────
SENTINEL=$(mktemp)
_cleanup_flaghunt() {
    rm -f "$SENTINEL" "$RG_PATTERNS" "${_NEXT_TMP:-}" "${_DC_STDERR:-}" "${_DC_STDOUT:-}"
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
    while IFS= read -r -d '' f; do
        check_file "$f"
    done < <(find "$LOOT_DIR" -newer "$SENTINEL" -type f -print0 2>/dev/null)
    log_info "flaghunt.sh: --once scan complete."
    exit 0
fi

# ── Main: background watch loop ───────────────────────────────────────────
log_info "flaghunt.sh: watch loop running (interval=${POLL_INTERVAL}s) — send SIGTERM to stop."

while true; do
    _NEXT_TMP=$(mktemp)   # mtime = "now"; becomes the sentinel for the next cycle

    while IFS= read -r -d '' f; do
        check_file "$f"
    done < <(find "$LOOT_DIR" -newer "$SENTINEL" -type f -print0 2>/dev/null)

    mv "$_NEXT_TMP" "$SENTINEL"
    _NEXT_TMP=""
    sleep "$POLL_INTERVAL"
done
