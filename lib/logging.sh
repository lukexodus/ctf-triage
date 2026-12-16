#!/usr/bin/env bash
# lib/logging.sh — TASK-CORE-004
#
# Consistent timestamped logging for every module.
# Source this file; do not execute it directly.
#
# Public API:
#   log_session_start <loot_dir>   — call once per session; opens session.log
#   log_info    <message>
#   log_warn    <message>
#   log_error   <message>
#   log_success <message>
#   log_tool_start <tool> <args…>  — records sub-tool invocation
#   log_tool_end   <tool> <exit>   — records sub-tool completion + duration
#
# Output format (stable, rg-friendly):
#   2026-07-03T03:00:00Z  INFO   [source]  message
# CONTRACT.md §2: appends to $2/session.log; also writes to stdout when interactive.

# Guard against double-sourcing
[[ -n "${_LOGGING_SH_LOADED:-}" ]] && return 0
_LOGGING_SH_LOADED=1

# Auto-activate local .venv, user Ruby gem bins (zsteg/one_gadget), and Kali tool paths
_PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -d "${_PROJECT_ROOT}/.venv/bin" && ":$PATH:" != *":${_PROJECT_ROOT}/.venv/bin:"* ]]; then
    export PATH="${_PROJECT_ROOT}/.venv/bin:$PATH"
    export VIRTUAL_ENV="${_PROJECT_ROOT}/.venv"
fi
if [[ -n "${HOME:-}" ]]; then
    for _gem_bin in "${HOME}/.local/share/gem/ruby"/*/bin "${HOME}/.gem/ruby"/*/bin; do
        if [[ -d "$_gem_bin" && ":$PATH:" != *":${_gem_bin}:"* ]]; then
            export PATH="${PATH}:${_gem_bin}"
        fi
    done
    unset _gem_bin
    if [[ -d "${HOME}/.local/bin" && ":$PATH:" != *":${HOME}/.local/bin:"* ]]; then
        export PATH="${PATH}:${HOME}/.local/bin"
    fi
fi
if [[ ":$PATH:" == *":/usr/bin:"* ]]; then
    if [[ -d /usr/sbin && ! -L /usr/sbin && ":$PATH:" != *":/usr/sbin:"* ]]; then
        export PATH="${PATH}:/usr/sbin"
    fi
    if [[ -d /usr/share/john && ":$PATH:" != *":/usr/share/john:"* ]]; then
        export PATH="${PATH}:/usr/share/john"
    fi
fi

# ── Internal state ────────────────────────────────────────────────────────
_LOG_FILE="${_LOG_FILE:-}"  # set & exported by log_session_start
_TOOL_START_TS=""           # set by log_tool_start, consumed by log_tool_end

# ── Colour codes (only used when stdout is a terminal) ────────────────────
_RED=$'\e[1;31m'
_YEL=$'\e[1;33m'
_GRN=$'\e[1;32m'
_CYN=$'\e[1;36m'
_DIM=$'\e[2m'
_RST=$'\e[0m'

_col() { [[ -t 1 ]] && printf '%s%s%s' "$1" "$2" "$_RST" || printf '%s' "$2"; }

# ── Timestamp helper ──────────────────────────────────────────────────────
_ts() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }

# ── Core write function ───────────────────────────────────────────────────
# _log_write <level> <colour> <message>
_log_write() {
    local level="$1" colour="$2" msg="$3"
    local ts; ts=$(_ts)
    local caller_source="${BASH_SOURCE[1]:-ctf.sh}"
    local source_tag="${LOG_SOURCE:-$(basename "${caller_source}" .sh)}"

    # Formatted line for file (no ANSI)
    local plain; plain="$(printf '%-22s  %-7s  [%-12s]  %s' "$ts" "$level" "$source_tag" "$msg")"

    # Write to log file if session started
    [[ -n "$_LOG_FILE" ]] && printf '%s\n' "$plain" >> "$_LOG_FILE"

    # Write to terminal with colour
    if [[ -t 1 || "$level" == "ERROR" || "$level" == "WARN" ]]; then
        local dest=1
        [[ "$level" == "ERROR" || "$level" == "WARN" ]] && dest=2
        printf '%s  %s  %s\n' \
            "$(_col "$_DIM" "$ts")" \
            "$(_col "$colour" "$(printf '%-7s' "$level")")" \
            "$msg" >&"$dest"
    fi
}

# ── Public functions ──────────────────────────────────────────────────────

log_session_start() {
    local loot_dir="$1"
    export _LOG_FILE="${loot_dir}/session.log"
    {
        printf '# ctf-triage session log\n'
        printf '# started : %s\n' "$(_ts)"
        printf '# host    : %s\n' "$(uname -n)"
        printf '# pid     : %s\n' "$$"
        printf '#\n'
    } >> "$_LOG_FILE"
    _log_write "INFO" "$_GRN" "Session log: ${_LOG_FILE}"
}

log_info()    { _log_write "INFO"    "$_CYN" "$*"; }
log_warn()    { _log_write "WARN"    "$_YEL" "$*"; }
log_error()   { _log_write "ERROR"   "$_RED" "$*"; }
log_success() { _log_write "SUCCESS" "$_GRN" "$*"; }

log_tool_start() {
    local tool="$1"; shift
    _TOOL_START_TS=$(date +%s)
    _log_write "INFO" "$_DIM" "→ ${tool}  args: $*"
}

log_tool_end() {
    local tool="$1" exit_code="$2"
    local now; now=$(date +%s)
    local elapsed_ms=$(( (now - _TOOL_START_TS) * 1000 ))
    local status_col="$_GRN"
    local status_label="ok"
    case "$exit_code" in
        0) ;;
        2) status_col="$_YEL"; status_label="skipped" ;;
        *) status_col="$_RED"; status_label="exit ${exit_code}" ;;
    esac
    _log_write "INFO" "$status_col" "← ${tool}  [${status_label}]  ${elapsed_ms}ms"
}
