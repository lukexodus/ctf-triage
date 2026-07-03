#!/usr/bin/env bash
# lib/runner.sh — TASK-CORE-003 stub
#
# Shared executor for module sub-tools.
# Full implementation (GNU parallel + per-tool timeouts + joblog) is TASK-CORE-003.
# This stub runs the given script serially, logs start/end, and forwards exit status.
#
# Usage: bash lib/runner.sh <script> <challenge> <loot_dir> [flag_prefix]
#
# CONTRACT.md §2: exit 0/1/2 forwarded from the called script.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/logging.sh"

SCRIPT="${1:?runner.sh: missing script argument}"
CHALLENGE="${2:?runner.sh: missing challenge argument}"
LOOT_DIR="${3:?runner.sh: missing loot_dir argument}"
FLAG_PREFIX="${4:-}"

if [[ ! -f "$SCRIPT" ]]; then
    log_error "runner.sh: script not found: ${SCRIPT}"
    exit 1
fi

TOOL_NAME="$(basename "$SCRIPT" .sh)"
mkdir -p "$LOOT_DIR"

log_tool_start "$TOOL_NAME" "$CHALLENGE"

exit_code=0
bash "$SCRIPT" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || exit_code=$?

log_tool_end "$TOOL_NAME" "$exit_code"

# [TASK-CORE-003 stub note]
# Full implementation will:
#   - Accept a batch of (script, timeout, priority) tuples via stdin/args
#   - Run them in parallel using GNU parallel --timeout
#   - Write a joblog to $LOOT_DIR/runner_joblog.txt
#   - Aggregate exit: 0 if all ok, 1 if any Must-run errored, 2 if all skipped

exit "$exit_code"
