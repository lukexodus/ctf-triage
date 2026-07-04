#!/usr/bin/env bash
# TASK-MISC-002 — Hidden-artifact checklist
# Objective: Check for .git/.svn exposure and common backup-filename patterns

if [[ -z "$1" || -z "$2" ]]; then
    echo "Usage: $0 <target> <loot_dir>"
    exit 1
fi

CHALLENGE="$1"
LOOT="$2"

OUT_FILE="$LOOT/hidden_artifacts.out"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${SCRIPT_DIR}/../lib/web_artifacts.sh" ]]; then
    source "${SCRIPT_DIR}/../lib/web_artifacts.sh"
    check_hidden_artifacts "$CHALLENGE" "$OUT_FILE"
else
    echo "[!] Error: lib/web_artifacts.sh not found." > "$OUT_FILE"
    exit 1
fi
exit 0
