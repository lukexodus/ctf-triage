#!/usr/bin/env bash
# modules/forensics.sh — TASK-FORENSICS-001..004 [STUB]
#
# Signature carving, extraction, PDF/Office analysis, disk/memory triage
# Full implementation: TASK-FORENSICS-001..004
#
# Usage (per CONTRACT.md §2):
#   forensics.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 error | 2 skipped

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

mkdir -p "$LOOT_DIR"

STUB_OUT="${LOOT_DIR}/forensics_stub.out"
{
    printf '[STUB] %s — not yet implemented (%s)\n' "forensics.sh" "TASK-FORENSICS-001..004"
    printf 'challenge  : %s\n' "$CHALLENGE"
    printf 'loot_dir   : %s\n' "$LOOT_DIR"
    printf 'flag_prefix: %s\n' "$FLAG_PREFIX"
    printf 'timestamp  : %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
} > "$STUB_OUT"

log_warn "[stub] forensics.sh — TASK-FORENSICS-001..004 not yet implemented. Output: ${STUB_OUT}"
exit 0
