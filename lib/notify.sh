#!/usr/bin/env bash
# lib/notify.sh — TASK-CORE-006 stub
#
# Fires notify-send on flag matches or module exit 1.
# Full implementation is TASK-CORE-006 (adds optional webhook POST).
#
# Usage: bash lib/notify.sh <event-type> <message>
#   event-type: "flag" | "error"
#
# CONTRACT.md §6: no-ops silently if notify-send not available.

EVENT="${1:-info}"
MESSAGE="${2:-}"

NOTIFY_CONF="$(dirname "${BASH_SOURCE[0]}")/../config/notify.conf"
[[ -f "$NOTIFY_CONF" ]] && source "$NOTIFY_CONF"

ICON="dialog-information"
URGENCY="normal"
case "$EVENT" in
    flag)  ICON="dialog-warning";     URGENCY="critical" ;;
    error) ICON="dialog-error";       URGENCY="normal"   ;;
esac

# Local desktop notification
if command -v notify-send &>/dev/null; then
    notify-send --urgency="$URGENCY" --icon="$ICON" \
        "ctf-triage" "$MESSAGE" 2>/dev/null || true
fi

# Optional webhook (TASK-CORE-006 will add Discord/ntfy formatting)
if [[ -n "${WEBHOOK_URL:-}" ]] && command -v curl &>/dev/null; then
    curl -sf -X POST "$WEBHOOK_URL" \
        -H "Content-Type: application/json" \
        -d "{\"content\": \"[${EVENT}] ${MESSAGE}\"}" &>/dev/null || true
fi
