#!/usr/bin/env bash
# lib/notify.sh — TASK-CORE-006
#
# Sends desktop notifications and optional webhooks on flag matches
# or module execution errors.
#
# Usage:
#   notify.sh <event_type> <message>
#
#   event_type : e.g., "flag", "error"
#   message    : the notification text
#
# Environment:
#   WEBHOOK_URL : (optional) Discord/Slack compatible webhook URL.
#                 Payload format uses standard {"content": "..."} syntax.

set -euo pipefail

EVENT_TYPE="${1:-info}"
MESSAGE="${2:-}"

[[ -z "$MESSAGE" ]] && exit 0

# Load WEBHOOK_URL from config file if not set in environment
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -z "${WEBHOOK_URL:-}" ]]; then
    CONFIG_FILE="${SCRIPT_DIR}/../config/notify.conf"
    if [[ -f "$CONFIG_FILE" ]]; then
        # Sourcing safely in case it contains set -u issues or comments
        set +u
        # shellcheck disable=SC1090
        source "$CONFIG_FILE"
        set -u
    fi
fi

# 1. Desktop Notification
if command -v notify-send &>/dev/null; then
    # -u normal : urgency
    # -i dialog-information : icon (fallback)
    notify-send -u normal "CTF Triage: ${EVENT_TYPE}" "${MESSAGE}" || true
fi

# 2. Webhook Notification (Optional)
if [[ -n "${WEBHOOK_URL:-}" ]]; then
    if command -v curl &>/dev/null && command -v jq &>/dev/null; then
        # Safely construct JSON payload using jq to prevent injection
        PAYLOAD=$(jq -n --arg content "**CTF Triage [${EVENT_TYPE}]**: ${MESSAGE}" '{"content": $content}')
        
        # Send POST request quietly in the background
        curl -sS --max-time 5 --connect-timeout 3 -X POST -H 'Content-Type: application/json' -d "$PAYLOAD" "$WEBHOOK_URL" >/dev/null || true
    fi
fi
