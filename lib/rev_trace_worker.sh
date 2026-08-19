#!/usr/bin/env bash
# lib/rev_trace_worker.sh — runner.sh job worker for TASK-REV-003
#
# Runs a single rev_trace.sh dynamic-trace tool (strace or ltrace) as an
# independent, self-contained unit dispatchable via lib/runner.sh. Each
# invocation writes its own trace output to the path the caller specifies
# (matching strace/ltrace's own -o flag semantics) and rebuilds it with a
# header afterward.
#
# Usage:
#   rev_trace_worker.sh strace <challenge_abs> <trace_out_path>
#   rev_trace_worker.sh ltrace <challenge_abs> <trace_out_path>

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/logging.sh"

TOOL="${1:?Usage: $0 <strace|ltrace> <challenge_abs> <trace_out_path>}"
CHALLENGE_ABS="${2:?Usage: $0 <strace|ltrace> <challenge_abs> <trace_out_path>}"
TRACE_OUT="${3:?Usage: $0 <strace|ltrace> <challenge_abs> <trace_out_path>}"

# Give it execute permissions just in case (matches rev_trace.sh's existing behavior)
chmod +x "$CHALLENGE_ABS" || true

case "$TOOL" in
    strace)
        log_info "rev_trace_worker.sh: Executing time-boxed strace (3s timeout)..."
        set +e
        timeout 3 strace -f -s 1024 -o "$TRACE_OUT" -- "$CHALLENGE_ABS" < /dev/null > /dev/null 2>&1
        set -e
        { echo "=== TASK-REV-003: strace output ==="; cat "$TRACE_OUT" 2>/dev/null; } > "${TRACE_OUT}.tmp" && mv "${TRACE_OUT}.tmp" "$TRACE_OUT"
        log_success "rev_trace_worker.sh: strace complete. Output: ${TRACE_OUT}"
        ;;
    ltrace)
        log_info "rev_trace_worker.sh: Executing time-boxed ltrace (3s timeout)..."
        set +e
        timeout 3 ltrace -f -s 1024 -o "$TRACE_OUT" -- "$CHALLENGE_ABS" < /dev/null > /dev/null 2>&1
        set -e
        { echo "=== TASK-REV-003: ltrace output ==="; cat "$TRACE_OUT" 2>/dev/null; } > "${TRACE_OUT}.tmp" && mv "${TRACE_OUT}.tmp" "$TRACE_OUT"
        log_success "rev_trace_worker.sh: ltrace complete. Output: ${TRACE_OUT}"
        ;;
    *)
        log_error "rev_trace_worker.sh: unknown tool '${TOOL}' (expected strace|ltrace)"
        exit 1
        ;;
esac
