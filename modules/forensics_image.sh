#!/usr/bin/env bash
# modules/forensics_image.sh — TASK-FORENSICS-004
#
# Disk/memory image triage
# Runs sleuthkit (mmls, fls) for disk images, volatility3 for memory dumps.
#
# Usage (per CONTRACT.md §2):
#   forensics_image.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 error | 2 skipped (not an image)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: forensics_image.sh <challenge> <loot_dir>}"
LOOT_DIR="${2:?Usage: forensics_image.sh <challenge> <loot_dir>}"
FLAG_PREFIX="${3:-}"

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "forensics_image.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi

FILE_SIG=$(file -b "$CHALLENGE" | tr '[:upper:]' '[:lower:]' || true)
IS_DISK=0
IS_MEM=0

# Detect Disk Images
if echo "$FILE_SIG" | grep -q -E "dos/mbr|boot sector|ext[234]|ntfs|iso 9660|squashfs|btrfs|fat|vmware.*disk|qcow|qemu|virtualbox"; then
    IS_DISK=1
fi

# Detect Memory Dumps
if echo "$FILE_SIG" | grep -q -E "mini dump|windows memory dump|core file|crash report"; then
    IS_MEM=1
elif [[ "$FILE_SIG" == *"data"* ]]; then
    # Raw dumps have no signature (just "data"). We check extension as a fallback heuristic
    # because "not file extension alone" implies signature takes precedence, but if there IS no signature,
    # extension is the only hint left before blindly running volatility on every "data" file.
    EXT="${CHALLENGE##*.}"
    if echo "$EXT" | grep -q -i -E "^(mem|vmem|raw|dmp|bin)$"; then
        # It's 'data' AND has a memory dump extension
        IS_MEM=1
    fi
fi

if [[ $IS_DISK -eq 0 && $IS_MEM -eq 0 ]]; then
    log_info "forensics_image.sh: file is not a disk or memory image (sig: ${FILE_SIG}). Exiting 2 (skipped)."
    exit 2
fi

mkdir -p "$LOOT_DIR"
JOBS=$(mktemp)
trap 'rm -f "$JOBS"' EXIT

if [[ $IS_DISK -eq 1 ]]; then
    log_info "forensics_image.sh: Detected Disk Image."
    # Sleuthkit tools
    cat <<EOF >> "$JOBS"
60	must	${LOOT_DIR}/mmls.out	mmls "$(printf '%q' "$CHALLENGE")" || echo "mmls failed (might not be partitioned)"
120	must	${LOOT_DIR}/fls.out	fls -r "$(printf '%q' "$CHALLENGE")" || echo "fls failed"
EOF
fi

if [[ $IS_MEM -eq 1 ]]; then
    log_info "forensics_image.sh: Detected Memory Dump."
    VOL_DIR="${LOOT_DIR}/volatility3"
    mkdir -p "$VOL_DIR"
    
    # Auto-detect OS profile via Volatility3's Info plugin
    OS_PROFILE=""
    log_info "forensics_image.sh: Probing for memory OS profile..."
    
    # We run the fast Info plugins directly to probe the OS
    if vol -f "$CHALLENGE" windows.info.Info >/dev/null 2>&1; then
        OS_PROFILE="windows"
    elif vol -f "$CHALLENGE" linux.info.Info >/dev/null 2>&1; then
        OS_PROFILE="linux"
    elif vol -f "$CHALLENGE" mac.info.Info >/dev/null 2>&1; then
        OS_PROFILE="mac"
    fi
    
    if [[ -n "$OS_PROFILE" ]]; then
        log_info "forensics_image.sh: Auto-detected OS profile: ${OS_PROFILE}"
        echo "Auto-detected OS profile: ${OS_PROFILE}" > "${VOL_DIR}/profile.txt"
        echo "To run more plugins manually: vol -f \"$CHALLENGE\" ${OS_PROFILE}.<plugin>" >> "${VOL_DIR}/profile.txt"
        
        # Curated fast subset of plugins (volatility 3 naming)
        cat <<EOF >> "$JOBS"
300	must	${VOL_DIR}/pslist.out	vol -f "$(printf '%q' "$CHALLENGE")" ${OS_PROFILE}.pslist.PsList
EOF
        if [[ "$OS_PROFILE" == "windows" ]]; then
            cat <<EOF >> "$JOBS"
600	should	${VOL_DIR}/filescan.out	vol -f "$(printf '%q' "$CHALLENGE")" ${OS_PROFILE}.filescan.FileScan
600	stretch	${VOL_DIR}/dumpfiles_info.out	echo "Run dumpfiles manually: vol -f \"$CHALLENGE\" -o \"${VOL_DIR}\" windows.dumpfiles.DumpFiles --physaddr <ADDR>"
EOF
        fi
    else
        log_warn "forensics_image.sh: Could not auto-detect memory OS profile."
        echo "Failed to auto-detect OS profile." > "${VOL_DIR}/profile.txt"
    fi
fi

if [[ -s "$JOBS" ]]; then
    log_info "forensics_image.sh: dispatching image analysis jobs to runner.sh"
    EXIT_CODE=0
    bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS" || EXIT_CODE=$?
else
    EXIT_CODE=0
fi

log_info "forensics_image.sh: finished (exit=${EXIT_CODE})"
exit "$EXIT_CODE"
