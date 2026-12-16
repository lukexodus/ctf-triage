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
: "$FLAG_PREFIX"

if [[ ! -e "$CHALLENGE" || ! -f "$CHALLENGE" ]]; then
    log_warn "forensics_image.sh: ${CHALLENGE} is not a valid file (exit 2)"
    exit 2
fi
CHALLENGE="$(realpath -- "$CHALLENGE")"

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

    # mmls runs as its own single-job batch FIRST (not combined with fls),
    # because fls's correct invocation depends on parsing mmls's output —
    # runner.sh's parallel-batch mode has no mechanism for one job's
    # command to depend on another job's result, so this cannot be done
    # as a single combined batch. mmls is should-priority (not must): a
    # bare filesystem image legitimately has no partition table, and that
    # is not a tool failure — see the must/should distinction in this
    # file's header comment for the reasoning.
    MMLS_JOBS=$(mktemp)
    printf '60\tshould\t%s/mmls.out\tmmls %q\n' \
        "$LOOT_DIR" "$CHALLENGE" > "$MMLS_JOBS"
    MMLS_BATCH_JOBLOG=$(mktemp)
    MMLS_EXIT=0
    bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" \
        --joblog "$MMLS_BATCH_JOBLOG" "$MMLS_JOBS" || MMLS_EXIT=$?
    rm -f "$MMLS_JOBS"
    log_info "forensics_image.sh: mmls batch finished (exit=${MMLS_EXIT})"

    # Parse mmls.out for the first real partition's start sector. The
    # "Meta|Unallocated" filter is required, not optional: mmls always
    # lists a Meta row and (when the disk starts with unallocated space
    # before the first partition, which is standard) an Unallocated row
    # before any real partition row, and both have a numeric-looking
    # value in the same column position — without filtering them out,
    # the parse would pick the Unallocated region's start (almost always
    # sector 0) instead of the real partition's start. A real partition
    # row's Slot column is formatted "NNN:NNN" (e.g. "000:000"); Meta and
    # Unallocated rows use "Meta" or "-------" instead — this is what the
    # filter pattern matches against. Column $3 of a real partition row
    # is its Start sector (confirmed against mmls's actual column output:
    # Slot, Start, End, Length, Description, in that order, whitespace-
    # separated). This only extracts the FIRST real partition found; if
    # mmls reports more than one partition, every one after the first is
    # intentionally ignored by this parse — multi-partition fls dispatch
    # is out of scope for this fix.
    PART_OFFSET=""
    if [[ -s "${LOOT_DIR}/mmls.out" ]]; then
        PART_OFFSET=$(awk '/Meta|Unallocated/ {next} /^[0-9]{3}:/ {print $3; exit}' \
            "${LOOT_DIR}/mmls.out" || true)
    fi

    if [[ -n "$PART_OFFSET" ]]; then
        log_info "forensics_image.sh: partition table found, using offset ${PART_OFFSET} for fls"
        # PART_OFFSET is passed to fls -o exactly as mmls printed it
        # (e.g. "0000002048", with leading zeros) — fls accepts this
        # form directly. Do NOT convert it through bash arithmetic
        # (e.g. $((PART_OFFSET)) or a "10#" base-10 prefix) before use:
        # a leading-zero numeric string in bash arithmetic context is
        # interpreted as octal and this specific value would fail to
        # parse there ("value too great for base") even though fls
        # itself parses the same string correctly. Pass it through as a
        # plain string.
        cat <<EOF >> "$JOBS"
120	must	${LOOT_DIR}/fls.out	fls -r -o ${PART_OFFSET} $(printf '%q' "$CHALLENGE")
EOF
    else
        log_info "forensics_image.sh: no partition table detected, running fls without an offset (bare filesystem image)"
        cat <<EOF >> "$JOBS"
120	must	${LOOT_DIR}/fls.out	fls -r $(printf '%q' "$CHALLENGE")
EOF
    fi
fi

if [[ $IS_MEM -eq 1 ]]; then
    log_info "forensics_image.sh: Detected Memory Dump."
    VOL_DIR="${LOOT_DIR}/volatility3"
    mkdir -p "$VOL_DIR"

    VOL_BIN=""
    if command -v vol &>/dev/null; then
        VOL_BIN="vol"
    elif command -v vol3 &>/dev/null; then
        VOL_BIN="vol3"
    fi

    if [[ -z "$VOL_BIN" ]]; then
        log_warn "forensics_image.sh: Volatility 3 (vol/vol3) not found in PATH — skipping memory profiling."
        echo "Volatility 3 (vol/vol3) not installed." > "${VOL_DIR}/profile.txt"
    else
        # Auto-detect OS profile via Volatility3's Info plugin
        OS_PROFILE=""
        log_info "forensics_image.sh: Probing for memory OS profile..."

        # We run the fast Info plugins directly to probe the OS
        if "$VOL_BIN" -f "$CHALLENGE" windows.info.Info >/dev/null 2>&1; then
            OS_PROFILE="windows"
        elif "$VOL_BIN" -f "$CHALLENGE" linux.info.Info >/dev/null 2>&1; then
            OS_PROFILE="linux"
        elif "$VOL_BIN" -f "$CHALLENGE" mac.info.Info >/dev/null 2>&1; then
            OS_PROFILE="mac"
        fi

        if [[ -n "$OS_PROFILE" ]]; then
            log_info "forensics_image.sh: Auto-detected OS profile: ${OS_PROFILE}"
            echo "Auto-detected OS profile: ${OS_PROFILE}" > "${VOL_DIR}/profile.txt"
            echo "To run more plugins manually: ${VOL_BIN} -f \"$CHALLENGE\" ${OS_PROFILE}.<plugin>" >> "${VOL_DIR}/profile.txt"

            # Curated fast subset of plugins (volatility 3 naming)
            cat <<EOF >> "$JOBS"
300	must	${VOL_DIR}/pslist.out	${VOL_BIN} -f $(printf '%q' "$CHALLENGE") ${OS_PROFILE}.pslist.PsList
EOF
            if [[ "$OS_PROFILE" == "windows" ]]; then
                cat <<EOF >> "$JOBS"
600	should	${VOL_DIR}/filescan.out	${VOL_BIN} -f $(printf '%q' "$CHALLENGE") ${OS_PROFILE}.filescan.FileScan
600	stretch	${VOL_DIR}/dumpfiles_info.out	printf 'Run dumpfiles manually: %s -f %s -o %s windows.dumpfiles.DumpFiles --physaddr <ADDR>\n' $(printf '%q' "$VOL_BIN") $(printf '%q' "$CHALLENGE") $(printf '%q' "$VOL_DIR")
EOF
            fi
        else
            log_warn "forensics_image.sh: Could not auto-detect memory OS profile."
            echo "Failed to auto-detect OS profile." > "${VOL_DIR}/profile.txt"
        fi
    fi
fi

if [[ -s "$JOBS" ]]; then
    log_info "forensics_image.sh: dispatching image analysis jobs to runner.sh"
    EXIT_CODE=0
    bash "${SCRIPT_DIR}/../lib/runner.sh" --loot "$LOOT_DIR" "$JOBS" || EXIT_CODE=$?
else
    EXIT_CODE=0
fi

# Merge the mmls batch's joblog (if that batch ran) into the main
# runner_joblog.txt: append its data rows only, skipping its own header
# row (the main joblog already has one), so both batches' records land
# in the single file this project's tooling expects. If IS_DISK was 0,
# MMLS_BATCH_JOBLOG was never set, so this is guarded accordingly.
if [[ -n "${MMLS_BATCH_JOBLOG:-}" && -f "$MMLS_BATCH_JOBLOG" ]]; then
    tail -n +2 "$MMLS_BATCH_JOBLOG" >> "${LOOT_DIR}/runner_joblog.txt" 2>/dev/null || true
    rm -f "$MMLS_BATCH_JOBLOG"
fi

log_info "forensics_image.sh: finished (exit=${EXIT_CODE})"
exit "$EXIT_CODE"
