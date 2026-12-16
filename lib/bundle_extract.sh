#!/usr/bin/env bash
# lib/bundle_extract.sh — TASK-CORE-009
#
# Multi-file bundle pre-processing.
# If $1 is a recognised archive (.zip/.tar/.tar.gz/.tgz/.tar.bz2/.tar.xz/.7z/.rar),
# extract it into $2/extracted/, then run identify.sh over every extracted member.
# Results land in $2/bundle_manifest.out.
#
# If $1 is NOT a recognised archive, this script exits 2 immediately so the
# caller can fall back to the existing single-file path — guaranteed no-regress.
#
# Depth cap: extracted members that are themselves archives are extracted one
# additional level (depth 2 total).  Deeper nesting is logged and stopped.
# Precedent: decode_chain.py's recursion depth limit in CONTRACT.md §5.
#
# Usage (per CONTRACT.md §2):
#   bundle_extract.sh <archive_path> <loot_dir> [flag_prefix]
#
# Outputs:
#   $2/bundle_manifest.out — one identify.sh section per member + archive header
#   $2/extracted/          — all extracted members (organised by depth)
#
# Exit: 0 ok (was an archive, members identified)
#       1 extraction or identify tool failure
#       2 not a recognised archive (caller should treat as a plain file)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/logging.sh"

ARCHIVE="${1:?Usage: $0 <archive> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <archive> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

mkdir -p "$LOOT_DIR"
ARCHIVE="$(realpath -- "$ARCHIVE")"
LOOT_DIR="$(realpath -- "$LOOT_DIR")"

MANIFEST="${LOOT_DIR}/bundle_manifest.out"
EXTRACT_BASE="${LOOT_DIR}/extracted"
IDENTIFY="${SCRIPT_DIR}/../modules/identify.sh"
ZIP_PSEUDO="${SCRIPT_DIR}/zip_pseudo_check.py"

mkdir -p "$EXTRACT_BASE"

# ── 1. Archive detection — use `file` MIME, not filename extension ─────────
# Extension is a hint; MIME from `file -b --mime-type` is the gate.
# Falls back to extension check if `file` is ambiguous (application/octet-stream).

_is_archive() {
    local path="$1"
    local mime
    mime=$(file -b --mime-type "$path" 2>/dev/null || true)
    case "$mime" in
        application/zip|\
        application/x-zip*|\
        application/x-tar|\
        application/gzip|\
        application/x-gzip|\
        application/x-bzip2|\
        application/x-xz|\
        application/x-lzma|\
        application/x-7z-compressed|\
        application/x-rar|\
        application/x-rar-compressed|\
        application/vnd.rar)
            return 0 ;;
        application/octet-stream)
            # MIME too generic — fall through to extension check
            ;;
        *)
            return 1 ;;
    esac
    # Extension fallback for octet-stream
    case "${path,,}" in
        *.zip|*.tar|*.tar.gz|*.tgz|*.tar.bz2|*.tbz2|*.tar.xz|*.txz|\
        *.tar.zst|*.tzst|*.7z|*.rar)
            return 0 ;;
    esac
    return 1
}

# Fast guard: if not an archive, exit 2 immediately — no side-effects
if ! _is_archive "$ARCHIVE"; then
    log_info "bundle_extract.sh: '$ARCHIVE' is not a recognised archive format — exit 2 (caller handles as plain file)"
    exit 2
fi

log_info "bundle_extract.sh: archive detected — $ARCHIVE"

# ── 2. Extraction helper ───────────────────────────────────────────────────
# Returns 0 on success, 1 on missing tool, Zip Slip, or extraction failure.
_check_archive_paths() {
    local src="$1"
    python3 - "$src" <<'PYEOF'
import pathlib, sys, tarfile, zipfile

src = sys.argv[1]
def bad(name: str) -> bool:
    norm = name.replace("\\", "/")
    if norm.startswith("/") or norm.startswith(".."):
        return True
    parts = pathlib.PurePosixPath(norm).parts
    return any(p == ".." for p in parts)

try:
    if zipfile.is_zipfile(src):
        with zipfile.ZipFile(src) as zf:
            for info in zf.infolist():
                if bad(info.filename):
                    print(f"[BLOCKED] Unsafe zip path: {info.filename}", file=sys.stderr)
                    sys.exit(1)
        sys.exit(0)
except zipfile.BadZipFile:
    pass

try:
    if tarfile.is_tarfile(src):
        with tarfile.open(src, "r:*") as tf:
            for m in tf.getmembers():
                if bad(m.name) or ((m.issym() or m.islnk()) and bad(m.linkname)):
                    print(f"[BLOCKED] Unsafe tar path: {m.name}", file=sys.stderr)
                    sys.exit(1)
        sys.exit(0)
except tarfile.TarError:
    pass

sys.exit(0)
PYEOF
}

_extract() {
    local src="$1"
    local dest="$2"
    local mime rc=0
    mime=$(file -b --mime-type -- "$src" 2>/dev/null || true)
    mkdir -p "$dest"

    if ! _check_archive_paths "$src"; then
        log_error "bundle_extract.sh: path-traversal (Zip Slip) blocked in $src"
        printf '[BLOCKED] Path traversal (Zip Slip) detected in %s\n' "$src" >> "$MANIFEST"
        return 1
    fi

    case "$mime" in
        application/zip|application/x-zip*)
            if command -v unzip &>/dev/null; then
                unzip -P "" -qo "$src" -d "$dest" </dev/null 2>/dev/null || rc=$?
                if [[ "$rc" -ne 0 && -f "$ZIP_PSEUDO" ]]; then
                    local pseudo_out=""
                    local pseudo_rc=0
                    pseudo_out=$(python3 "$ZIP_PSEUDO" "$src" "$dest" 2>&1) || pseudo_rc=$?
                    if [[ "$pseudo_rc" -eq 0 ]]; then
                        log_success "bundle_extract.sh: ZIP pseudo-encryption cleared in memory for $src"
                        printf '\n%s\n' "$pseudo_out" >> "$MANIFEST"
                        return 0
                    fi
                fi
                return "$rc"
            else
                log_warn "bundle_extract.sh: unzip not found; cannot extract $src"
                return 1
            fi ;;
        application/x-rar|application/x-rar-compressed|application/vnd.rar)
            if command -v unrar &>/dev/null; then
                unrar x -p- -y "$src" "$dest/" </dev/null &>/dev/null || rc=$?
                return "$rc"
            elif command -v 7z &>/dev/null; then
                7z x -p"" "$src" -o"$dest" -y </dev/null &>/dev/null || rc=$?
                return "$rc"
            else
                log_warn "bundle_extract.sh: unrar/7z not found; cannot extract $src"
                return 1
            fi ;;
        application/x-7z-compressed)
            if command -v 7z &>/dev/null; then
                7z x -p"" "$src" -o"$dest" -y </dev/null &>/dev/null || rc=$?
                return "$rc"
            else
                log_warn "bundle_extract.sh: 7z not found; cannot extract $src"
                return 1
            fi ;;
        application/x-tar|application/gzip|application/x-gzip|\
        application/x-bzip2|application/x-xz|application/x-lzma|\
        application/octet-stream)
            # tar handles .tar, .tar.gz, .tar.bz2, .tar.xz auto-detected via -a / file
            if command -v tar &>/dev/null; then
                tar -xf "$src" -C "$dest" </dev/null 2>/dev/null || rc=$?
                return "$rc"
            else
                log_warn "bundle_extract.sh: tar not found; cannot extract $src"
                return 1
            fi ;;
        *)
            # Last resort: try 7z which handles most formats
            if command -v 7z &>/dev/null; then
                7z x -p"" "$src" -o"$dest" -y </dev/null &>/dev/null || rc=$?
                return "$rc"
            else
                log_warn "bundle_extract.sh: no extraction tool available for mime=$mime ($src)"
                return 1
            fi ;;
    esac
}

# ── 3. Identify-and-report helper ─────────────────────────────────────────
# Runs identify.sh on a single file, appends a headed section to the manifest.
_identify_member() {
    local member="$1"
    local member_loot="$2"
    local depth_label="$3"

    mkdir -p "$member_loot"
    {
        printf '\n%s\n' "$(printf '─%.0s' {1..60})"
        printf 'member    : %s\n' "$member"
        printf 'depth     : %s\n' "$depth_label"
        printf 'size      : %s bytes\n' "$(stat -c%s "$member" 2>/dev/null || stat -f%z "$member" 2>/dev/null || echo '?')"
        printf 'file_type : %s\n' "$(file -b "$member" 2>/dev/null || echo '?')"
        printf '\n'
    } >> "$MANIFEST"

    if [[ -x "$IDENTIFY" ]]; then
        # Run identify.sh and append its generated identify.out into the manifest
        bash "$IDENTIFY" "$member" "$member_loot" "$FLAG_PREFIX" >/dev/null 2>&1 || true
        if [[ -s "${member_loot}/identify.out" ]]; then
            cat "${member_loot}/identify.out" >> "$MANIFEST"
        fi
    else
        printf '[identify.sh not found at %s — skipping]\n' "$IDENTIFY" >> "$MANIFEST"
    fi
}

# ── 4. Main extraction pass ────────────────────────────────────────────────
#
# Strategy:
#   depth=1  extract $ARCHIVE into $EXTRACT_BASE/depth1/
#   depth=2  for each depth-1 member that is itself an archive,
#            extract into $EXTRACT_BASE/depth2/<member_basename>/
#   depth>2  log and stop (AC: depth cap)

{
    printf 'bundle_manifest.out — TASK-CORE-009\n'
    printf 'archive   : %s\n' "$ARCHIVE"
    printf 'timestamp : %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf 'depth_cap : 2 levels of nested archives extracted\n'
    printf '\n'
    printf '=== TOP-LEVEL ARCHIVE ===\n'
} > "$MANIFEST"

# Identify the archive itself first (AC: "plus the top-level archive's own identify.sh result")
_identify_member "$ARCHIVE" "${LOOT_DIR}/archive_identify" "0 (top-level archive)"

# Always propagate top-level identify.out to LOOT_DIR so downstream modules
# (crypto_archive.sh, forensics_container.sh, stego_trailing.sh) never skip.
if [[ -s "${LOOT_DIR}/archive_identify/identify.out" ]]; then
    cp -f "${LOOT_DIR}/archive_identify/identify.out" "${LOOT_DIR}/identify.out"
fi

# Depth-1 extraction
DEPTH1_DIR="${EXTRACT_BASE}/depth1"
log_info "bundle_extract.sh: extracting depth-1 into $DEPTH1_DIR"

if ! _extract "$ARCHIVE" "$DEPTH1_DIR"; then
    log_warn "bundle_extract.sh: extraction failed (possibly encrypted or unsafe) for $ARCHIVE"
    printf '[ENCRYPTED / EXTRACTION FAILED] Could not extract %s without a password\n' "$ARCHIVE" >> "$MANIFEST"
    exit 1
fi

# Enumerate depth-1 members
printf '\n=== DEPTH-1 MEMBERS ===\n' >> "$MANIFEST"

depth1_count=0
depth2_count=0

while IFS= read -r -d '' member; do
    [[ -f "$member" ]] || continue
    depth1_count=$((depth1_count + 1))

    rel="${member#"${DEPTH1_DIR}/"}"
    safe_rel="${rel//\//__}"
    member_loot="${LOOT_DIR}/members/d1_${safe_rel}"

    _identify_member "$member" "$member_loot" "1"

    # Depth-2: extract nested archives one more level
    if _is_archive "$member"; then
        log_info "bundle_extract.sh: nested archive at depth 1: $rel — extracting one more level"
        printf '\n  [NESTED ARCHIVE] %s — extracting depth-2\n' "$rel" >> "$MANIFEST"

        DEPTH2_DIR="${EXTRACT_BASE}/depth2/${safe_rel}"
        if _extract "$member" "$DEPTH2_DIR" 2>/dev/null; then
            while IFS= read -r -d '' d2member; do
                [[ -f "$d2member" ]] || continue
                depth2_count=$((depth2_count + 1))

                d2rel="${d2member#"${DEPTH2_DIR}/"}"
                d2safe="${d2rel//\//__}"
                d2_loot="${LOOT_DIR}/members/d2_${safe_rel}__${d2safe}"

                _identify_member "$d2member" "$d2_loot" "2 (nested in $rel)"

                # Depth cap: if this depth-2 member is ALSO an archive, log and stop
                if _is_archive "$d2member"; then
                    printf '\n  [DEPTH CAP] %s is an archive at depth 2 — not extracting further\n' "$d2rel" >> "$MANIFEST"
                    log_info "bundle_extract.sh: depth cap reached at $d2rel — not extracting further"
                fi
            done < <(find "$DEPTH2_DIR" -type f -print0 2>/dev/null | sort -z)
        else
            printf '  [EXTRACTION FAILED] could not extract nested archive %s\n' "$rel" >> "$MANIFEST"
        fi
    fi
done < <(find "$DEPTH1_DIR" -type f -print0 2>/dev/null | sort -z)

# ── 5. Footer ─────────────────────────────────────────────────────────────
{
    printf '\n%s\n' "$(printf '═%.0s' {1..60})"
    printf 'bundle_extract complete\n'
    printf 'depth-1 members : %d\n' "$depth1_count"
    printf 'depth-2 members : %d\n' "$depth2_count"
    printf 'loot dir        : %s\n' "$LOOT_DIR"
    printf 'manifest        : %s\n' "$MANIFEST"
    printf 'timestamp       : %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
} >> "$MANIFEST"

log_success "bundle_extract.sh: complete — $depth1_count depth-1 + $depth2_count depth-2 members identified. See $MANIFEST"
exit 0
