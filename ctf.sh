#!/usr/bin/env bash
# ctf.sh — TASK-CORE-001
#
# Single entrypoint for ctf-triage. Takes a challenge file/target and optional
# flag prefix, drives an fzf two-level picker (category → focus-area hint),
# and dispatches to the matching module via lib/runner.sh.
#
# Usage:
#   ./ctf.sh                                — fully interactive (prompts for everything)
#   ./ctf.sh <challenge>                    — auto loot dir, fzf category
#   ./ctf.sh <challenge> <loot_dir>         — explicit loot dir, fzf category
#   ./ctf.sh <challenge> <loot_dir> <pfx>   — fully specified, fzf category
#
# Contract: docs/CONTRACT.md §2
#   $1 = challenge file path OR host:port/URL
#   $2 = loot directory  (default: loot/<challenge_name>/)
#   $3 = flag format prefix  (default: derived plain prefix from first pattern in config/flag_formats.txt)
#
# Acceptance criteria (TASK-CORE-001):
#   ✔ No args → fzf category picker rather than erroring
#   ✔ Category can be overridden mid-run without restarting (loop + re-dispatch)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Precondition check ───────────────────────────────────────────────────
_require() {
    local f="$1"
    if [[ ! -f "$f" ]]; then
        printf 'ctf.sh: required file missing: %s\n' "$f" >&2
        printf '        Run the task that produces it before ctf.sh.\n' >&2
        exit 1
    fi
}
_require "${SCRIPT_DIR}/lib/logging.sh"
_require "${SCRIPT_DIR}/lib/runner.sh"

source "${SCRIPT_DIR}/lib/logging.sh"

# ── Paths ─────────────────────────────────────────────────────────────────
LOOT_BASE="${SCRIPT_DIR}/loot"
CONFIG_DIR="${SCRIPT_DIR}/config"
MODULES_DIR="${SCRIPT_DIR}/modules"
RUNNER="${SCRIPT_DIR}/lib/runner.sh"
FLAG_FORMATS_FILE="${CONFIG_DIR}/flag_formats.txt"

# ── Category table ────────────────────────────────────────────────────────
# Parallel arrays; index must stay aligned.
CAT_KEYS=(
    forensics stego crypto rev pwn machine web network osint misc
)
CAT_MODULES=(
    forensics.sh stego.sh crypto.sh rev.sh pwn.sh
    machine.sh web.sh network.sh osint.sh misc.sh
)
CAT_LABELS=(
    "Forensics            — carving, extraction, PDF/Office, disk/memory image, encrypted containers"
    "Steganography        — zsteg, stegseek, audio spectrogram, trailing data"
    "Cryptography         — encoding chain, classical ciphers, RSA, XOR, hash/JWT"
    "Reverse Engineering  — static triage, r2 disasm, dynamic trace, fuzzing"
    "Binary Exploitation  — checksec, libc fingerprint, one_gadget, angr symbex"
    "Machine Exploitation — nmap enum, searchsploit CVE, default credential check"
    "Web Exploitation     — whatweb, ffuf, nikto, .git/backup disclosure, params"
    "Network Analysis     — tshark stats, object/credential carving, zeek logs"
    "OSINT                — exiftool/GPS, whois/dig/crt.sh, username search"
    "Misc                 — encoding fallback, hidden artifacts, QR/esolang"
)

# Per-category focus-area hints shown in the sub-picker (pipe-separated).
# Format: "<slug>  — <description>" so the leading token maps directly to CTF_FOCUS.
declare -A CAT_HINTS
CAT_HINTS[forensics]="all  — run full phase|triage  — Static triage (exiftool/binwalk/entropy)|carve  — File carving (foremost/scalpel/bulk_extractor)|doc  — Document analysis (PDF/Office macros)|image  — Disk or memory image (sleuthkit/volatility3)|container  — Encrypted container ID (LUKS/BitLocker/VeraCrypt + john)"
CAT_HINTS[stego]="all  — run full phase|lsb  — Image LSB sweep (zsteg + stego_lsb.py)|steghide  — Passphrase brute-force (stegseek/steghide)|audio  — Audio spectrogram & WAV LSB (sox/stego_lsb.py)|trailing  — Trailing/appended data analysis|video  — Video stego frame/subtitle sweep (ffmpeg)"
CAT_HINTS[crypto]="all  — run full phase|decode  — Encoding auto-decode chain|classical  — Classical cipher sweep (Caesar/Vigenère/IoC)|rsa  — RSA weak-key attacks (RsaCtfTool + factordb)|xor  — XOR key-length & single-byte sweep|hash  — Hash identification + crack; JWT checks|archive  — Archive password / pseudo-encryption cracking|oracle  — Padding oracle attack (padbuster)|hashext  — Hash-length extension (hashpump/hash_extender)"
CAT_HINTS[rev]="all  — run full phase|triage  — Static triage (checksec/strings/UPX unpack)|disasm  — Headless disassembly dump (radare2)|trace  — Dynamic trace (strace/ltrace)|fuzz  — Fuzzing lead-gen (afl++/honggfuzz)|score  — Cross-category lead scoring"
CAT_HINTS[pwn]="all  — run full phase|setup  — checksec + libc fingerprint + pwninit patch|gadgets  — one_gadget enumeration|scaffold  — pwntools exploit scaffold generator|symbex  — angr symbolic execution reachability report|fmtstr  — Format-string static heuristic|score  — Cross-category lead scoring"
CAT_HINTS[machine]="all  — run full phase|scan  — Scoped service enumeration (nmap)|cve  — Version/CVE correlation (searchsploit)|creds  — Default credential check (rate-limited)|smb_nfs  — SMB/NFS share enumeration"
CAT_HINTS[web]="all  — run full phase|fingerprint  — Tech fingerprint + security headers (whatweb)|fuzz  — Scoped content discovery (ffuf)|vuln  — Known-vuln scan (nikto + wpscan)|hidden  — Source/config disclosure (.git/backup files)|params  — Manual-testing parameter report|graphql  — GraphQL introspection"
CAT_HINTS[network]="all  — run full phase|stats  — Protocol/conversation/SYN-ACK/DNS stats (tshark)|extract  — Object, credential & ICMP payload carving|zeek  — Zeek structured connection/protocol logs|usb_hid  — USB HID keystroke reconstruction"
CAT_HINTS[osint]="all  — run full phase|triage  — Metadata + GPS + reverse-image prep (exiftool)|infra  — Domain lookups (whois/dig/crt.sh)|username  — Username correlation leads (sherlock)|wayback  — Wayback Machine historical snapshots"
CAT_HINTS[misc]="all  — run full phase|kitchen  — Kitchen-sink encoding fallback sweep|hidden  — Hidden artifact checklist (.git/.svn/backups)|esoteric  — Esoteric format (QR decode + esolang heuristic)"

# ── Helper: find array index of a key ────────────────────────────────────
_index_of() {
    local key="$1" i
    for i in "${!CAT_KEYS[@]}"; do
        [[ "${CAT_KEYS[$i]}" == "$key" ]] && { printf '%s' "$i"; return 0; }
    done
    printf '%s' "-1"
}

# ── Helper: derive sanitised challenge name ───────────────────────────────
_derive_name() {
    local input="$1"
    if [[ "$input" =~ ^https?:// ]]; then
        # URL → strip scheme, replace non-alnum with _
        printf '%s' "$input" | sed 's|https\?://||' | tr -cs 'A-Za-z0-9_-' '_' | sed 's/_*$//'
    elif [[ "$input" =~ ^[A-Za-z0-9._-]+:[0-9]+$ ]]; then
        # host:port → replace colon
        printf '%s' "${input//:/_}"
    else
        # file path → basename without extension, sanitise
        basename "$input" | sed 's/\.[^.]*$//' | tr -cs 'A-Za-z0-9_-' '_' | sed 's/_*$//'
    fi
}

# ── Helper: read default flag prefix from config ──────────────────────────
# Extracts a literal prefix from the first flag-format regex in
# config/flag_formats.txt, by taking everything up to (and not
# including) the first UNESCAPED regex metacharacter, unescaping
# any escaped literal characters along the way. E.g. the shipped
# line `hack4gov\{[A-Za-z0-9_\-]{4,}\}` yields `hack4gov{`.
_strip_to_literal_prefix() {
    local line="$1"
    local out=""
    local i=0
    local len=${#line}
    local c
    while (( i < len )); do
        c="${line:$i:1}"
        if [[ "$c" == "\\" && $((i + 1)) -lt "$len" ]]; then
            out+="${line:$((i + 1)):1}"
            i=$((i + 2))
            continue
        fi
        if [[ "$c" =~ [][\(\)\{\}.*+?^\$\|] ]]; then
            break
        fi
        out+="$c"
        i=$((i + 1))
    done
    printf '%s' "$out"
}

_default_flag_prefix() {
    local first_line prefix
    if [[ -f "$FLAG_FORMATS_FILE" ]]; then
        first_line=$(grep -v '^\s*#' "$FLAG_FORMATS_FILE" | grep -v '^\s*$' | head -n1 2>/dev/null)
        if [[ -n "$first_line" ]]; then
            prefix=$(_strip_to_literal_prefix "$first_line")
            if [[ -n "$prefix" ]]; then
                printf '%s' "$prefix"
                return
            fi
        fi
    fi
    printf 'flag{'
}

# ── fzf: pick a category ─────────────────────────────────────────────────
_pick_category() {
    local i lines=""
    for i in "${!CAT_KEYS[@]}"; do
        lines+="$(printf '%-9s  %s' "${CAT_KEYS[$i]}" "${CAT_LABELS[$i]}")"$'\n'
    done
    lines+="$(printf '%-9s  %s' "quit" "── Done with this challenge")"$'\n'

    local sel
    sel=$(printf '%s' "$lines" \
        | fzf \
            --prompt="Category › " \
            --header="$(printf 'Challenge: %-30s  Loot: %s' "${CHALLENGE_NAME}" "${LOOT_DIR}")" \
            --height=65% \
            --border=rounded \
            --no-sort \
            --ansi \
        2>/dev/null) || return $?

    # Return the key (first whitespace-delimited token)
    awk '{print $1}' <<< "$sel"
}

# ── fzf: pick a focus-area hint for the chosen category ──────────────────
_pick_hint() {
    local cat_key="$1"
    local raw="${CAT_HINTS[$cat_key]:-}"
    [[ -z "$raw" ]] && { printf 'all'; return 0; }

    local sel
    sel=$(printf '%s\n' "${raw//|/$'\n'}" \
        | fzf \
            --prompt="Focus area › " \
            --header="$(printf '[%s] Focus filter — selects sub-module(s) to dispatch' "${cat_key}")" \
            --height=45% \
            --border=rounded \
            --no-sort \
        2>/dev/null) || { printf 'all'; return 0; }

    local slug
    slug=$(awk '{print $1}' <<< "$sel")
    printf '%s' "${slug:-all}"
}

# ── Manifest helpers ──────────────────────────────────────────────────────
_manifest_header() {
    cat >> "${LOOT_DIR}/manifest.txt" <<MHDR
ctf-triage manifest
===================
challenge   : ${CHALLENGE}
loot_dir    : ${LOOT_DIR}
flag_prefix : ${FLAG_PREFIX}
started     : $(date -u '+%Y-%m-%dT%H:%M:%SZ')
host        : $(uname -n)
pid         : $$

MHDR
}

_manifest_record() {
    local cat="$1" hint="$2" module="$3" exit_code="$4"
    cat >> "${LOOT_DIR}/manifest.txt" <<MREC

[dispatch] $(date -u '+%Y-%m-%dT%H:%M:%SZ')
  category  : ${cat}
  hint      : ${hint}
  module    : ${module}
  exit_code : ${exit_code}
MREC
}

# ── Argument parsing ──────────────────────────────────────────────────────
CLI_CATEGORIES=()
CLI_HINT="all"
NO_FLAGHUNT=0
POSITIONAL=()

_usage() {
    cat <<'USAGE'
Usage: ctf.sh [options] [challenge] [loot_dir] [flag_prefix]

Options:
  -c, --category <list>   Headless dispatch (comma-separated or repeatable, e.g. stego,forensics)
      --hint <slug>       Focus-area sub-module filter (default: all)
      --force             Bypass .done/ sentinels and re-run sub-tools (sets RUNNER_FORCE=1)
      --no-flaghunt       Disable flaghunt.sh watcher/pass
  -h, --help              Show this help
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -c|--category)
            IFS=',' read -ra _cats <<< "${2:?--category requires a value}"
            CLI_CATEGORIES+=("${_cats[@]}")
            shift 2
            ;;
        --hint)
            CLI_HINT="${2:?--hint requires a value}"
            shift 2
            ;;
        --force)
            export RUNNER_FORCE=1
            shift
            ;;
        --no-flaghunt)
            NO_FLAGHUNT=1
            shift
            ;;
        -h|--help)
            _usage
            exit 0
            ;;
        --)
            shift
            POSITIONAL+=("$@")
            break
            ;;
        -*)
            printf 'ctf.sh: unknown option: %s\n' "$1" >&2
            _usage >&2
            exit 1
            ;;
        *)
            POSITIONAL+=("$1")
            shift
            ;;
    esac
done

CHALLENGE="${POSITIONAL[0]:-}"
LOOT_DIR="${POSITIONAL[1]:-}"
FLAG_PREFIX="${POSITIONAL[2]:-}"

# Prompt for challenge if not given (no-args case → acceptance criterion ✔)
if [[ -z "$CHALLENGE" ]]; then
    if [[ -t 0 ]]; then
        printf '\n'
        printf '  ctf-triage — no challenge specified.\n'
        printf '\n'
        read -rp "  Challenge file or host:port/URL › " CHALLENGE
        printf '\n'
    else
        log_error "No challenge given and stdin is not a terminal."
        printf 'Usage: %s [challenge] [loot_dir] [flag_prefix]\n' "$0" >&2
        exit 1
    fi
fi

CHALLENGE_NAME=$(_derive_name "$CHALLENGE")

[[ -z "$LOOT_DIR"     ]] && LOOT_DIR="${LOOT_BASE}/${CHALLENGE_NAME}"
[[ -z "$FLAG_PREFIX"  ]] && FLAG_PREFIX=$(_default_flag_prefix)

# ── Setup ─────────────────────────────────────────────────────────────────
mkdir -p "$LOOT_DIR"
log_session_start "$LOOT_DIR"

log_info "Challenge   : ${CHALLENGE}"
log_info "Loot dir    : ${LOOT_DIR}"
log_info "Flag prefix : ${FLAG_PREFIX}"

_manifest_header

# ── Bundle pre-processing — TASK-CORE-009 ────────────────────────────────
# If the input is an archive, extract it and run identify.sh on every member.
# Non-archives exit 2 immediately, leaving the path below completely untouched.
BUNDLE_EXTRACT="${SCRIPT_DIR}/lib/bundle_extract.sh"
bundle_exit=2
if [[ -x "$BUNDLE_EXTRACT" && -f "$CHALLENGE" ]]; then
    bundle_exit=0
    bash "$BUNDLE_EXTRACT" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" || bundle_exit=$?
fi

case $bundle_exit in
    0)
        log_info "bundle_extract.sh: archive processed — see ${LOOT_DIR}/bundle_manifest.out"
        printf '\nbundle_extract_exit : 0 (archive processed)\n' >> "${LOOT_DIR}/manifest.txt"
        ;;
    2)
        # Not an archive — fall through to the normal single-file identify pass below
        ;;
    *)
        log_warn "bundle_extract.sh exited ${bundle_exit} — extraction may be incomplete"
        printf '\nbundle_extract_exit : %d\n' "$bundle_exit" >> "${LOOT_DIR}/manifest.txt"
        ;;
esac

# ── Identify pass — always first, always (CONTRACT.md: ctf.sh §Outputs) ──
# Skipped if bundle_extract.sh already handled it (exit 0 = was an archive).
IDENTIFY_MODULE="${MODULES_DIR}/identify.sh"
if [[ ! -x "$IDENTIFY_MODULE" ]]; then
    log_error "identify.sh not found or not executable: ${IDENTIFY_MODULE}"
    log_error "Run TASK-CORE-002 first."
    exit 1
fi

id_exit=2
if [[ "$bundle_exit" -ne 0 && ! -s "${LOOT_DIR}/identify.out" ]]; then
    # Plain file, network target, or bundle_extract didn't produce identify.out
    log_info "Running identify.sh (always-first pass)…"
    id_exit=0
    bash "$RUNNER" "$IDENTIFY_MODULE" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" \
        || id_exit=$?
elif [[ -s "${LOOT_DIR}/identify.out" ]]; then
    id_exit=0
fi

case $id_exit in
    0)
        if [[ "$bundle_exit" -eq 0 ]]; then
            log_info "identify.sh populated via bundle_extract.sh (see ${LOOT_DIR}/bundle_manifest.out)."
        else
            log_info "identify.sh completed."
        fi
        ;;
    2) log_warn "identify.sh skipped — network target or unsupported input type." ;;
    *) log_warn "identify.sh exited ${id_exit} — see ${LOOT_DIR}/identify.out" ;;
esac
printf '\nidentify_exit : %d\n' "$id_exit" >> "${LOOT_DIR}/manifest.txt"

# ── Background flag watcher — TASK-CORE-005 ──────────────────────────────
# Interactive mode: background watcher monitors loot in real-time; cleaned up
# (including child processes) on exit.
# Headless (--category) mode: synchronous --once flush runs after modules finish
# so short runs never exit before the 2s poll interval.
FLAGHUNT_SCRIPT="${SCRIPT_DIR}/lib/flaghunt.sh"
FLAGHUNT_ROOT="${CTF_FLAGHUNT_ROOT:-$SCRIPT_DIR}"
FLAGHUNT_PID=""
_stop_flaghunt() {
    if [[ -n "${FLAGHUNT_PID:-}" ]]; then
        pkill -TERM -P "$FLAGHUNT_PID" 2>/dev/null || true
        kill -TERM "$FLAGHUNT_PID" 2>/dev/null || true
        wait "$FLAGHUNT_PID" 2>/dev/null || true
        FLAGHUNT_PID=""
    fi
}
trap _stop_flaghunt EXIT INT TERM

if [[ "$NO_FLAGHUNT" -eq 0 && ${#CLI_CATEGORIES[@]} -eq 0 ]]; then
    if [[ -x "$FLAGHUNT_SCRIPT" ]]; then
        bash "$FLAGHUNT_SCRIPT" --loot "$LOOT_DIR" --root "$FLAGHUNT_ROOT" --flag-prefix "$FLAG_PREFIX" --existing &
        FLAGHUNT_PID=$!
        log_info "flaghunt.sh started in background (pid=${FLAGHUNT_PID})"
    else
        log_warn "flaghunt.sh not found or not executable — background flag watcher disabled"
    fi
fi

# ── Shared category dispatch helper ──────────────────────────────────────
_dispatch_category() {
    local cat_key="$1"
    local hint="${2:-all}"

    local idx
    idx=$(_index_of "$cat_key")
    if [[ "$idx" == "-1" ]]; then
        log_warn "Unknown category key '${cat_key}' — skipping."
        return 1
    fi

    local module_file="${CAT_MODULES[$idx]}"
    local module_path="${MODULES_DIR}/${module_file}"

    if [[ ! -x "$module_path" ]]; then
        log_error "Module not found/executable: ${module_path}"
        log_error "Run the corresponding task to implement it."
        return 1
    fi

    log_info "Dispatching [${cat_key}] → ${module_file}  focus: ${hint}"

    local mod_exit=0
    CTF_FOCUS="$hint" bash "$RUNNER" "$module_path" "$CHALLENGE" "$LOOT_DIR" "$FLAG_PREFIX" \
        || mod_exit=$?

    case $mod_exit in
        0) log_success "[${cat_key}] completed (exit 0)." ;;
        2) log_warn    "[${cat_key}] skipped — not applicable to this input (exit 2)." ;;
        *) log_warn    "[${cat_key}] exited ${mod_exit} — check ${LOOT_DIR}/ for details." ;;
    esac

    _manifest_record "$cat_key" "$hint" "$module_path" "$mod_exit"
    return "$mod_exit"
}

# ── Category dispatch: headless (--category) OR interactive fzf loop ─────
HEADLESS_EXIT=0
if [[ ${#CLI_CATEGORIES[@]} -gt 0 ]]; then
    log_info "Headless dispatch for categories: ${CLI_CATEGORIES[*]} (focus=${CLI_HINT})"
    for cat_key in "${CLI_CATEGORIES[@]}"; do
        [[ -z "$cat_key" ]] && continue
        c_ec=0
        _dispatch_category "$cat_key" "$CLI_HINT" || c_ec=$?
        if [[ "$c_ec" -eq 1 ]]; then
            HEADLESS_EXIT=1
        fi
    done

    if [[ "$NO_FLAGHUNT" -eq 0 && -x "$FLAGHUNT_SCRIPT" ]]; then
        log_info "Running synchronous flaghunt.sh --once pass…"
        bash "$FLAGHUNT_SCRIPT" --loot "$LOOT_DIR" --root "$FLAGHUNT_ROOT" --flag-prefix "$FLAG_PREFIX" --once || true
    fi
else
    # Acceptance criterion: "category can be overridden mid-run without restarting"
    # Implemented as: after each dispatch the picker reappears automatically.
    # User exits by picking "quit" or pressing Escape/Ctrl-C.
    log_info "Entering category picker loop…"

    while true; do
        # Pick category (fzf; returns 130 on Escape/Ctrl-C)
        cat_key=""
        cat_key=$(_pick_category) || {
            fzf_rc=$?
            if [[ $fzf_rc -eq 130 ]]; then
                log_info "Category picker dismissed (Escape / Ctrl-C) — exiting loop."
                break
            fi
            log_warn "fzf exited with code ${fzf_rc} — retrying picker."
            continue
        }

        [[ "$cat_key" == "quit" ]] && { log_info "Quit selected."; break; }
        [[ -z "$cat_key"        ]] && continue

        # Sub-pick focus area hint
        hint=$(_pick_hint "$cat_key")
        _dispatch_category "$cat_key" "$hint" || true

        # Loop continues → picker reappears automatically (override mid-run criterion ✔)
    done
fi

# ── Finalise ──────────────────────────────────────────────────────────────
printf '\nfinished : %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
    >> "${LOOT_DIR}/manifest.txt"

log_info "Session complete."
log_info "Loot directory : ${LOOT_DIR}"
log_info "Manifest       : ${LOOT_DIR}/manifest.txt"
log_info "Session log    : ${LOOT_DIR}/session.log"
exit "$HEADLESS_EXIT"
