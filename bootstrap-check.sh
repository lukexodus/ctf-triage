#!/usr/bin/env bash
# bootstrap-check.sh — TASK-SETUP-001
#
# Queries the live system for every CLI tool named across Phases 1–11 of
# MASTER-TASKLIST.md and reports present/missing/version/package-manager.
#
# Usage:
#   ./bootstrap-check.sh [--install] [--report <path>]
#
# Options:
#   --install       Opt-in: install any missing tool via its package manager
#                   (pacman -S, gem install, or pip install --break-system-packages).
#                   Does NOT install anything silently without this flag.
#   --report <path> Write the report to <path> instead of ./bootstrap-report.txt.
#
# Exit codes:
#   0  All Must-have tools present (or installed via --install).
#   1  One or more Must-have tools are still missing after the check.

set -euo pipefail

# Auto-activate local .venv, user Ruby gem bins, and Kali tool paths
_PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -d "${_PROJECT_ROOT}/.venv/bin" && ":$PATH:" != *":${_PROJECT_ROOT}/.venv/bin:"* ]]; then
    export PATH="${_PROJECT_ROOT}/.venv/bin:$PATH"
    export VIRTUAL_ENV="${_PROJECT_ROOT}/.venv"
fi
if [[ -n "${HOME:-}" ]]; then
    for _gem_bin in "${HOME}/.local/share/gem/ruby"/*/bin "${HOME}/.gem/ruby"/*/bin; do
        if [[ -d "$_gem_bin" && ":$PATH:" != *":${_gem_bin}:"* ]]; then
            export PATH="${PATH}:${_gem_bin}"
        fi
    done
    unset _gem_bin
    if [[ -d "${HOME}/.local/bin" && ":$PATH:" != *":${HOME}/.local/bin:"* ]]; then
        export PATH="${PATH}:${HOME}/.local/bin"
    fi
fi
if [[ ":$PATH:" == *":/usr/bin:"* ]]; then
    if [[ -d /usr/sbin && ! -L /usr/sbin && ":$PATH:" != *":/usr/sbin:"* ]]; then
        export PATH="${PATH}:/usr/sbin"
    fi
    if [[ -d /usr/share/john && ":$PATH:" != *":/usr/share/john:"* ]]; then
        export PATH="${PATH}:/usr/share/john"
    fi
fi

# ─── Argument parsing ────────────────────────────────────────────────────────

INSTALL=false
REPORT_FILE="bootstrap-report.txt"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --install)   INSTALL=true; shift ;;
        --report)    REPORT_FILE="$2"; shift 2 ;;
        -h|--help)
            grep '^#' "$0" | head -n 22 | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

# ─── Colour / formatting helpers ─────────────────────────────────────────────

RED=$'\e[1;31m'
YEL=$'\e[1;33m'
GRN=$'\e[1;32m'
CYN=$'\e[1;36m'
DIM=$'\e[2m'
RST=$'\e[0m'

tty_out() { [[ -t 1 ]]; }

col() {
    local code="$1"; shift
    if tty_out; then printf '%s%s%s' "$code" "$*" "$RST"
    else printf '%s' "$*"
    fi
}

# ─── Tool manifest ───────────────────────────────────────────────────────────
#
# Format: "tier|check-type|tool-cmd|package-name|package-manager"
#   tier:         M=Must-have  S=Should-have  X=Stretch
#   check-type:   bin=which    gem=gem list   pip=pip show   python=python -c import
#   tool-cmd:     the binary name (or module name for pip/python checks)
#   package-name: the name used with the package manager for installation
#   package-manager: pacman  gem  pip  system

declare -a MANIFEST=(
    "# Core / universal"
    "M|bin|file|file|pacman"
    "M|bin|fzf|fzf|pacman"
    "M|bin|curl|curl|pacman"
    "M|bin|jq|jq|pacman"
    "M|bin|python3|python|pacman"
    "M|bin|notify-send|libnotify|pacman"
    "M|bin|timeout|coreutils|pacman"
    "M|bin|tar|tar|pacman"
    "S|bin|git|git|pacman"
    "S|bin|nc|openbsd-netcat|pacman"
    "S|bin|capinfos|wireshark-cli|pacman"

    "# Phase 2: Forensics"
    "M|bin|exiftool|perl-image-exiftool|pacman"
    "M|bin|binwalk|binwalk|pacman"
    "S|bin|foremost|foremost|pacman"
    "S|bin|scalpel|scalpel|pacman"
    "S|bin|bulk_extractor|bulk_extractor|pacman"
    "S|bin|pdfid|python-pdfid|pacman"
    "X|bin|pdfid.py|python-pdfid|pacman"
    "S|bin|pdf-parser|python-pdftools|pacman"
    "X|bin|pdf-parser.py|python-pdftools|pacman"
    "S|bin|pdftotext|poppler|pacman"
    "S|bin|pdfimages|poppler|pacman"
    "S|bin|peepdf|peepdf|pacman"
    "S|bin|olevba|python-oletools|pacman"
    "S|bin|oleid|python-oletools|pacman"
    "S|bin|mmls|sleuthkit|pacman"
    "S|bin|fls|sleuthkit|pacman"
    "S|bin|vol|volatility3|pacman"
    "X|bin|vol3|volatility3|pacman"
    "X|bin|luks2john|john|pacman"
    "X|bin|bitlocker2john|john|pacman"
    "X|bin|truecrypt_volume2john|john|pacman"
    "X|bin|veracrypt2john|john|pacman"

    "# Phase 3: Steganography"
    "M|gem|zsteg|zsteg|gem"
    "S|bin|stegseek|stegseek|pacman"
    "S|bin|steghide|steghide|pacman"
    "S|bin|sox|sox|pacman"
    "S|bin|ffmpeg|ffmpeg|pacman"
    "M|pip|Pillow|Pillow|pip"

    "# Phase 4: Cryptography"
    "S|bin|RsaCtfTool|rsactftool|pacman"
    "S|bin|rsactftool|rsactftool|pacman"
    "S|bin|xortool|xortool|pacman"
    "S|bin|hash-identifier|hash-identifier|pacman"
    "S|bin|hashid|hashid|pacman"
    "S|bin|hashcat|hashcat|pacman"
    "S|bin|john|john|pacman"
    "S|bin|zip2john|john|pacman"
    "S|bin|rar2john|john|pacman"
    "S|bin|7z2john|john|pacman"
    "X|bin|7z2john.pl|john|pacman"
    "S|bin|fcrackzip|fcrackzip|pacman"
    "X|bin|hashpump|hashpump|pacman"
    "X|bin|hash_extender|hash-extender|pacman"
    "X|bin|padbuster|padbuster|pacman"

    "# Phase 5: Reverse Engineering"
    "M|bin|checksec|checksec|pacman"
    "M|bin|strings|binutils|pacman"
    "M|bin|upx|upx|pacman"
    "S|bin|r2|radare2|pacman"
    "S|bin|strace|strace|pacman"
    "S|bin|ltrace|ltrace|pacman"
    "S|bin|ldd|glibc|pacman"
    "S|bin|nm|binutils|pacman"
    "S|bin|objdump|binutils|pacman"
    "S|bin|readelf|binutils|pacman"
    "S|bin|afl-fuzz|afl++|pacman"
    "X|bin|afl-qemu-trace|afl++|pacman"
    "S|bin|honggfuzz|honggfuzz|pacman"

    "# Phase 6: Binary Exploitation"
    "S|gem|one_gadget|one_gadget|gem"
    "S|bin|pwninit|pwninit|pacman"
    "S|bin|patchelf|patchelf|pacman"
    "S|pip|pwntools|pwntools|pip"
    "S|pip|angr|angr|pip"

    "# Phase 7: Machine Exploitation"
    "S|bin|nmap|nmap|pacman"
    "S|bin|searchsploit|exploitdb|pacman"
    "X|bin|enum4linux-ng|enum4linux-ng|pacman"
    "X|bin|enum4linux|enum4linux|pacman"
    "X|bin|smbclient|smbclient|pacman"
    "X|bin|showmount|nfs-utils|pacman"
    "X|bin|sshpass|sshpass|pacman"
    "X|bin|mysql|mariadb-clients|pacman"
    "X|bin|psql|postgresql-libs|pacman"

    "# Phase 8: Web Exploitation"
    "M|bin|whatweb|whatweb|pacman"
    "M|bin|ffuf|ffuf|pacman"
    "S|bin|nikto|nikto|pacman"
    "S|bin|wpscan|wpscan|pacman"
    "S|bin|git-dumper|git-dumper|pacman"

    "# Phase 9: Network Traffic Analysis"
    "M|bin|tshark|wireshark-cli|pacman"
    "X|bin|zeek|zeek|pacman"

    "# Phase 10: OSINT"
    "S|bin|whois|whois|pacman"
    "S|bin|dig|bind|pacman"
    "X|bin|sherlock|sherlock|pacman"

    "# Phase 11: Misc"
    "X|bin|zbarimg|zbar|pacman"

    "# Core dependencies (used by lib/)"
    "M|bin|parallel|parallel|pacman"
    "M|bin|rg|ripgrep|pacman"
    "M|bin|unzip|unzip|pacman"
    "S|bin|7z|p7zip|pacman"
    "S|bin|unrar|unrar|pacman"
)

# ─── State tracking ──────────────────────────────────────────────────────────

declare -A SEEN_KEYS
MISSING_MUST=0
APT_UPDATED=0

SYS_PM="unknown"
if command -v pacman &>/dev/null; then
    SYS_PM="pacman"
elif command -v apt-get &>/dev/null; then
    SYS_PM="apt"
fi

declare -A APT_PKG_MAP=(
    ["wireshark-cli"]="tshark"
    ["perl-image-exiftool"]="libimage-exiftool-perl"
    ["libnotify"]="libnotify-bin"
    ["openbsd-netcat"]="netcat-openbsd"
    ["python"]="python3"
    ["python-pdfid"]="pdfid"
    ["python-pdftools"]="pdf-parser"
    ["poppler"]="poppler-utils"
    ["python-oletools"]="python3-oletools"
    ["glibc"]="libc-bin"
    ["nfs-utils"]="nfs-common"
    ["mariadb-clients"]="default-mysql-client"
    ["postgresql-libs"]="postgresql-client"
    ["bind"]="dnsutils"
    ["zbar"]="zbar-tools"
    ["p7zip"]="p7zip-full"
    ["upx"]="upx-ucl"
    ["xortool"]="pip:xortool"
    ["git-dumper"]="pip:git-dumper"
    ["peepdf"]="pip:peepdf"
    ["stegseek"]="manual:https://github.com/RickdeJager/stegseek/releases"
    ["pwninit"]="manual:https://github.com/io12/pwninit/releases"
    ["rsactftool"]="manual:https://github.com/RsaCtfTool/RsaCtfTool"
    ["hashpump"]="manual:https://github.com/bwall/HashPump"
    ["hash-extender"]="manual:https://github.com/iagox86/hash_extender"
)

_resolve_pkg() {
    local pm="$1" pkg="$2"
    if [[ "$pm" == "pacman" && "$SYS_PM" == "apt" ]]; then
        local mapped="${APT_PKG_MAP[$pkg]:-$pkg}"
        case "$mapped" in
            pip:*)    printf 'pip|%s' "${mapped#pip:}" ;;
            manual:*) printf 'manual|%s' "${mapped#manual:}" ;;
            *)        printf 'apt|%s' "$mapped" ;;
        esac
    else
        printf '%s|%s' "$pm" "$pkg"
    fi
}

# ─── Version-probe helpers ───────────────────────────────────────────────────

_version_for_bin() {
    local cmd="$1" v=""
    # Redirect stdin from /dev/null and cap at 5 s — tools like hash-identifier
    # block indefinitely waiting for stdin if called without a flag they recognise.
    # Probe -V before -version to avoid getopt short-flag expansion (e.g., sshpass -version parses -e -> SIGSEGV).
    for flag in --version -V -version --Version; do
        v=$( timeout 5 "$cmd" $flag </dev/null 2>&1 | head -n1 ) && break || v=""
    done
    printf '%s' "$v" | sed 's/\x1b\[[0-9;]*m//g' | tr -s ' ' | cut -c1-80
}

_version_for_gem() {
    local gem_name="$1"
    gem list --local "$gem_name" 2>/dev/null \
        | grep "^${gem_name} " | head -n1 \
        | sed 's/.*(\(.*\))/\1/'
}

_version_for_pip() {
    local pkg="$1"
    pip show "$pkg" 2>/dev/null | awk '/^Version:/{print $2}'
}

_version_for_python_import() {
    local module="$1"
    # angr and similar heavy libraries can take 60-120 s to cold-import;
    # cap at 30 s so the script never hangs indefinitely.
    timeout 30 python3 - <<EOF 2>/dev/null
try:
    import importlib.metadata as _m
    pkg_map = {"PIL": "Pillow"}
    pkg = pkg_map.get("$module", "$module")
    print(_m.version(pkg))
except Exception:
    try:
        import $module
        v = getattr($module, '__version__', getattr($module, 'version', 'installed'))
        print(v)
    except Exception:
        import sys; sys.exit(1)
EOF
    local rc=$?
    # timeout exits 124 on expiry — treat as "present but slow" rather than missing
    if [[ $rc -eq 124 ]]; then
        printf '(import timeout — likely present but very slow to load)'
    fi
}

# ─── Check a single entry ────────────────────────────────────────────────────

check_entry() {
    local tier="$1" ctype="$2" tool="$3" pkg="$4" pm="$5"
    local key="${ctype}:${tool}"

    [[ -n "${SEEN_KEYS[$key]+x}" ]] && return
    SEEN_KEYS[$key]=1

    local version="" present=false broken=false

    case "$ctype" in
        bin)
            if command -v "$tool" &>/dev/null; then
                if [[ "$tool" == "rsactftool" || "$tool" == "RsaCtfTool" ]]; then
                    if timeout 5 "$tool" --help </dev/null &>/dev/null; then
                        present=true
                        version=$( _version_for_bin "$tool" )
                    else
                        broken=true
                        version="BROKEN (host wrapper)"
                    fi
                else
                    present=true
                    version=$( _version_for_bin "$tool" )
                fi
            fi
            ;;
        gem)
            if command -v "$tool" &>/dev/null || gem list --local "$tool" 2>/dev/null | grep -q "^${tool} "; then
                present=true
                version=$( _version_for_gem "$tool" )
                [[ -z "$version" ]] && version="installed"
            fi
            ;;
        pip)
            if pip show "$tool" &>/dev/null 2>&1; then
                present=true
                version=$( _version_for_pip "$tool" )
            else
                local py_mod="$tool"
                case "$tool" in
                    Pillow)   py_mod="PIL" ;;
                    pwntools) py_mod="pwn" ;;
                esac
                version=$( _version_for_python_import "$py_mod" 2>/dev/null ) || true
                [[ -n "$version" ]] && present=true
            fi
            ;;
        python)
            version=$( _version_for_python_import "$tool" 2>/dev/null ) || true
            [[ -n "$version" ]] && present=true
            ;;
    esac

    local eff_pm eff_pkg
    IFS='|' read -r eff_pm eff_pkg <<< "$(_resolve_pkg "$pm" "$pkg")"

    # ── Auto-install (opt-in) ───────────────────────────────────────────
    if ! $present && $INSTALL; then
        if [[ "$eff_pm" == "manual" ]]; then
            printf '  %s %s (manual install: %s)\n' "$(col "$YEL" "SKIP")" "$tool" "$eff_pkg" >&2
        else
            printf '  %s %s via %s …\n' "$(col "$CYN" "INSTALLING")" "$tool" "$eff_pm" >&2
            case "$eff_pm" in
                pacman) sudo pacman -S --noconfirm "$eff_pkg" &>/dev/null && present=true ;;
                apt)
                    if [[ "$APT_UPDATED" -eq 0 ]]; then
                        sudo apt-get update -qq &>/dev/null || true
                        APT_UPDATED=1
                    fi
                    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "$eff_pkg" &>/dev/null && present=true
                    ;;
                gem)
                    if gem install --user-install "$eff_pkg" &>/dev/null || sudo gem install "$eff_pkg" &>/dev/null; then
                        present=true
                    fi
                    ;;
                pip)
                    if [[ -n "${VIRTUAL_ENV:-}" && -x "${VIRTUAL_ENV}/bin/pip" ]]; then
                        "${VIRTUAL_ENV}/bin/pip" install "$eff_pkg" &>/dev/null && present=true
                    else
                        python3 -m pip install --break-system-packages "$eff_pkg" &>/dev/null && present=true
                    fi
                    ;;
            esac
            if $present; then
                case "$ctype" in
                    bin)    version=$( _version_for_bin "$tool" ) ;;
                    gem)    version=$( _version_for_gem "$tool" ) ;;
                    pip)    version=$( _version_for_pip "$tool" ) ;;
                    python) version=$( _version_for_python_import "$tool" ) ;;
                esac
            fi
        fi
    fi

    # ── Tier label ──────────────────────────────────────────────────────
    local tier_label
    case "$tier" in M) tier_label="Must-have   ";;
                    S) tier_label="Should-have ";;
                    X) tier_label="Stretch     ";; esac

    # ── Build plain report line ─────────────────────────────────────────
    local plain_line status
    if $present; then
        status="PRESENT"
        plain_line="[OK]  ${tier_label} | PRESENT | ${tool} | ${version:-(version unknown)} | ${eff_pm}:${eff_pkg}"
    elif $broken; then
        status="BROKEN"
        plain_line="[!!]  ${tier_label} | BROKEN  | ${tool} | ${version} | ${eff_pm}:${eff_pkg}"
        [[ "$tier" == "M" ]] && (( MISSING_MUST++ )) || true
    else
        status="MISSING"
        plain_line="[!!]  ${tier_label} | MISSING | ${tool} | - | ${eff_pm}:${eff_pkg}"
        [[ "$tier" == "M" ]] && (( MISSING_MUST++ )) || true
    fi
    printf '%s\n' "$plain_line" >> "$REPORT_FILE"

    # ── Coloured terminal output ─────────────────────────────────────────
    if tty_out; then
        local tag_col icon
        if $present; then
            tag_col="$GRN"; icon="✔"
        else
            case "$tier" in
                M) tag_col="$RED"; icon="✘" ;;
                S) tag_col="$YEL"; icon="!" ;;
                X) tag_col="$DIM"; icon="-" ;;
            esac
        fi
        printf '  %s %-14s %-9s %-22s %s\n' \
            "$(col "$tag_col" "$icon")" \
            "$(col "$DIM" "${tier_label%  }")" \
            "$(col "$tag_col" "$status")" \
            "$(col "$CYN" "$tool")" \
            "$(col "$DIM" "${version:--}")"
    fi
}

# ─── Main ────────────────────────────────────────────────────────────────────

main() {
    local ts; ts=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

    # ── Write report header ─────────────────────────────────────────────
    cat > "$REPORT_FILE" <<HEADER
bootstrap-report.txt — TASK-SETUP-001
Generated : ${ts}
Host      : $(uname -n)
OS        : $(uname -sr)
Pkg Mgr   : $(if [[ "$SYS_PM" == "pacman" ]]; then pacman --version 2>&1 | head -n1; elif [[ "$SYS_PM" == "apt" ]]; then apt-get --version 2>&1 | head -n1; else echo "not found"; fi)
Ruby/gem  : $(command -v gem   &>/dev/null && gem --version || echo "not found")
pip       : $(command -v pip   &>/dev/null && pip --version  || echo "not found")
────────────────────────────────────────────────────────────────────────────────
Legend : [OK]  = present/installed    [!!] = missing
Tier   : Must-have / Should-have / Stretch
Install: re-run with --install to auto-install missing tools
────────────────────────────────────────────────────────────────────────────────
HEADER

    if tty_out; then
        printf '\n%s\n' "$(col "$CYN" "╔══ bootstrap-check.sh — TASK-SETUP-001 ══╗")"
        printf '%s\n\n' "$(col "$DIM" "   ${ts}  |  $(uname -n)  |  $(uname -sr)")"
    fi

    # ── Run all checks ──────────────────────────────────────────────────
    local prev_section=""
    for entry in "${MANIFEST[@]}"; do
        # Comment-lines = section separators
        if [[ "$entry" == \#* ]]; then
            local sec="${entry#\# }"
            if [[ "$sec" != "$prev_section" ]]; then
                prev_section="$sec"
                tty_out && printf '\n  %s\n' "$(col "$DIM" "── ${sec} ──")"
                printf '\n── %s ──\n' "$sec" >> "$REPORT_FILE"
            fi
            continue
        fi

        IFS='|' read -r tier ctype tool pkg pm <<< "$entry"
        check_entry "$tier" "$ctype" "$tool" "$pkg" "$pm"
    done

    # ── Append results to report file ───────────────────────────────────
    {
        printf '\n'
        printf '\n────────────────────────────────────────────────────────────────────────────────\n'
        printf 'Must-have tools missing: %d\n' "$MISSING_MUST"
        # Explicit angr / Pillow packaging note (CONTRACT.md §8)
        printf '\n[Note] python-pillow packaging verdict: '
        if python3 -c "import PIL" &>/dev/null 2>&1; then
            printf 'importable (pacman or pip installed)\n'
        else
            printf 'NOT available — needs pip install or pacman python-pillow\n'
        fi
        printf '[Note] angr packaging verdict: '
        if python3 -c "import angr" &>/dev/null 2>&1; then
            printf 'importable (pip installed)\n'
        else
            printf 'NOT available — needs pip install angr (likely NOT in pacman — see CONTRACT.md §8)\n'
        fi
    } >> "$REPORT_FILE"

    # ── Terminal summary ─────────────────────────────────────────────────
    printf '\n'
    if [[ $MISSING_MUST -eq 0 ]]; then
        tty_out && printf '  %s\n' "$(col "$GRN" "✔  All Must-have tools are present.")"
        printf 'Summary: All Must-have tools present.\n' >> "$REPORT_FILE"
    else
        tty_out && printf '  %s  %d Must-have tool(s) missing.\n' \
            "$(col "$RED" "✘  ERROR:")" "$MISSING_MUST"
        printf 'Summary: %d Must-have tool(s) MISSING — re-run with --install to auto-install.\n' \
            "$MISSING_MUST" >> "$REPORT_FILE"
    fi
    printf '\nReport written to: %s\n' "$REPORT_FILE"

    [[ $MISSING_MUST -gt 0 ]] && exit 1 || exit 0
}

main "$@"
