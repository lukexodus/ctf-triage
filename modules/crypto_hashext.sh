#!/usr/bin/env bash
# modules/crypto_hashext.sh — TASK-CRYPTO-008
#
# Hash-length-extension attack triage.
# Detects challenge files containing hash + data patterns and attempts
# hash-length-extension using hash_extender or hashpump.
#
# Usage (per CONTRACT.md §2):
#   crypto_hashext.sh <challenge> <loot_dir> [flag_prefix]
#
# Exit: 0 ok | 1 error | 2 skipped

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

CHALLENGE="${1:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
LOOT_DIR="${2:?Usage: $0 <challenge> <loot_dir> [flag_prefix]}"
FLAG_PREFIX="${3:-}"

mkdir -p "$LOOT_DIR"

if [[ ! -f "$CHALLENGE" ]]; then
    log_info "crypto_hashext.sh: Input is not a file (exit 2)"
    exit 2
fi

# ── Tool availability ─────────────────────────────────────────────────────
HASHEXT_TOOL=""
if command -v hash_extender &>/dev/null; then
    HASHEXT_TOOL="hash_extender"
elif command -v hashpump &>/dev/null; then
    HASHEXT_TOOL="hashpump"
fi

if [[ -z "$HASHEXT_TOOL" ]]; then
    log_warn "crypto_hashext.sh: Neither hash_extender nor hashpump found. Skipping (exit 2)."
    echo "[SKIPPED] hash_extender / hashpump not installed." > "${LOOT_DIR}/hashext.out"
    exit 2
fi

# ── Pattern detection ─────────────────────────────────────────────────────
# Skip binary files early (avoid scanning ZIPs/PNGs/ELFs for hex runs)
if [[ "$(file -b --mime-encoding -- "$CHALLENGE" 2>/dev/null || true)" == "binary" ]]; then
    log_info "crypto_hashext.sh: binary input detected — skipping (exit 2)"
    exit 2
fi

OUT="${LOOT_DIR}/hashext.out"
{
    echo "=== TASK-CRYPTO-008: Hash Length Extension Analysis ==="
    echo "Tool      : $HASHEXT_TOOL"
    echo "Challenge : $(basename "$CHALLENGE")"
    echo "Timestamp : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "---"
    echo ""
} > "$OUT"

# Extract potential hashes (32, 40, 64, 128 char hex strings = MD5, SHA1, SHA256, SHA512)
HASHES=()
while IFS= read -r h; do
    [[ -n "$h" ]] && HASHES+=("$h")
done < <(grep -oE '\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{128}\b' "$CHALLENGE" 2>/dev/null | sort -u)

if [[ ${#HASHES[@]} -eq 0 ]]; then
    echo "No hash-like hex strings found in challenge file." >> "$OUT"
    log_info "crypto_hashext.sh: No hash patterns found (exit 2)"
    exit 2
fi

echo "Detected ${#HASHES[@]} potential hash(es):" >> "$OUT"
for h in "${HASHES[@]}"; do
    hlen=${#h}
    case $hlen in
        32)  algo="md5"    ;;
        40)  algo="sha1"   ;;
        64)  algo="sha256" ;;
        128) algo="sha512" ;;
        *)   algo="unknown" ;;
    esac
    echo "  [$algo] $h" >> "$OUT"
done
echo "" >> "$OUT"

# Try to find original data / message fields
DATA_CANDIDATES=()
while IFS= read -r d; do
    [[ -n "$d" ]] && DATA_CANDIDATES+=("$d")
done < <(grep -oP '(?:data|message|original|known|secret)\s*[:=]\s*\K\S+' "$CHALLENGE" 2>/dev/null | head -5)

# Also try common patterns: key=value in URL params
while IFS= read -r d; do
    [[ -n "$d" ]] && DATA_CANDIDATES+=("$d")
done < <(grep -oP '(?<=data=|msg=|message=)[^&\s]+' "$CHALLENGE" 2>/dev/null | head -5)

# If we have Python source, look for hashlib usage patterns
if file -b "$CHALLENGE" 2>/dev/null | grep -qi "python\|text"; then
    if grep -q "hashlib" "$CHALLENGE" 2>/dev/null; then
        echo "[!] Python hashlib usage detected — likely a hash extension challenge" >> "$OUT"
        # Extract any string literals that look like they could be secret+data
        while IFS= read -r d; do
            [[ -n "$d" ]] && DATA_CANDIDATES+=("$d")
        done < <(grep -oP "(?<=['\"])[\w\s]{4,}(?=['\"])" "$CHALLENGE" 2>/dev/null | head -5)
    fi
fi

if [[ ${#DATA_CANDIDATES[@]} -eq 0 ]]; then
    echo "No explicit data/message fields found." >> "$OUT"
    echo "Manual analysis required: identify the original data and secret length." >> "$OUT"
    echo "" >> "$OUT"
    echo "Usage hint for $HASHEXT_TOOL:" >> "$OUT"
    if [[ "$HASHEXT_TOOL" == "hash_extender" ]]; then
        echo "  hash_extender --data '<original_data>' --secret-min 8 --secret-max 32 \\" >> "$OUT"
        echo "    --append '<data_to_append>' --signature '<hash>' --format sha256" >> "$OUT"
    else
        echo "  hashpump -s '<hash>' -d '<original_data>' -a '<append_data>' -k <secret_length>" >> "$OUT"
    fi
    log_info "crypto_hashext.sh: Hashes found but no data patterns — manual analysis needed."
    exit 0
fi

echo "Data candidates: ${DATA_CANDIDATES[*]}" >> "$OUT"
echo "" >> "$OUT"

# ── Attempt hash extension for each hash+data combo ───────────────────────
FOUND_SOMETHING=0
APPEND_DATA="admin=true"
[[ -n "$FLAG_PREFIX" ]] && APPEND_DATA="${FLAG_PREFIX}"

for hash_val in "${HASHES[@]}"; do
    hlen=${#hash_val}
    case $hlen in
        32)  algo="md5"    ;;
        40)  algo="sha1"   ;;
        64)  algo="sha256" ;;
        128) algo="sha512" ;;
        *)   continue      ;;
    esac
    
    for data_val in "${DATA_CANDIDATES[@]}"; do
        echo "--- Trying: algo=$algo hash=$hash_val data=$data_val ---" >> "$OUT"
        
        # Try secret lengths 8-32 (common CTF range)
        for secret_len in 8 12 16 20 24 28 32; do
            set +e
            if [[ "$HASHEXT_TOOL" == "hash_extender" ]]; then
                result=$(timeout 10 hash_extender \
                    --data "$data_val" \
                    --secret "$secret_len" \
                    --append "$APPEND_DATA" \
                    --signature "$hash_val" \
                    --format "$algo" 2>&1)
            else
                result=$(timeout 10 hashpump \
                    -s "$hash_val" \
                    -d "$data_val" \
                    -a "$APPEND_DATA" \
                    -k "$secret_len" 2>&1)
            fi
            ec=$?
            set -e
            
            if [[ $ec -eq 0 && -n "$result" ]]; then
                FOUND_SOMETHING=1
                echo "  secret_len=$secret_len: SUCCESS" >> "$OUT"
                echo "$result" | sed 's/^/    /' >> "$OUT"
                echo "" >> "$OUT"
                break  # found a working secret length
            fi
        done
    done
done

if [[ $FOUND_SOMETHING -eq 1 ]]; then
    log_success "crypto_hashext.sh: Hash extension candidates found. See ${OUT}"
else
    echo "No successful hash extension found with tested parameters." >> "$OUT"
    log_info "crypto_hashext.sh: No successful extensions (hashes/data found but no match)."
fi

exit 0
