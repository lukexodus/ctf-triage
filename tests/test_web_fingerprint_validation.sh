#!/usr/bin/env bash
# tests/test_web_fingerprint_validation.sh
# Regression tests for all web modules' URL validation logic.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Setup mock environment to avoid real network requests/tools
MOCK_DIR=$(mktemp -d)
trap 'rm -rf "$MOCK_DIR"' EXIT

# Mock tools
cat << 'EOF' > "$MOCK_DIR/curl"
#!/bin/sh
echo "HTTP/1.1 200 OK"
echo "Content-Security-Policy: default-src 'self'"
echo "data: {\"data\": {\"__schema\": {\"queryType\": {\"name\": \"Query\"}, \"mutationType\": null, \"types\": []}}}"
EOF
chmod +x "$MOCK_DIR/curl"

cat << 'EOF' > "$MOCK_DIR/whatweb"
#!/bin/sh
echo "mocked whatweb output"
EOF
chmod +x "$MOCK_DIR/whatweb"

cat << 'EOF' > "$MOCK_DIR/ffuf"
#!/bin/sh
echo "mocked ffuf output"
EOF
chmod +x "$MOCK_DIR/ffuf"

cat << 'EOF' > "$MOCK_DIR/nikto"
#!/bin/sh
echo "mocked nikto output"
EOF
chmod +x "$MOCK_DIR/nikto"

cat << 'EOF' > "$MOCK_DIR/jq"
#!/bin/sh
if [ "$1" = "-n" ]; then
    shift
    content=""
    while [ "$#" -gt 0 ]; do
        if [ "$1" = "--arg" ] && [ "$2" = "content" ]; then
            content="$3"
            shift 3
        else
            shift
        fi
    done
    printf '{\n  "content": "%s"\n}\n' "$content"
    exit 0
fi

is_raw=0
for arg in "$@"; do
    if [ "$arg" = "-r" ]; then
        is_raw=1
    fi
done

input=""
if [ ! -t 0 ]; then
    input=$(cat)
fi

if [ -n "$input" ]; then
    if [ "$is_raw" -eq 1 ]; then
        case "$*" in
            *select*)
                echo "- Type: Admin"
                echo "  Fields: id, password"
                ;;
            *)
                echo "$input"
                ;;
        esac
    else
        echo "$input"
    fi
else
    echo "{}"
fi
EOF
chmod +x "$MOCK_DIR/jq"

# Prepend mocks to PATH
export PATH="$MOCK_DIR:$PATH"

LOOT_DIR="/tmp/test_web_fingerprint_loot"
rm -rf "$LOOT_DIR"
mkdir -p "$LOOT_DIR"

errors=0

assert_accept_all() {
    local url="$1"
    local desc="$2"
    for mod in web_fingerprint.sh web_fuzz.sh web_hidden.sh web_params.sh web_vuln.sh web_graphql.sh; do
        local script="${PROJECT_ROOT}/modules/${mod}"
        echo -n "Testing (should accept) $mod with $url ($desc) ... "
        if bash "$script" "$url" "$LOOT_DIR" >/dev/null 2>&1; then
            echo "PASS"
        else
            echo "FAIL (unexpectedly rejected)"
            errors=$((errors + 1))
        fi
    done
}

assert_reject_all() {
    local url="$1"
    local desc="$2"
    for mod in web_fingerprint.sh web_fuzz.sh web_hidden.sh web_params.sh web_vuln.sh web_graphql.sh; do
        local script="${PROJECT_ROOT}/modules/${mod}"
        echo -n "Testing (should reject) $mod with $url ($desc) ... "
        if ! bash "$script" "$url" "$LOOT_DIR" >/dev/null 2>&1; then
            echo "PASS"
        else
            echo "FAIL (unexpectedly accepted)"
            errors=$((errors + 1))
        fi
    done
}

echo "=== Running Web Modules URL Validation Tests ==="

# 1. Bug case: CIDR notation
assert_reject_all "http://10.0.0.0/8" "CIDR suffix at end of IPv4"
assert_reject_all "http://10.0.0.0/8/some/path" "CIDR suffix in path of IPv4"
assert_reject_all "http://[::1]/128" "CIDR suffix at end of IPv6"
assert_reject_all "http://[::1]/128/some/path" "CIDR suffix in path of IPv6"

# 2. Legitimate numeric path segments (MUST accept)
assert_accept_all "http://example.com/8" "Legitimate domain with numeric path"
assert_accept_all "http://example.com/api/v8" "Legitimate domain with numeric subpath"
assert_accept_all "http://10.0.0.1/api/v8" "Legitimate IP with non-CIDR numeric path"
assert_accept_all "http://10.0.0.1/8000" "Legitimate IP with path larger than CIDR range"

# 3. Userinfo / multiple @ smuggling
assert_accept_all "http://user:pass@real-target.com" "Legitimate userinfo"
assert_accept_all "http://user:pass@evil.com@real-target.com" "Smuggled @ - resolved to real-target.com"
assert_reject_all "http://user:pass@evil.com@10.0.0.0/8" "Smuggled @ with CIDR notation"

# 4. Standard validation check cases (adapted from machine_scan.sh target validation)
assert_accept_all "http://challenge.hack4gov.io" "Hostname only"
assert_accept_all "http://challenge.hack4gov.io:8080" "Hostname with port"
assert_accept_all "http://[::1]" "IPv6 host"
assert_accept_all "http://[::1]:8080" "IPv6 host with port"
assert_accept_all "http://10.0.0.1" "IPv4 host"
assert_reject_all "10.0.0.1" "Missing scheme"
assert_reject_all "http://host with spaces" "Whitespace in target"

echo ""
if [ "$errors" -eq 0 ]; then
    echo "All tests passed successfully!"
    exit 0
else
    echo "Some tests failed ($errors errors)."
    exit 1
fi
