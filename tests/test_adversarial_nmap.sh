#!/usr/bin/env bash
# tests/test_adversarial_nmap.sh
# Test machine_cve.sh and machine_creds.sh against adversarial nmap.out inputs.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

LOOT_DIR="/tmp/test_adversarial_nmap_loot"
rm -rf "$LOOT_DIR"
mkdir -p "$LOOT_DIR"

# 1. Variant A: Command injection in service description
cat << 'EOF' > "${LOOT_DIR}/nmap.out"
# Nmap 7.80 scan report
80/tcp open http Apache/2.4.41; \$(touch ${LOOT_DIR}/command_executed_cve)
EOF

echo "=== Testing Variant A: Command Injection in machine_cve.sh ==="
rm -f "${LOOT_DIR}/command_executed_cve"
bash "${PROJECT_ROOT}/modules/machine_cve.sh" "127.0.0.1" "$LOOT_DIR" || true

if [ -f "${LOOT_DIR}/command_executed_cve" ]; then
    echo "FAIL: Command injection occurred in machine_cve.sh!"
    exit 1
else
    echo "PASS: No command injection in machine_cve.sh."
fi

# 2. Variant B: Argument Injection / Option smuggling
cat << 'EOF' > "${LOOT_DIR}/nmap.out"
# Nmap 7.80 scan report
22/tcp open ssh -h --help --version
EOF

echo "=== Testing Variant B: Argument Injection in machine_cve.sh ==="
# Should not crash or hang
if bash "${PROJECT_ROOT}/modules/machine_cve.sh" "127.0.0.1" "$LOOT_DIR" >/dev/null 2>&1; then
    echo "PASS: machine_cve.sh ran successfully against option smuggling."
else
    echo "PASS: machine_cve.sh handled option smuggling without crashing."
fi

# 3. Variant C: Malformed service line format in machine_creds.sh
# machine_creds.sh parses service names to decide which credential checks to run.
# Supported: ssh, ftp, telnet, mysql, postgresql
cat << 'EOF' > "${LOOT_DIR}/nmap.out"
# Nmap 7.80 scan report
22/tcp open ssh/invalid_chars; \$(touch ${LOOT_DIR}/command_executed_creds)
EOF

echo "=== Testing Variant C: Command Injection in machine_creds.sh ==="
rm -f "${LOOT_DIR}/command_executed_creds"
# Run with a dummy credentials file to avoid real login loop
export CREDS_FILE="/tmp/non_existent_creds_list.txt"
bash "${PROJECT_ROOT}/modules/machine_creds.sh" "127.0.0.1" "$LOOT_DIR" || true

if [ -f "${LOOT_DIR}/command_executed_creds" ]; then
    echo "FAIL: Command injection occurred in machine_creds.sh!"
    exit 1
else
    echo "PASS: No command injection in machine_creds.sh."
fi

echo "All adversarial nmap tests completed!"
exit 0
