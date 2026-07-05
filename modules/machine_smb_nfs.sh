#!/usr/bin/env bash
# modules/machine_smb_nfs.sh — TASK-MACHINE-004
#
# SMB/NFS share enumeration.
# Enumerates SMB and NFS shares on services already identified by TASK-MACHINE-001.
# Reuses the validated target and service list from nmap.out.
#
# Usage:
#   machine_smb_nfs.sh <host_or_host:port> <loot_dir>
#
# Outputs: $2/smb_enum.out, $2/nfs_enum.out
# Exit: 0 ok | 1 error | 2 skipped (no SMB/NFS ports found or tools missing)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../lib/logging.sh"

TARGET="${1:?Usage: $0 <host_or_host:port> <loot_dir>}"
LOOT_DIR="${2:?Usage: $0 <host_or_host:port> <loot_dir>}"

NMAP_OUT="${LOOT_DIR}/nmap.out"
SMB_OUT="${LOOT_DIR}/smb_enum.out"
NFS_OUT="${LOOT_DIR}/nfs_enum.out"

if [[ ! -f "$NMAP_OUT" ]]; then
    log_warn "machine_smb_nfs.sh: Prerequisites not met (missing nmap.out). Run machine_scan.sh first."
    exit 2
fi

# Extract host IP/hostname from nmap.out or TARGET string
HOST=""
if [[ "$TARGET" =~ ^\[([^\]]+)\](:([0-9]{1,5}))?$ ]]; then
    HOST="${BASH_REMATCH[1]}"
elif [[ "$TARGET" =~ ^([^:]+):([0-9]{1,5})$ ]]; then
    HOST="${BASH_REMATCH[1]}"
else
    HOST="$TARGET"
fi

# Detect SMB (139, 445)
HAS_SMB=0
if grep -qE "^(139|445)/(tcp|udp).*open" "$NMAP_OUT" 2>/dev/null; then
    HAS_SMB=1
elif grep -iq "netbios-ssn\|microsoft-ds" "$NMAP_OUT" 2>/dev/null; then
    HAS_SMB=1
fi

# Detect NFS (111, 2049)
HAS_NFS=0
if grep -qE "^(111|2049)/(tcp|udp).*open" "$NMAP_OUT" 2>/dev/null; then
    HAS_NFS=1
elif grep -iq "rpcbind\|nfs" "$NMAP_OUT" 2>/dev/null; then
    HAS_NFS=1
fi

if [[ $HAS_SMB -eq 0 && $HAS_NFS -eq 0 ]]; then
    # log_info "machine_smb_nfs.sh: No SMB or NFS services detected. Skipping."
    exit 2
fi

OVERALL_EXIT=0
RAN_SOMETHING=0

# ── 1. SMB Enumeration ────────────────────────────────────────────────────────
if [[ $HAS_SMB -eq 1 ]]; then
    log_info "machine_smb_nfs.sh: SMB detected. Enumerating shares (anonymous/null-session)..."
    
    echo "=== TASK-MACHINE-004: SMB Share Enumeration ===" > "$SMB_OUT"
    echo "Target: $HOST" >> "$SMB_OUT"
    echo "Timestamp: $(date -u '+%Y-%m-%dT%H:%M:%SZ')" >> "$SMB_OUT"
    echo "-----------------------------------------------" >> "$SMB_OUT"
    
    # Try enum4linux-ng first (better maintained wrapper)
    if command -v enum4linux-ng &> /dev/null; then
        echo "--- Using enum4linux-ng ---" >> "$SMB_OUT"
        log_info "machine_smb_nfs.sh: Running enum4linux-ng..."
        set +e
        enum4linux-ng -A "$HOST" >> "$SMB_OUT" 2>&1
        ec=$?
        set -e
        RAN_SOMETHING=1
        if [[ $ec -ne 0 ]]; then OVERALL_EXIT=1; fi
        
    # Fallback to smbclient
    elif command -v smbclient &> /dev/null; then
        echo "--- Using smbclient (-N -L) ---" >> "$SMB_OUT"
        log_info "machine_smb_nfs.sh: Running smbclient (null session)..."
        set +e
        smbclient -N -L "//$HOST" >> "$SMB_OUT" 2>&1
        ec=$?
        set -e
        RAN_SOMETHING=1
        if [[ $ec -ne 0 ]]; then OVERALL_EXIT=1; fi
        
    # Fallback to standard enum4linux
    elif command -v enum4linux &> /dev/null; then
        echo "--- Using enum4linux ---" >> "$SMB_OUT"
        log_info "machine_smb_nfs.sh: Running enum4linux..."
        set +e
        enum4linux -a "$HOST" >> "$SMB_OUT" 2>&1
        ec=$?
        set -e
        RAN_SOMETHING=1
        if [[ $ec -ne 0 ]]; then OVERALL_EXIT=1; fi
    else
        log_warn "machine_smb_nfs.sh: No SMB enumeration tools found (enum4linux-ng, smbclient, enum4linux)."
        echo "No SMB enumeration tools available." >> "$SMB_OUT"
    fi
    
    if [[ $RAN_SOMETHING -eq 1 ]]; then
        log_success "machine_smb_nfs.sh: SMB enumeration complete. Output in ${SMB_OUT}"
    fi
fi

# ── 2. NFS Enumeration ────────────────────────────────────────────────────────
if [[ $HAS_NFS -eq 1 ]]; then
    log_info "machine_smb_nfs.sh: NFS detected. Enumerating exports..."
    
    echo "=== TASK-MACHINE-004: NFS Export Enumeration ===" > "$NFS_OUT"
    echo "Target: $HOST" >> "$NFS_OUT"
    echo "Timestamp: $(date -u '+%Y-%m-%dT%H:%M:%SZ')" >> "$NFS_OUT"
    echo "-----------------------------------------------" >> "$NFS_OUT"
    
    if command -v showmount &> /dev/null; then
        echo "--- Using showmount -e ---" >> "$NFS_OUT"
        log_info "machine_smb_nfs.sh: Running showmount..."
        set +e
        showmount -e "$HOST" >> "$NFS_OUT" 2>&1
        ec=$?
        set -e
        RAN_SOMETHING=1
        if [[ $ec -ne 0 ]]; then OVERALL_EXIT=1; fi
        
        log_success "machine_smb_nfs.sh: NFS enumeration complete. Output in ${NFS_OUT}"
    else
        log_warn "machine_smb_nfs.sh: showmount not found. Cannot enumerate NFS."
        echo "showmount tool not available." >> "$NFS_OUT"
    fi
fi

if [[ $RAN_SOMETHING -eq 0 ]]; then
    exit 2
fi

exit "$OVERALL_EXIT"
