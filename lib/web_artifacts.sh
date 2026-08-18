#!/usr/bin/env bash
# lib/web_artifacts.sh
# Shared logic for TASK-WEB-004 and TASK-MISC-002: Hidden-artifact checklist

check_hidden_artifacts() {
    local target="$1"
    local out_file="$2"
    
    echo "=== Hidden Artifacts Check for $target ===" > "$out_file"
    
    if [[ -d "$target" ]]; then
        # Local directory
        if [[ -d "$target/.git" ]]; then
            echo "[!] Found local .git repository in $target" >> "$out_file"
        fi
        if [[ -d "$target/.svn" ]]; then
            echo "[!] Found local .svn repository in $target" >> "$out_file"
        fi
        
        echo "[*] Scanning for backup files..." >> "$out_file"
        find "$target" -type f \( -name "*.bak" -o -name "*.old" -o -name "*.swp" -o -name "*~" -o -name ".DS_Store" \) >> "$out_file" 2>/dev/null || true
    elif [[ "$target" =~ ^http:// || "$target" =~ ^https:// ]]; then
        # Remote URL
        local git_url="${target}/.git/config"
        local svn_url="${target}/.svn/entries"
        
        echo "[*] Checking common remote hidden paths..." >> "$out_file"
        if curl -k -s -I -m 5 "$git_url" | grep -iE "^HTTP/[0-9.]+ 200" > /dev/null; then
            echo "[!] Found remote .git repository at $git_url" >> "$out_file"
        fi
        if curl -k -s -I -m 5 "$svn_url" | grep -iE "^HTTP/[0-9.]+ 200" > /dev/null; then
            echo "[!] Found remote .svn repository at $svn_url" >> "$out_file"
        fi
        
        for ext in .bak .old .zip .tar.gz; do
            local file_url="${target}/backup${ext}"
            if curl -k -s -I -m 5 "$file_url" | grep -iE "^HTTP/[0-9.]+ 200" > /dev/null; then
                echo "[!] Found remote backup file at $file_url" >> "$out_file"
            fi
        done
    elif [[ -f "$target" ]]; then
        # Local plain file — check the file's own name against the same
        # backup-pattern set the directory branch above already uses.
        local base
        base="$(basename "$target")"
        echo "[*] Checking filename against backup patterns..." >> "$out_file"
        case "$base" in
            *.bak|*.old|*.swp|*~|.DS_Store)
                echo "[!] Target filename matches a backup-file pattern: $base" >> "$out_file"
                ;;
            *)
                echo "[-] Filename does not match any known backup pattern." >> "$out_file"
                ;;
        esac
    else
        echo "[-] Target is neither a local directory, a URL, nor a file." >> "$out_file"
    fi
}
