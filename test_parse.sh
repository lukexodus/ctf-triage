#!/bin/bash
parse_line() {
    local desc="$1"
    desc_clean=$(echo "$desc" | sed 's/([^)]*)//g')
    local words=($desc_clean)
    local product=""
    local version=""
    for w in "${words[@]}"; do
        if [[ "$w" =~ [0-9] ]]; then
            version="$w"
            break
        else
            product="$product $w"
        fi
    done
    product=$(echo "$product" | xargs)
    echo "Product: '$product', Version: '$version'"
}

parse_line "Apache httpd 2.4.41 ((Ubuntu))"
parse_line "OpenSSH 8.2p1 Ubuntu 4ubuntu0.11 (Ubuntu Linux; protocol 2.0)"
parse_line "nginx 1.18.0 (Ubuntu)"
parse_line "vsftpd 3.0.3"
parse_line "rpcbind"
parse_line "MySQL 5.7.33-0ubuntu0.16.04.1"
