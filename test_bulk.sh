#!/bin/bash
# test bulk_extractor summary
mkdir -p /tmp/be_out
echo "test@example.com" > /tmp/be_test.txt
echo "http://example.com" >> /tmp/be_test.txt
bulk_extractor -o /tmp/be_out /tmp/be_test.txt > /dev/null
echo "Summary:"
find /tmp/be_out -type f -name "*.txt" -size +0c | while read -r f; do
    count=$(grep -v "^#" "$f" | wc -l)
    [[ $count -gt 0 ]] && echo "$(basename "$f"): $count artifacts"
done
