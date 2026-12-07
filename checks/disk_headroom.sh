#!/bin/sh
# Example shell_check plugin target: exit 0 if root filesystem used% < 90.
used_pct=$(df --output=pcent / | tail -1 | tr -dc '0-9')
if [ "$used_pct" -lt 90 ]; then
    echo "root fs at ${used_pct}% used, within headroom"
    exit 0
else
    echo "root fs at ${used_pct}% used, low headroom"
    exit 1
fi
