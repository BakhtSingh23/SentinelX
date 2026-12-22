#!/bin/sh
# Render the SentinelX blocklist into nftables rules.
#
# The API never touches a firewall itself: an approved block writes an atomic JSON file,
# and this script (run on a timer or on file change inside the lab gateway) turns it into
# rules. That separation is deliberate -- the web tier holds no network privileges, and a
# bad blocklist can be inspected before it is enforced.
#
# Usage: apply.sh [blocklist.json] [nft-table]
set -eu

BLOCKLIST="${1:-/var/lib/sentinelx/firewall/blocked.json}"
TABLE="${2:-sentinelx_block}"
CHAIN="blocklist"

if [ ! -f "$BLOCKLIST" ]; then
    echo "no blocklist at $BLOCKLIST; nothing to apply" >&2
    exit 0
fi

IPS=$(python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    data = json.load(fh)
for ip in sorted((data.get("blocked") or {}).keys()):
    print(ip)
' "$BLOCKLIST")

nft delete table inet "$TABLE" 2>/dev/null || true
nft add table inet "$TABLE"
nft add chain inet "$TABLE" "$CHAIN" '{ type filter hook input priority -10 ; policy accept ; }'

COUNT=0
for ip in $IPS; do
    nft add rule inet "$TABLE" "$CHAIN" ip saddr "$ip" counter drop
    COUNT=$((COUNT + 1))
done

echo "applied $COUNT blocked source(s) from $BLOCKLIST into inet $TABLE"
