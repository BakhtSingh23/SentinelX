#!/usr/bin/env bash
set -euo pipefail

# IPv4 forwarding is enabled by Docker Compose sysctls (net.ipv4.ip_forward=1).
FWD_VAL="$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)"
if [ "$FWD_VAL" != "1" ]; then
    sysctl -w net.ipv4.ip_forward=1 >/dev/null || echo "[lab-router] WARNING: ip_forward=$FWD_VAL"
fi

# Ensure strict forwarding between attacker_net and victim_net only.
iptables -P FORWARD DROP
iptables -F FORWARD
iptables -A FORWARD -s 172.28.10.0/24 -d 172.28.20.0/24 -j ACCEPT
iptables -A FORWARD -s 172.28.20.0/24 -d 172.28.10.0/24 -j ACCEPT

# Dedicated chain for Phase 6 approved lab-only IP blocking.
iptables -N SENTINELX_BLOCK 2>/dev/null || iptables -F SENTINELX_BLOCK
iptables -I FORWARD 1 -j SENTINELX_BLOCK

echo "[lab-router] Forwarding active (ip_forward=$FWD_VAL) between 172.28.10.0/24 and 172.28.20.0/24 (isolated)."
exec sleep infinity
