#!/usr/bin/env bash
set -euo pipefail

# Enable IPv4 forwarding between the two isolated internal lab networks.
sysctl -w net.ipv4.ip_forward=1 >/dev/null

# Ensure strict forwarding between attacker_net and victim_net only.
iptables -P FORWARD DROP
iptables -F FORWARD
iptables -A FORWARD -s 172.28.10.0/24 -d 172.28.20.0/24 -j ACCEPT
iptables -A FORWARD -s 172.28.20.0/24 -d 172.28.10.0/24 -j ACCEPT

# Dedicated chain for Phase 6 approved lab-only IP blocking.
iptables -N SENTINELX_BLOCK 2>/dev/null || iptables -F SENTINELX_BLOCK
iptables -I FORWARD 1 -j SENTINELX_BLOCK

echo "[lab-router] Forwarding active between 172.28.10.0/24 and 172.28.20.0/24 (isolated)."
exec sleep infinity
