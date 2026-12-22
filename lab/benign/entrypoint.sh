#!/usr/bin/env bash
set -euo pipefail

ROUTER_IP="${LAB_ROUTER_ATTACKER_IP:-172.28.10.1}"
ip route replace 172.28.20.0/24 via "$ROUTER_IP" || true

exec python3 /app/traffic.py
