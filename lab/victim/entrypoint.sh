#!/usr/bin/env bash
set -euo pipefail

# Route attacker_net traffic back through lab-router so Zeek sees both directions.
ROUTER_IP="${LAB_ROUTER_VICTIM_IP:-172.28.20.1}"
ip route replace 172.28.10.0/24 via "$ROUTER_IP" || true

exec python3 /app/server.py
