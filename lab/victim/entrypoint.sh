#!/usr/bin/env bash
set -euo pipefail
# Direct L2 reachability inside isolated internal lab_net (172.28.0.0/16).
# No external default route exists in this container.
exec python3 /app/server.py
