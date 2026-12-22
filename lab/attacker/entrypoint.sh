#!/usr/bin/env bash
set -euo pipefail

# SentinelX lab attacker entrypoint.
#
# DEMO_MODE=1 runs the staged attack chain. Otherwise the container verifies its
# target guard and idles, so `make up` brings the platform up without attacking.

if [ "${DEMO_MODE:-0}" = "1" ]; then
    delay="${DEMO_START_DELAY_SECONDS:-0}"
    if [ "$delay" != "0" ]; then
        echo "[attacker] waiting ${delay}s for the detection pipeline to be warm"
        sleep "$delay"
    fi
    echo "[attacker] DEMO_MODE=1: starting staged attack chain against ${LAB_VICTIM_IP:-172.28.20.10}"
    exec python3 /app/runner.py --stage "${DEMO_STAGE:-all}"
fi

echo "[attacker] armed and idle (set DEMO_MODE=1 or run 'make demo')"
exec python3 /app/runner.py --idle
