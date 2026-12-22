#!/usr/bin/env bash
set -euo pipefail

ZEEK_LOG_DIR="${ZEEK_LOG_DIR:-/var/lib/sentinelx/zeek-logs}"
PCAP_RING_DIR="${PCAP_RING_DIR:-/var/lib/sentinelx/pcap-ring}"
CAPTURE_IFACE="${LAB_CAPTURE_IFACE:-any}"
SENSOR_MODE="${SENSOR_MODE:-capture_only}"

mkdir -p "$ZEEK_LOG_DIR" "$PCAP_RING_DIR"

if [ "$SENSOR_MODE" = "forward_and_replay" ]; then
    echo "[sensor-forwarder] Starting live log tailer & PCAP replay worker"
    exec python3 /app/lab/sensor/forwarder.py
fi

# Capture-only mode shares victim's network namespace (fully air-gapped from platform_net).
# -Z root avoids setuid drop failure under cap_drop: ALL.
tcpdump -Z root -i "$CAPTURE_IFACE" -n -s 0 -C 10 -W 20 -w "$PCAP_RING_DIR/ring.pcap" -U >/tmp/tcpdump.log 2>&1 &
TCPDUMP_PID=$!

cd "$ZEEK_LOG_DIR"
zeek -C -i "$CAPTURE_IFACE" /etc/zeek/sentinelx/local.zeek >/tmp/zeek.log 2>&1 &
ZEEK_PID=$!

cleanup() {
    kill "$ZEEK_PID" "$TCPDUMP_PID" 2>/dev/null || true
}
trap cleanup TERM INT

echo "[sensor] Zeek (pid=$ZEEK_PID) + tcpdump ring (pid=$TCPDUMP_PID) capturing on $CAPTURE_IFACE (air-gapped)"
wait "$ZEEK_PID" "$TCPDUMP_PID"
