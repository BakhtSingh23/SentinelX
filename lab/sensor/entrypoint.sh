#!/usr/bin/env bash
set -euo pipefail

ZEEK_LOG_DIR="${ZEEK_LOG_DIR:-/var/lib/sentinelx/zeek-logs}"
PCAP_RING_DIR="${PCAP_RING_DIR:-/var/lib/sentinelx/pcap-ring}"
CAPTURE_IFACE="${LAB_CAPTURE_IFACE:-any}"

mkdir -p "$ZEEK_LOG_DIR" "$PCAP_RING_DIR"

# Rolling PCAP ring buffer (20 files x 10MB) for forensic evidence slicing.
tcpdump -i "$CAPTURE_IFACE" -n -s 0 -C 10 -W 20 -w "$PCAP_RING_DIR/ring.pcap" -U >/tmp/tcpdump.log 2>&1 &
TCPDUMP_PID=$!

# Start live Zeek sensor writing JSON logs with 1s flush interval.
cd "$ZEEK_LOG_DIR"
zeek -C -i "$CAPTURE_IFACE" /etc/zeek/sentinelx/local.zeek >/tmp/zeek.log 2>&1 &
ZEEK_PID=$!

cleanup() {
    kill "$ZEEK_PID" "$TCPDUMP_PID" 2>/dev/null || true
}
trap cleanup TERM INT

echo "[sensor] Zeek (pid=$ZEEK_PID) + tcpdump ring (pid=$TCPDUMP_PID) capturing on $CAPTURE_IFACE"
exec python3 /app/lab/sensor/forwarder.py
