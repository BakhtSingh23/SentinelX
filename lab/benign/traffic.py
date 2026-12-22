"""Benign lab background traffic generator (HTTP + DNS + occasional SSH health check).

Strictly refuses any target outside LAB_ALLOWED_CIDRS.
"""

from __future__ import annotations

import logging
import os
import random
import socket
import struct
import time
import urllib.request

from sentinelx_shared.ip_guards import assert_in_lab_subnets

logging.basicConfig(level=logging.INFO, format="%(asctime)s [benign] %(message)s")
logger = logging.getLogger("benign")

TARGET_IP = os.getenv("LAB_VICTIM_IP", "172.28.20.10")
ALLOWED_CIDRS = os.getenv("LAB_ALLOWED_CIDRS", "172.28.10.0/24,172.28.20.0/24")
INTERVAL_SEC = float(os.getenv("BENIGN_INTERVAL_SECONDS", "3.0"))

BENIGN_DOMAINS = (
    "intranet.lab.local",
    "docs.lab.local",
    "status.lab.local",
    "api.lab.local",
    "metrics.lab.local",
)


def _encode_dns_query(domain: str, tx_id: int) -> bytes:
    header = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in domain.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # A, IN
    return header + question


def send_dns_query(target_ip: str, domain: str) -> None:
    pkt = _encode_dns_query(domain, random.randint(1, 65535))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.5)
    try:
        sock.sendto(pkt, (target_ip, 53))
        sock.recvfrom(512)
    except OSError:
        pass
    finally:
        sock.close()


def send_http_get(target_ip: str, path: str) -> None:
    try:
        with urllib.request.urlopen(f"http://{target_ip}{path}", timeout=2.0) as resp:
            resp.read(256)
    except OSError:
        pass


def main() -> None:
    verified_ip = str(assert_in_lab_subnets(TARGET_IP, ALLOWED_CIDRS))
    logger.info("Starting benign traffic strictly toward %s (interval=%.1fs)", verified_ip, INTERVAL_SEC)
    while True:
        choice = random.choice(("http", "http", "dns"))
        if choice == "http":
            send_http_get(verified_ip, random.choice(("/", "/health")))
        else:
            send_dns_query(verified_ip, random.choice(BENIGN_DOMAINS))
        time.sleep(INTERVAL_SEC + random.uniform(-0.5, 0.5))


if __name__ == "__main__":
    main()
