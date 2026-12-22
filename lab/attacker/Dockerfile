FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# iproute2 for diagnostics, libpcap0.8 for Scapy's raw socket path.
RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

COPY shared /app/shared
# Scapy sends the raw SYN probes; paramiko performs genuine SSH authentication so
# the brute-force and login stages produce real ssh.log outcomes.
RUN pip install --no-cache-dir /app/shared "scapy>=2.5,<3.0" "paramiko>=3.4,<4.0"

COPY lab/attacker/runner.py /app/runner.py
COPY lab/attacker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
