ARG ZEEK_IMAGE=zeek/zeek:lts
FROM ${ZEEK_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    tcpdump \
    tshark \
    && rm -rf /var/lib/apt/lists/*

COPY shared /app/shared
COPY lab/sensor/local.zeek /etc/zeek/sentinelx/local.zeek
COPY lab/sensor/forwarder.py /app/lab/sensor/forwarder.py
COPY lab/sensor/entrypoint.sh /entrypoint.sh
COPY scripts/verify_zeek_vs_tshark.py /app/scripts/verify_zeek_vs_tshark.py

RUN pip3 install --no-cache-dir --break-system-packages \
    /app/shared \
    "redis>=5.0,<6.0" \
    "pyyaml>=6.0,<7.0" \
    "psycopg[binary]>=3.1,<4.0" \
    && chmod +x /entrypoint.sh \
    && mkdir -p /var/lib/sentinelx/zeek-logs /var/lib/sentinelx/pcap-ring /var/lib/sentinelx/uploads

ENTRYPOINT ["/entrypoint.sh"]
