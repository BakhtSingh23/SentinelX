FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    tshark \
    libpcap0.8 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system sentinelx \
    && useradd --system --gid sentinelx --create-home sentinelx

WORKDIR /app

COPY shared /app/shared
COPY backend /app/backend
COPY rules /app/rules

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir /app/shared \
    && pip install --no-cache-dir -e "/app/backend[dev]" \
    && mkdir -p /var/lib/sentinelx/uploads /var/lib/sentinelx/evidence /var/lib/sentinelx/pcap-ring \
    && chown -R sentinelx:sentinelx /app /var/lib/sentinelx

WORKDIR /app/backend
USER sentinelx

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
