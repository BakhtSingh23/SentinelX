FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

# openssh-server provides the real SSH daemon that makes ssh.log authentic:
# Zeek parses the protocol and reports auth_success per connection, so the demo's
# brute-force and successful-login stages are measured, not narrated.
RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd

COPY lab/victim/server.py /app/server.py
COPY lab/victim/sshd_config /etc/ssh/sshd_config
COPY lab/victim/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 21 22 53 80 8443 9000

ENTRYPOINT ["/entrypoint.sh"]
