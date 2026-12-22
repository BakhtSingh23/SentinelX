#!/usr/bin/env bash
set -euo pipefail

# SentinelX lab victim entrypoint.
#
# Starts the real SSH daemon, then the multi-service responder. Both live only
# inside the internal lab network (172.28.0.0/16), which has no default route.

: "${LAB_SSH_USER:=lab}"
: "${LAB_SSH_PASSWORD:=labpass}"

# Throwaway lab account for the SSH stages. No shell privileges beyond the lab.
if ! id -u "$LAB_SSH_USER" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash "$LAB_SSH_USER"
fi
echo "${LAB_SSH_USER}:${LAB_SSH_PASSWORD}" | chpasswd

# Host keys are generated once per container start: deterministic images must not
# ship private keys.
ssh-keygen -A >/dev/null 2>&1

mkdir -p /run/sshd
/usr/sbin/sshd -f /etc/ssh/sshd_config -E /dev/stderr
echo "[victim] sshd listening on tcp/22 as user ${LAB_SSH_USER}"

exec python3 /app/server.py
