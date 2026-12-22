"""Isolated lab victim.

Serves the four services the detection rules need to see real traffic against:

    tcp/80    HTTP application (with a /login endpoint that answers 401)
    tcp/21    FTP banner (conn-based detection; Zeek ftp.log is not part of the pipeline)
    udp/53    minimal DNS responder, so benign queries produce dns.log
    tcp/8443  C2 listener the attacker beacons to
    tcp/9000  data sink the attacker exfiltrates to

SSH on tcp/22 is a real OpenSSH daemon started by the entrypoint, not this script,
so that ssh.log carries genuine authentication outcomes.

Everything here binds inside the internal lab network only.
"""

from __future__ import annotations

import logging
import os
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

logging.basicConfig(level=logging.INFO, format="%(asctime)s [victim] %(message)s")
logger = logging.getLogger("victim")

HTTP_PORT = int(os.getenv("LAB_HTTP_PORT", "80"))
FTP_PORT = int(os.getenv("LAB_FTP_PORT", "21"))
DNS_PORT = int(os.getenv("LAB_DNS_PORT", "53"))
C2_PORT = int(os.getenv("LAB_C2_PORT", "8443"))
SINK_PORT = int(os.getenv("LAB_SINK_PORT", "9000"))


class DummyHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/health"):
            body = b'{"status":"ok","host":"victim-lab"}'
            self.send_response(200)
        elif self.path.startswith("/login"):
            body = b"Unauthorized"
            self.send_response(401)
        else:
            body = b"SentinelX lab victim service"
            self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(min(length, 65536))
        if self.path.startswith("/login"):
            body = b"Invalid credentials"
            self.send_response(401)
        else:
            body = b"Accepted"
            self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        logger.debug(format, *args)


class BannerTCPHandler(socketserver.BaseRequestHandler):
    banner: bytes = b""
    reply_on_data: bytes = b""

    def handle(self) -> None:
        try:
            self.request.settimeout(3.0)
            if self.banner:
                self.request.sendall(self.banner)
            for _ in range(3):
                data = self.request.recv(1024)
                if not data:
                    break
                if self.reply_on_data:
                    self.request.sendall(self.reply_on_data)
        except OSError:
            pass


class FTPHandler(BannerTCPHandler):
    banner = b"220 SentinelX-Lab FTP Ready\r\n"
    reply_on_data = b"530 Login incorrect.\r\n"


class C2Handler(socketserver.BaseRequestHandler):
    """Accepts beacon check-ins and answers, so the flow completes (conn_state SF)."""

    def handle(self) -> None:
        try:
            self.request.settimeout(5.0)
            data = self.request.recv(256)
            if data:
                logger.debug("c2 checkin: %s", data[:64])
                self.request.sendall(b"PONG SENTINELX-LAB\n")
        except OSError:
            pass


class SinkHandler(socketserver.BaseRequestHandler):
    """Drains an upload so the exfiltration flow carries real bytes."""

    def handle(self) -> None:
        received = 0
        try:
            self.request.settimeout(10.0)
            while True:
                chunk = self.request.recv(65536)
                if not chunk:
                    break
                received += len(chunk)
            logger.info("sink received %d bytes from %s", received, self.client_address[0])
            self.request.sendall(b"OK\n")
        except OSError:
            pass


class MinimalDNSHandler(socketserver.BaseRequestHandler):
    """Minimal RFC1035 responder: echoes the question with no answers."""

    def handle(self) -> None:
        data, sock = self.request
        if len(data) < 12:
            return
        tx_id = data[:2]
        flags = b"\x81\x80"
        counts = data[4:6] + b"\x00\x00\x00\x00\x00\x00"
        resp = tx_id + flags + counts + data[12:]
        try:
            sock.sendto(resp, self.client_address)
        except OSError:
            pass


def _serve_tcp(port: int, handler: type[socketserver.BaseRequestHandler], name: str) -> None:
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    server = socketserver.ThreadingTCPServer(("0.0.0.0", port), handler)
    server.daemon_threads = True
    logger.info("Listening %s on tcp/%d", name, port)
    server.serve_forever()


def _serve_udp(port: int, handler: type[socketserver.BaseRequestHandler], name: str) -> None:
    socketserver.ThreadingUDPServer.allow_reuse_address = True
    server = socketserver.ThreadingUDPServer(("0.0.0.0", port), handler)
    server.daemon_threads = True
    logger.info("Listening %s on udp/%d", name, port)
    server.serve_forever()


def main() -> None:
    threads = [
        threading.Thread(target=_serve_tcp, args=(FTP_PORT, FTPHandler, "ftp"), daemon=True),
        threading.Thread(target=_serve_udp, args=(DNS_PORT, MinimalDNSHandler, "dns"), daemon=True),
        threading.Thread(target=_serve_tcp, args=(C2_PORT, C2Handler, "c2"), daemon=True),
        threading.Thread(target=_serve_tcp, args=(SINK_PORT, SinkHandler, "sink"), daemon=True),
    ]
    for t in threads:
        t.start()

    http_server = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), DummyHTTPHandler)
    logger.info("Listening http on tcp/%d", HTTP_PORT)
    http_server.serve_forever()


if __name__ == "__main__":
    main()
