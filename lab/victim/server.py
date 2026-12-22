"""Isolated lab victim exposing realistic HTTP, SSH-banner, FTP-banner, and DNS responders.

Runs strictly inside the internal `victim_net` (172.28.20.0/24). Never binds to public hosts.
"""

from __future__ import annotations

import logging
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

logging.basicConfig(level=logging.INFO, format="%(asctime)s [victim] %(message)s")
logger = logging.getLogger("victim")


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


class SSHHandler(BannerTCPHandler):
    banner = b"SSH-2.0-OpenSSH_9.6p1 SentinelX-Lab\r\n"
    reply_on_data = b""


class FTPHandler(BannerTCPHandler):
    banner = b"220 SentinelX-Lab FTP Ready\r\n"
    reply_on_data = b"530 Login incorrect.\r\n"


class MinimalDNSHandler(socketserver.BaseRequestHandler):
    """Minimal RFC1035 DNS responder returning NXDOMAIN/A record for lab queries."""

    def handle(self) -> None:
        data, sock = self.request
        if len(data) < 12:
            return
        tx_id = data[:2]
        # Standard response, no error, 1 question, 0 answers (enough for Zeek dns.log)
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
    logger.info("Listening %s on tcp/%d", name, port)
    server.serve_forever()


def _serve_udp(port: int, handler: type[socketserver.BaseRequestHandler], name: str) -> None:
    socketserver.ThreadingUDPServer.allow_reuse_address = True
    server = socketserver.ThreadingUDPServer(("0.0.0.0", port), handler)
    logger.info("Listening %s on udp/%d", name, port)
    server.serve_forever()


def main() -> None:
    threads = [
        threading.Thread(target=_serve_tcp, args=(22, SSHHandler, "ssh"), daemon=True),
        threading.Thread(target=_serve_tcp, args=(21, FTPHandler, "ftp"), daemon=True),
        threading.Thread(target=_serve_udp, args=(53, MinimalDNSHandler, "dns"), daemon=True),
    ]
    for t in threads:
        t.start()

    http_server = ThreadingHTTPServer(("0.0.0.0", 80), DummyHTTPHandler)
    logger.info("Listening http on tcp/80")
    http_server.serve_forever()


if __name__ == "__main__":
    main()
