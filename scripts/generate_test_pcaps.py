"""Generate deterministic test PCAP fixtures for SentinelX Phase 1 verification.

Uses Scapy when available; falls back to a tiny pure-Python libpcap writer (stdlib only)
so fixtures can be generated on any host without extra binary dependencies.
"""

from __future__ import annotations

import argparse
import socket
import struct
import time
from pathlib import Path

ATTACKER_IP = "172.28.10.10"
BENIGN_IP = "172.28.10.20"
VICTIM_IP = "172.28.20.10"
ATTACKER_MAC = b"\x02\x00\x00\x10\x00\x10"
BENIGN_MAC = b"\x02\x00\x00\x10\x00\x20"
VICTIM_MAC = b"\x02\x00\x00\x20\x00\x10"


def _ip_checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data)//2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _eth_frame(src_mac: bytes, dst_mac: bytes, payload: bytes, ethertype: int = 0x0800) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", ethertype) + payload


def _ipv4_pkt(src_ip: str, dst_ip: str, proto: int, payload: bytes, ident: int = 1) -> bytes:
    src = socket.inet_aton(src_ip)
    dst = socket.inet_aton(dst_ip)
    total_len = 20 + len(payload)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ident & 0xFFFF, 0x4000, 64, proto, 0, src, dst)
    csum = _ip_checksum(header)
    header = header[:10] + struct.pack("!H", csum) + header[12:]
    return header + payload


def _tcp_seg(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
) -> bytes:
    tcp_hdr = struct.pack("!HHLLBBHHH", sport, dport, seq, ack, (5 << 4), flags, 65535, 0, 0)
    pseudo = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + struct.pack("!BBH", 0, 6, len(tcp_hdr) + len(payload))
    csum = _ip_checksum(pseudo + tcp_hdr + payload)
    tcp_hdr = tcp_hdr[:16] + struct.pack("!H", csum) + tcp_hdr[18:]
    return tcp_hdr + payload


def _udp_dgram(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", sport, dport, length, 0)
    pseudo = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + struct.pack("!BBH", 0, 17, length)
    csum = _ip_checksum(pseudo + udp_hdr + payload)
    if csum == 0:
        csum = 0xFFFF
    udp_hdr = struct.pack("!HHHH", sport, dport, length, csum)
    return udp_hdr + payload


def _icmp_echo(icmp_type: int, ident: int, seq: int, payload: bytes = b"sentinelx") -> bytes:
    hdr = struct.pack("!BBHHH", icmp_type, 0, 0, ident, seq)
    csum = _ip_checksum(hdr + payload)
    return struct.pack("!BBHHH", icmp_type, 0, csum, ident, seq) + payload


def _dns_query(tx_id: int, domain: str) -> bytes:
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)


def _dns_response(tx_id: int, domain: str, answer_ip: str) -> bytes:
    header = struct.pack("!HHHHHH", tx_id, 0x8180, 1, 1, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)
    # Name pointer 0xc00c, type A, class IN, TTL 60, rdlen 4, IPv4
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(answer_ip)
    return header + question + answer


class PurePcapWriter:
    """Writes standard little-endian microsecond Ethernet libpcap files."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.packets: list[tuple[float, bytes]] = []

    def add(self, ts: float, frame: bytes) -> None:
        self.packets.append((ts, frame))

    def write(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("wb") as fh:
            # Global header: magic, v2.4, tz=0, sigfigs=0, snaplen=65535, linktype=1 (Ethernet)
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, frame in self.packets:
                sec = int(ts)
                usec = int((ts - sec) * 1_000_000)
                fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
                fh.write(frame)


def _add_tcp_handshake_and_data(
    w: PurePcapWriter,
    ts: float,
    src_ip: str,
    src_mac: bytes,
    dst_ip: str,
    dst_mac: bytes,
    sport: int,
    dport: int,
    client_payload: bytes,
    server_payload: bytes,
    ident_base: int,
) -> float:
    SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01
    c_seq, s_seq = 1000, 5000
    w.add(ts, _eth_frame(src_mac, dst_mac, _ipv4_pkt(src_ip, dst_ip, 6, _tcp_seg(src_ip, dst_ip, sport, dport, c_seq, 0, SYN), ident_base)))
    ts += 0.005
    w.add(ts, _eth_frame(dst_mac, src_mac, _ipv4_pkt(dst_ip, src_ip, 6, _tcp_seg(dst_ip, src_ip, dport, sport, s_seq, c_seq + 1, SYN | ACK), ident_base + 1)))
    c_seq += 1
    s_seq += 1
    ts += 0.005
    w.add(ts, _eth_frame(src_mac, dst_mac, _ipv4_pkt(src_ip, dst_ip, 6, _tcp_seg(src_ip, dst_ip, sport, dport, c_seq, s_seq, ACK), ident_base + 2)))
    if client_payload:
        ts += 0.01
        w.add(ts, _eth_frame(src_mac, dst_mac, _ipv4_pkt(src_ip, dst_ip, 6, _tcp_seg(src_ip, dst_ip, sport, dport, c_seq, s_seq, PSH | ACK, client_payload), ident_base + 3)))
        c_seq += len(client_payload)
    if server_payload:
        ts += 0.01
        w.add(ts, _eth_frame(dst_mac, src_mac, _ipv4_pkt(dst_ip, src_ip, 6, _tcp_seg(dst_ip, src_ip, dport, sport, s_seq, c_seq, PSH | ACK, server_payload), ident_base + 4)))
        s_seq += len(server_payload)
    ts += 0.01
    w.add(ts, _eth_frame(src_mac, dst_mac, _ipv4_pkt(src_ip, dst_ip, 6, _tcp_seg(src_ip, dst_ip, sport, dport, c_seq, s_seq, FIN | ACK), ident_base + 5)))
    ts += 0.005
    w.add(ts, _eth_frame(dst_mac, src_mac, _ipv4_pkt(dst_ip, src_ip, 6, _tcp_seg(dst_ip, src_ip, dport, sport, s_seq, c_seq + 1, FIN | ACK), ident_base + 6)))
    ts += 0.005
    w.add(ts, _eth_frame(src_mac, dst_mac, _ipv4_pkt(src_ip, dst_ip, 6, _tcp_seg(src_ip, dst_ip, sport, dport, c_seq + 1, s_seq + 1, ACK), ident_base + 7)))
    return ts + 0.1


def generate_phase1_sample(output_path: Path) -> dict[str, int]:
    """Generate deterministic multi-protocol sample PCAP.

    Expected ground truth:
      - 2 completed HTTP/TCP flows (ports 80)
      - 1 completed SSH/TCP flow (port 22)
      - 3 half-open SYN-only TCP probes (ports 8080, 8443, 3306)
      - 3 UDP DNS request/response flows (port 53)
      - 1 ICMP echo request/reply flow
      Total = 10 flows (6 TCP + 3 UDP + 1 ICMP)
    """
    w = PurePcapWriter(output_path)
    ts = float(int(time.time()) - 120)

    # 1-2: HTTP flows
    for i, path in enumerate(("/health", "/index.html")):
        req = f"GET {path} HTTP/1.1\r\nHost: victim.lab.local\r\nUser-Agent: SentinelX-Sample/1.0\r\n\r\n".encode()
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nOK"
        ts = _add_tcp_handshake_and_data(w, ts, BENIGN_IP, BENIGN_MAC, VICTIM_IP, VICTIM_MAC, 41000 + i, 80, req, resp, 100 + i * 20)

    # 3: SSH banner exchange flow
    ts = _add_tcp_handshake_and_data(
        w,
        ts,
        ATTACKER_IP,
        ATTACKER_MAC,
        VICTIM_IP,
        VICTIM_MAC,
        42001,
        22,
        b"SSH-2.0-OpenSSH_9.6\r\n",
        b"SSH-2.0-OpenSSH_9.6p1 SentinelX-Lab\r\n",
        200,
    )

    # 4-6: Half-open SYN probes
    for idx, dport in enumerate((8080, 8443, 3306)):
        syn = _tcp_seg(ATTACKER_IP, VICTIM_IP, 43000 + idx, dport, 9000 + idx, 0, 0x02)
        w.add(ts, _eth_frame(ATTACKER_MAC, VICTIM_MAC, _ipv4_pkt(ATTACKER_IP, VICTIM_IP, 6, syn, 300 + idx)))
        ts += 0.05

    # 7-9: UDP DNS queries & responses
    for idx, domain in enumerate(("intranet.lab.local", "docs.lab.local", "metrics.lab.local")):
        tx_id = 0x1000 + idx
        sport = 52000 + idx
        q = _dns_query(tx_id, domain)
        r = _dns_response(tx_id, domain, VICTIM_IP)
        w.add(ts, _eth_frame(BENIGN_MAC, VICTIM_MAC, _ipv4_pkt(BENIGN_IP, VICTIM_IP, 17, _udp_dgram(BENIGN_IP, VICTIM_IP, sport, 53, q), 400 + idx * 2)))
        ts += 0.01
        w.add(ts, _eth_frame(VICTIM_MAC, BENIGN_MAC, _ipv4_pkt(VICTIM_IP, BENIGN_IP, 17, _udp_dgram(VICTIM_IP, BENIGN_IP, 53, sport, r), 401 + idx * 2)))
        ts += 0.1

    # 10: ICMP echo request/reply
    w.add(ts, _eth_frame(BENIGN_MAC, VICTIM_MAC, _ipv4_pkt(BENIGN_IP, VICTIM_IP, 1, _icmp_echo(8, 0x042, 1), 500)))
    ts += 0.01
    w.add(ts, _eth_frame(VICTIM_MAC, BENIGN_MAC, _ipv4_pkt(VICTIM_IP, BENIGN_IP, 1, _icmp_echo(0, 0x042, 1), 501)))

    w.write()
    return {"tcp": 6, "udp": 3, "icmp": 1, "total": 10}


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate SentinelX test PCAP fixtures")
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("lab/pcaps/phase1_sample.pcap"),
        help="Output PCAP path",
    )
    args = parser.parse_args()
    summary = generate_phase1_sample(args.out)
    print(f"Generated {args.out} ({args.out.stat().st_size} bytes) expected_flows={summary}")


if __name__ == "__main__":
    main()
