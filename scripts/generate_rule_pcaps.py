"""Generate positive and negative test PCAPs for EVERY SentinelX YAML detection rule.

All generated PCAPs use strictly isolated lab IPs (172.28.10.x / 172.28.20.x) and
are processed through the real Zeek + sentinelx_shared + RuleEngine pipeline.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

from generate_test_pcaps import (
    ATTACKER_IP,
    ATTACKER_MAC,
    BENIGN_IP,
    BENIGN_MAC,
    VICTIM_IP,
    VICTIM_MAC,
    PurePcapWriter,
    _add_tcp_handshake_and_data,
    _dns_query,
    _dns_response,
    _eth_frame,
    _ipv4_pkt,
    _tcp_seg,
    _udp_dgram,
)

BASE_TS = 1734900000.0


def _syn_probe(w: PurePcapWriter, ts: float, src: str, dst: str, sport: int, dport: int, ident: int) -> None:
    seg = _tcp_seg(src, dst, sport, dport, 1000 + ident, 0, 0x02)
    w.add(ts, _eth_frame(ATTACKER_MAC, VICTIM_MAC, _ipv4_pkt(src, dst, 6, seg, ident)))


def gen_port_scan_vertical(out_dir: Path) -> None:
    # Positive: 18 distinct TCP ports in 5s
    pos = PurePcapWriter(out_dir / "port_scan_vertical_pos.pcap")
    for i in range(18):
        _syn_probe(pos, BASE_TS + i * 0.25, ATTACKER_IP, VICTIM_IP, 40000 + i, 1000 + i, i + 1)
    pos.write()
    # Negative: 5 distinct TCP ports
    neg = PurePcapWriter(out_dir / "port_scan_vertical_neg.pcap")
    for i in range(5):
        _syn_probe(neg, BASE_TS + i * 1.0, BENIGN_IP, VICTIM_IP, 40100 + i, 80 + i, i + 1)
    neg.write()


def gen_port_scan_horizontal(out_dir: Path) -> None:
    # Positive: 7 distinct destination hosts on port 22
    pos = PurePcapWriter(out_dir / "port_scan_horizontal_pos.pcap")
    for i in range(7):
        _syn_probe(pos, BASE_TS + i * 0.5, ATTACKER_IP, f"172.28.20.{10 + i}", 41000 + i, 22, i + 1)
    pos.write()
    # Negative: 2 distinct hosts on port 22
    neg = PurePcapWriter(out_dir / "port_scan_horizontal_neg.pcap")
    for i in range(2):
        _syn_probe(neg, BASE_TS + i * 1.0, BENIGN_IP, f"172.28.20.{10 + i}", 41100 + i, 22, i + 1)
    neg.write()


def gen_brute_force_ssh(out_dir: Path) -> None:
    # Positive: 12 SSH connections in 24s
    pos = PurePcapWriter(out_dir / "brute_force_ssh_pos.pcap")
    ts = BASE_TS
    for i in range(12):
        ts = _add_tcp_handshake_and_data(
            pos, ts, ATTACKER_IP, ATTACKER_MAC, VICTIM_IP, VICTIM_MAC,
            42000 + i, 22, b"SSH-2.0-OpenSSH_9.6\r\n", b"SSH-2.0-OpenSSH_9.6p1 Lab\r\n", 10 + i * 10
        )
    pos.write()
    # Negative: 3 SSH connections
    neg = PurePcapWriter(out_dir / "brute_force_ssh_neg.pcap")
    ts = BASE_TS
    for i in range(3):
        ts = _add_tcp_handshake_and_data(
            neg, ts, BENIGN_IP, BENIGN_MAC, VICTIM_IP, VICTIM_MAC,
            42100 + i, 22, b"SSH-2.0-OpenSSH_9.6\r\n", b"SSH-2.0-OpenSSH_9.6p1 Lab\r\n", 10 + i * 10
        )
    neg.write()


def gen_brute_force_ftp(out_dir: Path) -> None:
    # Positive: 12 FTP connections in 24s
    pos = PurePcapWriter(out_dir / "brute_force_ftp_pos.pcap")
    ts = BASE_TS
    for i in range(12):
        ts = _add_tcp_handshake_and_data(
            pos, ts, ATTACKER_IP, ATTACKER_MAC, VICTIM_IP, VICTIM_MAC,
            43000 + i, 21, b"USER admin\r\nPASS guess\r\n", b"220 Lab FTP\r\n530 Login incorrect\r\n", 10 + i * 10
        )
    pos.write()
    # Negative: 2 FTP connections
    neg = PurePcapWriter(out_dir / "brute_force_ftp_neg.pcap")
    ts = BASE_TS
    for i in range(2):
        ts = _add_tcp_handshake_and_data(
            neg, ts, BENIGN_IP, BENIGN_MAC, VICTIM_IP, VICTIM_MAC,
            43100 + i, 21, b"USER guest\r\n", b"220 Lab FTP\r\n", 10 + i * 10
        )
    neg.write()


def gen_brute_force_http(out_dir: Path) -> None:
    # Positive: 11 POST /login -> 401 responses
    pos = PurePcapWriter(out_dir / "brute_force_http_pos.pcap")
    ts = BASE_TS
    req = b"POST /login HTTP/1.1\r\nHost: victim.lab.local\r\nContent-Length: 16\r\n\r\nuser=a&pass=1234"
    resp = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\n\r\nNope"
    for i in range(11):
        ts = _add_tcp_handshake_and_data(
            pos, ts, ATTACKER_IP, ATTACKER_MAC, VICTIM_IP, VICTIM_MAC,
            44000 + i, 80, req, resp, 10 + i * 10
        )
    pos.write()
    # Negative: 6 normal GET /health -> 200 responses
    neg = PurePcapWriter(out_dir / "brute_force_http_neg.pcap")
    ts = BASE_TS
    req_ok = b"GET /health HTTP/1.1\r\nHost: victim.lab.local\r\n\r\n"
    resp_ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    for i in range(6):
        ts = _add_tcp_handshake_and_data(
            neg, ts, BENIGN_IP, BENIGN_MAC, VICTIM_IP, VICTIM_MAC,
            44100 + i, 80, req_ok, resp_ok, 10 + i * 10
        )
    neg.write()


def gen_syn_flood(out_dir: Path) -> None:
    # Positive: 55 half-open SYNs to victim:80 in 5.5s
    pos = PurePcapWriter(out_dir / "syn_flood_pos.pcap")
    for i in range(55):
        _syn_probe(pos, BASE_TS + i * 0.1, ATTACKER_IP, VICTIM_IP, 45000 + i, 80, i + 1)
    pos.write()
    # Negative: 10 half-open SYNs in 5s
    neg = PurePcapWriter(out_dir / "syn_flood_neg.pcap")
    for i in range(10):
        _syn_probe(neg, BASE_TS + i * 0.5, BENIGN_IP, VICTIM_IP, 45100 + i, 80, i + 1)
    neg.write()


def gen_abnormal_conn_rate(out_dir: Path) -> None:
    # Positive: 70 connections from one source to one destination in 7s
    pos = PurePcapWriter(out_dir / "abnormal_conn_rate_pos.pcap")
    for i in range(70):
        _syn_probe(pos, BASE_TS + i * 0.1, ATTACKER_IP, VICTIM_IP, 46000 + i, 8080, i + 1)
    pos.write()
    # Negative: 12 connections in 12s
    neg = PurePcapWriter(out_dir / "abnormal_conn_rate_neg.pcap")
    for i in range(12):
        _syn_probe(neg, BASE_TS + i * 1.0, BENIGN_IP, VICTIM_IP, 46100 + i, 8080, i + 1)
    neg.write()


def gen_dns_tunneling(out_dir: Path) -> None:
    # Positive: 10 high-entropy unique long subdomains
    pos = PurePcapWriter(out_dir / "dns_tunneling_pos.pcap")
    for i in range(10):
        digest = hashlib.sha256(f"exfil-chunk-{i}".encode()).hexdigest()[:32]
        domain = f"{digest}.c2.lab.local"
        tx = 0x2000 + i
        ts = BASE_TS + i * 0.5
        pos.add(ts, _eth_frame(ATTACKER_MAC, VICTIM_MAC, _ipv4_pkt(ATTACKER_IP, VICTIM_IP, 17, _udp_dgram(ATTACKER_IP, VICTIM_IP, 51000 + i, 53, _dns_query(tx, domain)), i * 2 + 1)))
        pos.add(ts + 0.01, _eth_frame(VICTIM_MAC, ATTACKER_MAC, _ipv4_pkt(VICTIM_IP, ATTACKER_IP, 17, _udp_dgram(VICTIM_IP, ATTACKER_IP, 53, 51000 + i, _dns_response(tx, domain, VICTIM_IP)), i * 2 + 2)))
    pos.write()
    # Negative: 6 short benign domains
    neg = PurePcapWriter(out_dir / "dns_tunneling_neg.pcap")
    domains = ["api.lab.local", "docs.lab.local", "www.lab.local", "git.lab.local", "ci.lab.local", "mail.lab.local"]
    for i, domain in enumerate(domains):
        tx = 0x2100 + i
        ts = BASE_TS + i * 1.0
        neg.add(ts, _eth_frame(BENIGN_MAC, VICTIM_MAC, _ipv4_pkt(BENIGN_IP, VICTIM_IP, 17, _udp_dgram(BENIGN_IP, VICTIM_IP, 51100 + i, 53, _dns_query(tx, domain)), i * 2 + 1)))
        neg.add(ts + 0.01, _eth_frame(VICTIM_MAC, BENIGN_MAC, _ipv4_pkt(VICTIM_IP, BENIGN_IP, 17, _udp_dgram(VICTIM_IP, BENIGN_IP, 53, 51100 + i, _dns_response(tx, domain, VICTIM_IP)), i * 2 + 2)))
    neg.write()


def gen_c2_beaconing(out_dir: Path) -> None:
    # Positive: 8 periodic TCP connections every 5.0s (CV ~ 0.0)
    pos = PurePcapWriter(out_dir / "c2_beaconing_pos.pcap")
    for i in range(8):
        _add_tcp_handshake_and_data(
            pos, BASE_TS + i * 5.0, ATTACKER_IP, ATTACKER_MAC, VICTIM_IP, VICTIM_MAC,
            47000 + i, 8443, b"PING", b"PONG", 10 + i * 10
        )
    pos.write()
    # Negative: 8 irregular human-like intervals (jitter CV >> 0.18)
    neg = PurePcapWriter(out_dir / "c2_beaconing_neg.pcap")
    offsets = [0.0, 2.0, 11.5, 13.0, 31.0, 34.5, 40.0, 62.0]
    for i, off in enumerate(offsets):
        _add_tcp_handshake_and_data(
            neg, BASE_TS + off, BENIGN_IP, BENIGN_MAC, VICTIM_IP, VICTIM_MAC,
            47100 + i, 8443, b"GET", b"OK", 10 + i * 10
        )
    neg.write()


def gen_unusual_outbound_volume(out_dir: Path) -> None:
    # Positive: ~600 KiB sent client->victim across 5 flows (120 KiB each in 1200-byte segments)
    pos = PurePcapWriter(out_dir / "unusual_outbound_volume_pos.pcap")
    SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01
    chunk = b"X" * 1200
    ts = BASE_TS
    for f in range(5):
        sport = 48000 + f
        c_seq, s_seq = 1000, 5000
        pos.add(ts, _eth_frame(ATTACKER_MAC, VICTIM_MAC, _ipv4_pkt(ATTACKER_IP, VICTIM_IP, 6, _tcp_seg(ATTACKER_IP, VICTIM_IP, sport, 9000, c_seq, 0, SYN), 1)))
        ts += 0.001
        pos.add(ts, _eth_frame(VICTIM_MAC, ATTACKER_MAC, _ipv4_pkt(VICTIM_IP, ATTACKER_IP, 6, _tcp_seg(VICTIM_IP, ATTACKER_IP, 9000, sport, s_seq, c_seq + 1, SYN | ACK), 2)))
        c_seq += 1
        s_seq += 1
        ts += 0.001
        pos.add(ts, _eth_frame(ATTACKER_MAC, VICTIM_MAC, _ipv4_pkt(ATTACKER_IP, VICTIM_IP, 6, _tcp_seg(ATTACKER_IP, VICTIM_IP, sport, 9000, c_seq, s_seq, ACK), 3)))
        for s_idx in range(100):  # 100 * 1200 = 120,000 bytes/flow * 5 = 600,000 bytes
            ts += 0.0005
            pos.add(ts, _eth_frame(ATTACKER_MAC, VICTIM_MAC, _ipv4_pkt(ATTACKER_IP, VICTIM_IP, 6, _tcp_seg(ATTACKER_IP, VICTIM_IP, sport, 9000, c_seq, s_seq, PSH | ACK, chunk), 10 + s_idx)))
            c_seq += len(chunk)
        ts += 0.001
        pos.add(ts, _eth_frame(ATTACKER_MAC, VICTIM_MAC, _ipv4_pkt(ATTACKER_IP, VICTIM_IP, 6, _tcp_seg(ATTACKER_IP, VICTIM_IP, sport, 9000, c_seq, s_seq, FIN | ACK), 999)))
        ts += 0.1
    pos.write()

    # Negative: ~20 KiB total outbound
    neg = PurePcapWriter(out_dir / "unusual_outbound_volume_neg.pcap")
    ts = BASE_TS
    for f in range(4):
        ts = _add_tcp_handshake_and_data(
            neg, ts, BENIGN_IP, BENIGN_MAC, VICTIM_IP, VICTIM_MAC,
            48100 + f, 9000, b"A" * 5000 if False else b"A" * 1000, b"OK", 10 + f * 10
        )
    neg.write()


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate positive & negative rule test PCAPs")
    parser.add_argument("--out-dir", type=Path, default=Path("lab/pcaps/rules"))
    args = parser.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    generators = [
        gen_port_scan_vertical,
        gen_port_scan_horizontal,
        gen_brute_force_ssh,
        gen_brute_force_ftp,
        gen_brute_force_http,
        gen_syn_flood,
        gen_abnormal_conn_rate,
        gen_dns_tunneling,
        gen_c2_beaconing,
        gen_unusual_outbound_volume,
    ]
    for fn in generators:
        fn(args.out_dir)

    files = sorted(args.out_dir.glob("*.pcap"))
    print(f"Generated {len(files)} rule test PCAPs in {args.out_dir}")


if __name__ == "__main__":
    main()
