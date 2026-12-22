"""Reconcile Zeek conn.log flow counts against tshark 5-tuple conversation checks.

Outputs exact counts per protocol, delta, and technical explanation for any difference.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path


def count_zeek_flows(pcap_path: Path) -> tuple[Counter[str], Counter[str]]:
    """Run Zeek offline against pcap_path and return (conn_proto_counts, log_line_counts)."""
    tmp_dir = Path(tempfile.mkdtemp(prefix="zeek_verify_"))
    try:
        cmd = ["zeek", "-C", "-r", str(pcap_path), "LogAscii::use_json=T"]
        proc = subprocess.run(cmd, cwd=tmp_dir, capture_output=True, text=True, check=True)
        _ = proc
        proto_counts: Counter[str] = Counter()
        log_counts: Counter[str] = Counter()

        conn_file = tmp_dir / "conn.log"
        if conn_file.exists():
            with conn_file.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    rec = json.loads(line)
                    proto = str(rec.get("proto", "unknown")).lower()
                    proto_counts[proto] += 1
                    log_counts["conn"] += 1

        for lt in ("dns", "http", "ssl", "ssh", "notice"):
            lf = tmp_dir / f"{lt}.log"
            if lf.exists():
                with lf.open("r", encoding="utf-8") as fh:
                    log_counts[lt] = sum(1 for ln in fh if ln.strip() and not ln.startswith("#"))

        return proto_counts, log_counts
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _count_tshark_conv_rows(pcap_path: Path, proto: str) -> int:
    """Count rows in `tshark -q -z conv,<proto>`."""
    cmd = ["tshark", "-r", str(pcap_path), "-q", "-z", f"conv,{proto}"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    # Data lines look like: "172.28.10.20:41000  <->  172.28.20.10:80  ..."
    return sum(1 for line in proc.stdout.splitlines() if "<->" in line)


def _count_tshark_icmp_pairs(pcap_path: Path) -> int:
    """Count unique ICMP (min_ip, max_ip, id) echo/control conversations via tshark."""
    cmd = [
        "tshark",
        "-r",
        str(pcap_path),
        "-Y",
        "icmp",
        "-T",
        "fields",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "icmp.ident",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    pairs: set[tuple[str, str, str]] = set()
    for line in proc.stdout.splitlines():
        parts = line.strip().split("\t")
        if len(parts) < 2:
            continue
        src, dst = parts[0], parts[1]
        ident = parts[2] if len(parts) >= 3 else ""
        a, b = sorted((src, dst))
        pairs.add((a, b, ident))
    return len(pairs)


def _count_tshark_unique_packets(pcap_path: Path) -> int:
    cmd = ["tshark", "-r", str(pcap_path), "-T", "fields", "-e", "frame.number"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return sum(1 for line in proc.stdout.splitlines() if re.match(r"^\d+$", line.strip()))


def explain_difference(proto: str, zeek_n: int, tshark_n: int) -> str:
    if zeek_n == tshark_n:
        return "exact match"
    if proto == "tcp":
        return (
            "Zeek splits reused 5-tuples on new SYN after FIN/RST or timeout; "
            "tshark conv,tcp aggregates all packets sharing a 5-tuple across the entire file."
        )
    if proto == "udp":
        return (
            "Zeek groups UDP packets by 5-tuple with udp_inactivity_timeout; "
            "tshark conv,udp merges the full capture lifetime."
        )
    if proto == "icmp":
        return (
            "Zeek models ICMP echo/reply pairs using pseudo-ports (type/code) and "
            "icmp_inactivity_timeout; tshark has no native conv,icmp table."
        )
    return "protocol-specific state machine grouping difference"


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare Zeek flow counts vs tshark checks")
    parser.add_argument("--pcap", type=Path, required=True, help="Path to PCAP file")
    args = parser.parse_args()

    if not args.pcap.exists():
        raise SystemExit(f"PCAP not found: {args.pcap}")

    zeek_protos, zeek_logs = count_zeek_flows(args.pcap)
    tshark_counts = {
        "tcp": _count_tshark_conv_rows(args.pcap, "tcp"),
        "udp": _count_tshark_conv_rows(args.pcap, "udp"),
        "icmp": _count_tshark_icmp_pairs(args.pcap),
    }
    pkt_count = _count_tshark_unique_packets(args.pcap)

    report = {
        "pcap": str(args.pcap),
        "packet_count": pkt_count,
        "zeek_log_counts": dict(zeek_logs),
        "reconciliation": {},
    }

    print(f"=== Zeek vs tshark Reconciliation: {args.pcap} ({pkt_count} packets) ===")
    print(f"{'Proto':<8} {'Zeek':>6} {'tshark':>8} {'Delta':>7}  Explanation")
    print("-" * 80)
    for proto in ("tcp", "udp", "icmp"):
        zn = zeek_protos.get(proto, 0)
        tn = tshark_counts.get(proto, 0)
        delta = zn - tn
        explanation = explain_difference(proto, zn, tn)
        report["reconciliation"][proto] = {
            "zeek": zn,
            "tshark": tn,
            "delta": delta,
            "explanation": explanation,
        }
        print(f"{proto:<8} {zn:>6} {tn:>8} {delta:>+7}  {explanation}")

    z_total = sum(zeek_protos.values())
    t_total = sum(tshark_counts.values())
    print("-" * 80)
    print(f"{'TOTAL':<8} {z_total:>6} {t_total:>8} {z_total - t_total:>+7}")
    print(f"Zeek protocol logs emitted: {dict(zeek_logs)}")


if __name__ == "__main__":
    main()
