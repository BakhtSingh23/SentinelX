"""Verify all SentinelX YAML rules against positive and negative PCAPs using REAL Zeek."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path

from app.services.rule_engine import RuleEngine
from sentinelx_shared.schemas import LOG_TYPES, SourceType
from sentinelx_shared.zeek_parser import parse_zeek_line

RULE_PCAP_MAP: list[tuple[str, str, str]] = [
    ("rule_port_scan_vertical", "port_scan_vertical_pos.pcap", "port_scan_vertical_neg.pcap"),
    ("rule_port_scan_horizontal", "port_scan_horizontal_pos.pcap", "port_scan_horizontal_neg.pcap"),
    ("rule_ssh_brute_force", "brute_force_ssh_pos.pcap", "brute_force_ssh_neg.pcap"),
    ("rule_ftp_brute_force", "brute_force_ftp_pos.pcap", "brute_force_ftp_neg.pcap"),
    ("rule_http_brute_force", "brute_force_http_pos.pcap", "brute_force_http_neg.pcap"),
    ("rule_syn_flood", "syn_flood_pos.pcap", "syn_flood_neg.pcap"),
    ("rule_abnormal_conn_rate", "abnormal_conn_rate_pos.pcap", "abnormal_conn_rate_neg.pcap"),
    ("rule_dns_tunneling", "dns_tunneling_pos.pcap", "dns_tunneling_neg.pcap"),
    ("rule_c2_beaconing", "c2_beaconing_pos.pcap", "c2_beaconing_neg.pcap"),
    ("rule_unusual_outbound_volume", "unusual_outbound_volume_pos.pcap", "unusual_outbound_volume_neg.pcap"),
]


def evaluate_pcap(engine: RuleEngine, pcap_path: Path) -> set[str]:
    engine.reset_state()
    tmp_dir = Path(tempfile.mkdtemp(prefix="zeek_rule_"))
    try:
        subprocess.run(
            ["zeek", "-C", "-r", str(pcap_path), "LogAscii::use_json=T"],
            cwd=tmp_dir,
            capture_output=True,
            text=True,
            check=True,
        )
        events = []
        for lt in LOG_TYPES:
            lf = tmp_dir / f"{lt}.log"
            if not lf.exists():
                continue
            with lf.open("r", encoding="utf-8") as fh:
                for line in fh:
                    res = parse_zeek_line(line, lt, SourceType.PCAP, capture_id=pcap_path.stem)
                    if res.ok and res.event is not None:
                        events.append(res.event)
        events.sort(key=lambda e: e.ts)
        fired: set[str] = set()
        for ev in events:
            for alert in engine.process_event(ev):
                fired.add(alert.rule_id)
        return fired
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pcap-dir", type=Path, default=Path("/app/lab/pcaps/rules"))
    parser.add_argument("--rules-dir", type=Path, default=Path("/app/rules/detections"))
    args = parser.parse_args()

    engine = RuleEngine(args.rules_dir)
    failures = 0
    print(f"{'Rule ID':<32} {'POS':<8} {'NEG':<8} Status")
    print("-" * 68)
    for rule_id, pos_name, neg_name in RULE_PCAP_MAP:
        pos_fired = evaluate_pcap(engine, args.pcap_dir / pos_name)
        neg_fired = evaluate_pcap(engine, args.pcap_dir / neg_name)
        pos_ok = rule_id in pos_fired
        neg_ok = rule_id not in neg_fired
        status = "PASS" if (pos_ok and neg_ok) else "FAIL"
        if status == "FAIL":
            failures += 1
        print(f"{rule_id:<32} {str(pos_ok):<8} {str(neg_ok):<8} {status}")
        if not pos_ok:
            print(f"   -> POS did NOT fire {rule_id} (fired={sorted(pos_fired)})")
        if not neg_ok:
            print(f"   -> NEG FALSELY fired {rule_id} (fired={sorted(neg_fired)})")

    if failures:
        raise SystemExit(f"{failures} rule PCAP checks failed")
    print(f"\nALL {len(RULE_PCAP_MAP)}/{len(RULE_PCAP_MAP)} RULES PASSED POSITIVE & NEGATIVE ZEEK PCAP TESTS!")


if __name__ == "__main__":
    main()
