"""Unit tests for all 10 SentinelX YAML detection rules, dedup, and allowlists."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from app.services.rule_engine import RuleEngine, load_playbooks_from_dir
from sentinelx_shared.schemas import LogType
from sentinelx_shared.zeek_parser import parse_zeek_line

RULES_DIR = Path(__file__).resolve().parents[2] / "rules" / "detections"
PLAYBOOKS_DIR = Path(__file__).resolve().parents[2] / "rules" / "playbooks"
BASE_TS = 1734900000.0


def _ev(log_type: LogType, payload: dict[str, object]):
    res = parse_zeek_line(json.dumps(payload), log_type)
    assert res.ok and res.event is not None
    return res.event


def _run(engine: RuleEngine, events: list) -> list:
    fired = []
    for e in events:
        fired.extend(engine.process_event(e))
    return fired


def test_all_rules_and_playbooks_load() -> None:
    engine = RuleEngine(RULES_DIR)
    rule_ids = {r.id for r in engine.rules}
    expected = {
        "rule_port_scan_vertical",
        "rule_port_scan_horizontal",
        "rule_ssh_brute_force",
        "rule_ftp_brute_force",
        "rule_http_brute_force",
        "rule_syn_flood",
        "rule_abnormal_conn_rate",
        "rule_dns_tunneling",
        "rule_c2_beaconing",
        "rule_unusual_outbound_volume",
    }
    assert expected.issubset(rule_ids)
    playbooks = load_playbooks_from_dir(PLAYBOOKS_DIR)
    assert {"recon", "access", "dos", "c2", "exfil"}.issubset(set(playbooks.keys()))


def test_port_scan_vertical_pos_neg() -> None:
    eng = RuleEngine(RULES_DIR)
    pos = [
        _ev(LogType.CONN, {"ts": BASE_TS + i, "uid": f"v{i}", "id.orig_h": "172.28.10.10", "id.resp_h": "172.28.20.10", "id.resp_p": 1000 + i, "proto": "tcp", "conn_state": "S0"})
        for i in range(15)
    ]
    assert "rule_port_scan_vertical" in {a.rule_id for a in _run(eng, pos)}

    eng.reset_state()
    neg = pos[:5]
    assert "rule_port_scan_vertical" not in {a.rule_id for a in _run(eng, neg)}


def test_port_scan_horizontal_pos_neg() -> None:
    eng = RuleEngine(RULES_DIR)
    pos = [
        _ev(LogType.CONN, {"ts": BASE_TS + i, "uid": f"h{i}", "id.orig_h": "172.28.10.10", "id.resp_h": f"172.28.20.{10+i}", "id.resp_p": 22, "proto": "tcp", "conn_state": "S0"})
        for i in range(6)
    ]
    assert "rule_port_scan_horizontal" in {a.rule_id for a in _run(eng, pos)}

    eng.reset_state()
    assert "rule_port_scan_horizontal" not in {a.rule_id for a in _run(eng, pos[:2])}


def test_ssh_ftp_http_brute_force_and_ssh_note() -> None:
    eng = RuleEngine(RULES_DIR)
    ssh_pos = [
        _ev(LogType.SSH, {"ts": BASE_TS + i, "uid": f"s{i}", "id.orig_h": "172.28.10.10", "id.resp_h": "172.28.20.10", "id.resp_p": 22, "proto": "tcp", "auth_success": False})
        for i in range(10)
    ]
    ssh_alerts = [a for a in _run(eng, ssh_pos) if a.rule_id == "rule_ssh_brute_force"]
    assert ssh_alerts
    assert "inferred" in ssh_alerts[0].explanation["inference_note"].lower()

    eng.reset_state()
    ftp_pos = [
        _ev(LogType.CONN, {"ts": BASE_TS + i, "uid": f"f{i}", "id.orig_h": "172.28.10.10", "id.resp_h": "172.28.20.10", "id.resp_p": 21, "proto": "tcp", "conn_state": "SF"})
        for i in range(10)
    ]
    assert "rule_ftp_brute_force" in {a.rule_id for a in _run(eng, ftp_pos)}

    eng.reset_state()
    http_pos = [
        _ev(LogType.HTTP, {"ts": BASE_TS + i, "uid": f"w{i}", "id.orig_h": "172.28.10.10", "id.resp_h": "172.28.20.10", "id.resp_p": 80, "method": "POST", "uri": "/login", "status_code": 401})
        for i in range(9)
    ]
    assert "rule_http_brute_force" in {a.rule_id for a in _run(eng, http_pos)}

    eng.reset_state()
    http_neg = [
        _ev(LogType.HTTP, {"ts": BASE_TS + i, "uid": f"ok{i}", "id.orig_h": "172.28.10.20", "id.resp_h": "172.28.20.10", "id.resp_p": 80, "method": "GET", "uri": "/health", "status_code": 200})
        for i in range(12)
    ]
    assert "rule_http_brute_force" not in {a.rule_id for a in _run(eng, http_neg)}


def test_syn_flood_and_abnormal_rate() -> None:
    eng = RuleEngine(RULES_DIR)
    pos = [
        _ev(LogType.CONN, {"ts": BASE_TS + i * 0.1, "uid": f"syn{i}", "id.orig_h": "172.28.10.10", "id.resp_h": "172.28.20.10", "id.resp_p": 80, "proto": "tcp", "conn_state": "S0"})
        for i in range(65)
    ]
    fired = {a.rule_id for a in _run(eng, pos)}
    assert "rule_syn_flood" in fired
    assert "rule_abnormal_conn_rate" in fired

    eng.reset_state()
    neg = pos[:10]
    neg_fired = {a.rule_id for a in _run(eng, neg)}
    assert "rule_syn_flood" not in neg_fired
    assert "rule_abnormal_conn_rate" not in neg_fired


def test_dns_tunneling_pos_neg() -> None:
    eng = RuleEngine(RULES_DIR)
    pos = []
    for i in range(8):
        h = hashlib.sha256(f"chunk-{i}".encode()).hexdigest()[:32]
        pos.append(
            _ev(LogType.DNS, {"ts": BASE_TS + i, "uid": f"d{i}", "id.orig_h": "172.28.10.10", "id.resp_h": "172.28.20.10", "id.resp_p": 53, "proto": "udp", "trans_id": i, "query": f"{h}.c2.lab.local"})
        )
    assert "rule_dns_tunneling" in {a.rule_id for a in _run(eng, pos)}

    eng.reset_state()
    neg = [
        _ev(LogType.DNS, {"ts": BASE_TS + i, "uid": f"dn{i}", "id.orig_h": "172.28.10.20", "id.resp_h": "172.28.20.10", "id.resp_p": 53, "proto": "udp", "trans_id": i, "query": f"host{i}.lab.local"})
        for i in range(10)
    ]
    assert "rule_dns_tunneling" not in {a.rule_id for a in _run(eng, neg)}


def test_c2_beaconing_pos_neg() -> None:
    eng = RuleEngine(RULES_DIR)
    pos = [
        _ev(LogType.CONN, {"ts": BASE_TS + i * 5.0, "uid": f"b{i}", "id.orig_h": "172.28.10.10", "id.resp_h": "172.28.20.10", "id.resp_p": 8443, "proto": "tcp", "conn_state": "SF"})
        for i in range(7)
    ]
    assert "rule_c2_beaconing" in {a.rule_id for a in _run(eng, pos)}

    eng.reset_state()
    offsets = [0.0, 2.0, 11.5, 13.0, 31.0, 34.5, 40.0]
    neg = [
        _ev(LogType.CONN, {"ts": BASE_TS + off, "uid": f"bn{i}", "id.orig_h": "172.28.10.20", "id.resp_h": "172.28.20.10", "id.resp_p": 8443, "proto": "tcp", "conn_state": "SF"})
        for i, off in enumerate(offsets)
    ]
    assert "rule_c2_beaconing" not in {a.rule_id for a in _run(eng, neg)}


def test_outbound_volume_and_allowlist_suppression() -> None:
    eng = RuleEngine(RULES_DIR)
    pos = [
        _ev(LogType.CONN, {"ts": BASE_TS + i, "uid": f"ex{i}", "id.orig_h": "172.28.10.10", "id.resp_h": "172.28.20.10", "id.resp_p": 9000, "proto": "tcp", "orig_bytes": 150000})
        for i in range(5)
    ]
    alerts = [a for a in _run(eng, pos) if a.rule_id == "rule_unusual_outbound_volume"]
    assert alerts and not alerts[0].suppressed

    # Verify allowlist suppresses cleanly
    eng.reset_state()
    suppressed = [
        a
        for e in pos
        for a in eng.process_event(e, extra_allowlist=[{"entry_type": "ip", "value": "172.28.10.10", "rule_id": "rule_unusual_outbound_volume"}])
        if a.rule_id == "rule_unusual_outbound_volume"
    ]
    assert suppressed and suppressed[0].suppressed
