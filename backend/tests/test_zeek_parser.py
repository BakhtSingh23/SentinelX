"""Unit tests for the shared Zeek JSON parser covering all 6 log types and malformed input."""

from __future__ import annotations

import json

from sentinelx_shared.schemas import LogType, SourceType
from sentinelx_shared.zeek_parser import parse_zeek_line


def test_parse_conn_log() -> None:
    raw = json.dumps(
        {
            "ts": 1734900000.125,
            "uid": "C1abc2def",
            "id.orig_h": "172.28.10.20",
            "id.orig_p": 41000,
            "id.resp_h": "172.28.20.10",
            "id.resp_p": 80,
            "proto": "tcp",
            "service": "http",
            "duration": 0.42,
            "orig_bytes": 120,
            "resp_bytes": 540,
            "conn_state": "SF",
            "orig_pkts": 5,
            "resp_pkts": 4,
            "history": "ShADadFf",
        }
    )
    res = parse_zeek_line(raw, LogType.CONN, SourceType.PCAP, capture_id="cap-1")
    assert res.ok and res.event is not None
    ev = res.event
    assert ev.log_type == LogType.CONN
    assert ev.source_type == SourceType.PCAP
    assert ev.capture_id == "cap-1"
    assert ev.src_ip == "172.28.10.20"
    assert ev.dst_port == 80
    assert ev.conn_state == "SF"
    assert ev.details["history"] == "ShADadFf"


def test_parse_dns_adds_entropy_metrics() -> None:
    raw = json.dumps(
        {
            "ts": 1734900001.0,
            "uid": "Cdns1",
            "id.orig_h": "172.28.10.10",
            "id.orig_p": 55000,
            "id.resp_h": "172.28.20.10",
            "id.resp_p": 53,
            "proto": "udp",
            "trans_id": 42,
            "query": "a9f8c7d6e5b4a3f29182736455.tunnel.lab.local",
            "qtype_name": "A",
            "rcode_name": "NOERROR",
        }
    )
    res = parse_zeek_line(raw, "dns")
    assert res.ok and res.event is not None
    qm = res.event.details["query_metrics"]
    assert qm["subdomain_entropy"] > 3.5
    assert qm["query_len"] > 30
    assert qm["base_domain"] == "lab.local"


def test_parse_http_ssl_ssh_notice() -> None:
    http = json.dumps(
        {
            "ts": 1734900002.0,
            "uid": "Chttp1",
            "id.orig_h": "172.28.10.20",
            "id.orig_p": 41001,
            "id.resp_h": "172.28.20.10",
            "id.resp_p": 80,
            "trans_depth": 1,
            "method": "POST",
            "uri": "/login",
            "status_code": 401,
        }
    )
    r_http = parse_zeek_line(http, LogType.HTTP)
    assert r_http.ok and r_http.event and r_http.event.details["status_code"] == 401

    ssl = json.dumps(
        {
            "ts": 1734900003.0,
            "uid": "Css1",
            "id.orig_h": "172.28.10.20",
            "id.orig_p": 41002,
            "id.resp_h": "172.28.20.10",
            "id.resp_p": 443,
            "version": "TLSv13",
            "server_name": "victim.lab.local",
        }
    )
    r_ssl = parse_zeek_line(ssl, LogType.SSL)
    assert r_ssl.ok and r_ssl.event and r_ssl.event.details["server_name"] == "victim.lab.local"

    ssh = json.dumps(
        {
            "ts": 1734900004.0,
            "uid": "Cssh1",
            "id.orig_h": "172.28.10.10",
            "id.orig_p": 42001,
            "id.resp_h": "172.28.20.10",
            "id.resp_p": 22,
            "auth_success": False,
            "auth_attempts": 3,
        }
    )
    r_ssh = parse_zeek_line(ssh, LogType.SSH)
    assert r_ssh.ok and r_ssh.event
    assert "inferred" in r_ssh.event.details["auth_inferred_note"].lower()

    notice = json.dumps(
        {
            "ts": 1734900005.0,
            "note": "Scan::Port_Scan",
            "msg": "172.28.10.10 scanned at least 15 unique ports",
            "src": "172.28.10.10",
            "dst": "172.28.20.10",
        }
    )
    r_notice = parse_zeek_line(notice, LogType.NOTICE)
    assert r_notice.ok and r_notice.event
    assert r_notice.event.src_ip == "172.28.10.10"
    assert r_notice.event.details["note"] == "Scan::Port_Scan"


def test_malformed_and_dedup_behavior() -> None:
    assert not parse_zeek_line("{not valid json", LogType.CONN).ok
    assert parse_zeek_line("   ", LogType.CONN).error == "empty_line"
    assert parse_zeek_line("#fields ts uid", LogType.CONN).error == "comment_line"
    assert parse_zeek_line(json.dumps({"uid": "no-ts"}), LogType.CONN).error == "missing_ts"
    assert not parse_zeek_line(json.dumps({"ts": 1734900000.0}), "unknown_type").ok

    line = json.dumps({"ts": 1734900000.5, "uid": "Cdup1", "id.orig_h": "172.28.10.10"})
    a = parse_zeek_line(line, LogType.CONN, SourceType.PCAP, "cap-x")
    b = parse_zeek_line(line, LogType.CONN, SourceType.PCAP, "cap-x")
    assert a.ok and b.ok and a.event and b.event
    assert a.event.event_id == b.event.event_id

    # Round-trip Redis Streams serialization
    serialized = a.event.to_stream_dict()
    rebuilt = type(a.event).from_stream_dict(serialized)
    assert rebuilt == a.event
