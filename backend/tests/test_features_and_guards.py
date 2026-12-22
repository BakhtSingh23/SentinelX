"""Tests for zero-leakage feature extraction and lab/TI IP safety guards."""

from __future__ import annotations

import json

import pytest

from sentinelx_shared.features import FLOW_FEATURE_NAMES, extract_flow_features, extract_window_features
from sentinelx_shared.ip_guards import (
    LabTargetViolation,
    assert_in_lab_subnets,
    is_public_routable_ip,
)
from sentinelx_shared.schemas import LogType
from sentinelx_shared.zeek_parser import parse_zeek_line


def test_flow_features_exclude_identifiers() -> None:
    forbidden = {"src_ip", "dst_ip", "ts", "timestamp", "uid", "src_port", "event_id"}
    assert forbidden.isdisjoint(set(FLOW_FEATURE_NAMES))

    raw = json.dumps(
        {
            "ts": 1734900010.0,
            "uid": "Cfeat1",
            "id.orig_h": "172.28.10.10",
            "id.orig_p": 45123,
            "id.resp_h": "172.28.20.10",
            "id.resp_p": 22,
            "proto": "tcp",
            "duration": 2.0,
            "orig_bytes": 100,
            "resp_bytes": 300,
            "orig_pkts": 4,
            "resp_pkts": 4,
            "conn_state": "SF",
            "history": "ShAD",
        }
    )
    ev = parse_zeek_line(raw, LogType.CONN).event
    assert ev is not None
    vec = extract_flow_features(ev)
    assert list(vec.keys()) == list(FLOW_FEATURE_NAMES)
    assert vec["total_bytes"] == 400.0
    assert vec["dst_port_bucket_ssh"] == 1.0
    assert vec["bytes_ratio"] == pytest.approx(0.25)


def test_window_features_beaconing_cv() -> None:
    events = []
    for i in range(5):
        raw = json.dumps(
            {
                "ts": 1734900000.0 + i * 10.0,
                "uid": f"Cbeacon{i}",
                "id.orig_h": "172.28.10.10",
                "id.resp_h": "172.28.20.10",
                "id.resp_p": 8080,
                "proto": "tcp",
                "conn_state": "SF",
            }
        )
        ev = parse_zeek_line(raw, LogType.CONN).event
        assert ev is not None
        events.append(ev)
    wf = extract_window_features(events)
    assert wf["event_count"] == 5.0
    assert wf["iat_mean"] == 10.0
    assert wf["iat_cv"] == 0.0  # perfectly periodic beacon


def test_ip_guards_refuse_non_lab_and_private_ti() -> None:
    assert str(assert_in_lab_subnets("172.28.20.10")) == "172.28.20.10"
    assert str(assert_in_lab_subnets("172.28.10.10")) == "172.28.10.10"

    for bad in ("8.8.8.8", "1.1.1.1", "192.168.1.10", "10.0.0.1", "127.0.0.1", "not-an-ip"):
        with pytest.raises(LabTargetViolation):
            assert_in_lab_subnets(bad)

    assert not is_public_routable_ip("172.28.20.10")
    assert not is_public_routable_ip("192.168.1.1")
    assert not is_public_routable_ip("10.0.0.5")
    assert not is_public_routable_ip("127.0.0.1")
    assert is_public_routable_ip("1.1.1.1")
    assert is_public_routable_ip("8.8.8.8")
