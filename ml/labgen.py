"""Generate labelled lab captures for ML training.

This is the repo's own traffic generator, not a public dataset. It emits the same
Zeek records the lab produces, with the attack class known by construction, so the
training pipeline can be exercised end to end without downloading CIC-IDS2017.

Every capture is a *session*: one attack class plus benign background traffic, with
its own random seed. Sessions, not individual flows, are the unit of splitting, so
a model cannot learn from the same capture it is tested on.

The feature vector is produced by ``sentinelx_shared.features.extract_flow_features``
— the same function live inference calls — so training and serving cannot drift.
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass

from sentinelx_shared.schemas import LogType

ATTACKER = "172.28.10.10"
VICTIM = "172.28.20.10"
BENIGN = "172.28.10.20"

ATTACK_CLASSES = (
    "benign",
    "port_scan",
    "brute_force",
    "c2_beacon",
    "exfil",
    "dns_tunnel",
)

BASE_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993,
              995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8080, 8443,
              9000, 9200, 11211, 27017, 50000]


@dataclass(frozen=True)
class Record:
    log_type: LogType
    payload: dict
    label: str
    session: str


def _conn(ts: float, uid: str, src: str, dst: str, dport: int, sport: int, state: str,
          proto: str = "tcp", service: str | None = None, orig_bytes: int = 0,
          resp_bytes: int = 0, duration: float = 0.0, history: str = "") -> dict:
    record = {
        "ts": ts, "uid": uid, "id.orig_h": src, "id.orig_p": sport,
        "id.resp_h": dst, "id.resp_p": dport, "proto": proto,
        "duration": duration, "orig_bytes": orig_bytes, "resp_bytes": resp_bytes,
        "conn_state": state,
        # Derived from the record, not from the global RNG: a capture must be
        # byte-identical for a given seed, or the dataset digest is meaningless.
        "orig_pkts": max(1, orig_bytes // 1400) + (len(uid) % 3),
        "resp_pkts": max(1, resp_bytes // 1400) + (len(uid) % 2),
        "history": history,
    }
    if service:
        record["service"] = service
    return record


def _benign(rng: random.Random, base_ts: float, count: int) -> list[tuple[LogType, dict, str]]:
    """Background traffic, including a health-check sweep that looks scan-ish.

    The sweep is deliberate: without authorised traffic that resembles an attack,
    every classifier scores 1.000 and the metrics say nothing.
    """
    out: list[tuple[LogType, dict, str]] = []
    if rng.random() < 0.6:
        for i, port in enumerate(rng.sample([80, 443, 8080, 22, 9000, 8443], rng.randint(4, 6))):
            out.append((LogType.CONN, _conn(
                base_ts + rng.uniform(0, 30), f"Cmon{i}", BENIGN, VICTIM, port,
                rng.randint(40000, 60000), rng.choice(["SF", "S0"]),
                orig_bytes=rng.randint(0, 400), resp_bytes=rng.randint(0, 900),
                duration=rng.uniform(0.0, 0.2), history=rng.choice(["ShADadFf", "S"])), "benign"))
    for i in range(count):
        ts = base_ts + rng.uniform(0, 120)
        kind = rng.choices(["http", "dns", "https"], weights=[6, 3, 1])[0]
        if kind == "dns":
            out.append((LogType.DNS, {
                "ts": ts, "uid": f"Cb{i}", "id.orig_h": BENIGN, "id.orig_p": rng.randint(40000, 60000),
                "id.resp_h": VICTIM, "id.resp_p": 53, "proto": "udp", "trans_id": i,
                "query": rng.choice(["intranet.lab.local", "docs.lab.local", "status.lab.local", "api.lab.local"]),
                "qtype_name": "A", "rcode_name": "NOERROR",
            }, "benign"))
        elif kind == "https":
            out.append((LogType.CONN, _conn(
                ts, f"Cb{i}", BENIGN, VICTIM, 443, rng.randint(40000, 60000), "SF",
                orig_bytes=rng.randint(600, 2400), resp_bytes=rng.randint(4000, 60000),
                duration=rng.uniform(0.05, 2.0), history="ShADadFf"), "benign"))
        else:
            out.append((LogType.CONN, _conn(
                ts, f"Cb{i}", BENIGN, VICTIM, rng.choice([80, 8080]), rng.randint(40000, 60000), "SF",
                service="http", orig_bytes=rng.randint(180, 900), resp_bytes=rng.randint(400, 3200),
                duration=rng.uniform(0.01, 0.3), history="ShADadFf"), "benign"))
            out.append((LogType.HTTP, {
                "ts": ts + 0.01, "uid": f"Cb{i}", "id.orig_h": BENIGN, "id.orig_p": rng.randint(40000, 60000),
                "id.resp_h": VICTIM, "id.resp_p": 80, "trans_depth": 1, "method": "GET",
                "host": "victim-lab", "uri": rng.choice(["/", "/health", "/static/app.js"]),
                "version": "1.1", "status_code": 200, "status_msg": "OK",
                "response_body_len": rng.randint(200, 2000),
            }, "benign"))
    return out


def _port_scan(rng: random.Random, base_ts: float) -> list[tuple[LogType, dict, str]]:
    out = []
    ports = rng.sample(BASE_PORTS, rng.randint(14, 26))
    for i, port in enumerate(ports):
        out.append((LogType.CONN, _conn(
            base_ts + i * rng.uniform(0.05, 0.25), f"Cs{i}", ATTACKER, VICTIM, port,
            rng.randint(40000, 60000), rng.choice(["S0", "S0", "REJ"]), history="S"), "port_scan"))
    for i in range(rng.randint(5, 8)):
        out.append((LogType.CONN, _conn(
            base_ts + 3 + i * 0.2, f"Ch{i}", ATTACKER, f"172.28.20.{10 + i}", 22,
            rng.randint(40000, 60000), "S0", history="S"), "port_scan"))
    return out


def _brute_force(rng: random.Random, base_ts: float) -> list[tuple[LogType, dict, str]]:
    out = []
    attempts = rng.randint(9, 16)
    target = rng.choice(["ssh", "http", "ftp"])
    for i in range(attempts):
        ts = base_ts + i * rng.uniform(0.7, 1.4)
        if target == "ssh":
            port, service = 22, "ssh"
            out.append((LogType.CONN, _conn(ts, f"Cbf{i}", ATTACKER, VICTIM, port,
                                            rng.randint(40000, 60000), "SF", service=service,
                                            orig_bytes=rng.randint(3200, 4600),
                                            resp_bytes=rng.randint(3800, 5200),
                                            duration=rng.uniform(0.4, 1.2), history="ShADadFf"),
                        "brute_force"))
            out.append((LogType.SSH, {
                "ts": ts + 0.4, "uid": f"Cbf{i}", "id.orig_h": ATTACKER,
                "id.orig_p": rng.randint(40000, 60000), "id.resp_h": VICTIM, "id.resp_p": 22,
                "version": 2, "auth_success": False, "auth_attempts": 1,
                "direction": "INBOUND", "client": "SSH-2.0-Paramiko_3.4",
                "server": "SSH-2.0-OpenSSH_9.6p1",
            }, "brute_force"))
        elif target == "http":
            out.append((LogType.CONN, _conn(ts, f"Cbf{i}", ATTACKER, VICTIM, 80,
                                            rng.randint(40000, 60000), "SF", service="http",
                                            orig_bytes=rng.randint(380, 520),
                                            resp_bytes=rng.randint(220, 340),
                                            duration=0.03, history="ShADadFf"), "brute_force"))
            out.append((LogType.HTTP, {
                "ts": ts + 0.01, "uid": f"Cbf{i}", "id.orig_h": ATTACKER,
                "id.orig_p": rng.randint(40000, 60000), "id.resp_h": VICTIM, "id.resp_p": 80,
                "trans_depth": 1, "method": "POST", "host": "victim-lab", "uri": "/login",
                "version": "1.1", "status_code": 401, "status_msg": "Unauthorized",
                "request_body_len": 48, "response_body_len": 260,
            }, "brute_force"))
        else:
            out.append((LogType.CONN, _conn(ts, f"Cbf{i}", ATTACKER, VICTIM, 21,
                                            rng.randint(40000, 60000), "SF", service="ftp",
                                            orig_bytes=rng.randint(90, 160),
                                            resp_bytes=rng.randint(120, 220),
                                            duration=rng.uniform(0.2, 0.9), history="ShADadFf"),
                        "brute_force"))
    return out


def _c2_beacon(rng: random.Random, base_ts: float) -> list[tuple[LogType, dict, str]]:
    out = []
    interval = rng.uniform(4.0, 12.0)
    for i in range(rng.randint(7, 14)):
        out.append((LogType.CONN, _conn(
            base_ts + i * interval + rng.uniform(-0.12, 0.12), f"Cc2{i}", ATTACKER, VICTIM,
            rng.choice([8443, 8080]), rng.randint(40000, 60000), "SF",
            orig_bytes=rng.randint(140, 260), resp_bytes=rng.randint(100, 220),
            duration=0.02, history="ShADadFf"), "c2_beacon"))
    return out


def _exfil(rng: random.Random, base_ts: float) -> list[tuple[LogType, dict, str]]:
    out = []
    for i in range(rng.randint(2, 5)):
        out.append((LogType.CONN, _conn(
            base_ts + i * rng.uniform(0.4, 1.2), f"Cex{i}", ATTACKER, VICTIM, 9000,
            rng.randint(40000, 60000), "SF",
            orig_bytes=rng.randint(300_000, 900_000), resp_bytes=rng.randint(60, 200),
            duration=rng.uniform(0.4, 1.6), history="ShADadFf"), "exfil"))
    return out


def _dns_tunnel(rng: random.Random, base_ts: float) -> list[tuple[LogType, dict, str]]:
    out = []
    for i in range(rng.randint(7, 14)):
        digest = hashlib.sha256(f"{rng.random()}-{i}".encode()).hexdigest()[: rng.randint(24, 40)]
        out.append((LogType.DNS, {
            "ts": base_ts + i * rng.uniform(1.2, 3.0), "uid": f"Cdt{i}",
            "id.orig_h": ATTACKER, "id.orig_p": rng.randint(40000, 60000),
            "id.resp_h": VICTIM, "id.resp_p": 53, "proto": "udp", "trans_id": i,
            "query": f"{digest}.{rng.choice(['exfil', 't', 'sync'])}.lab.local",
            "qtype_name": "A", "rcode_name": "NOERROR",
        }, "dns_tunnel"))
    return out


_GENERATORS = {
    "port_scan": _port_scan,
    "brute_force": _brute_force,
    "c2_beacon": _c2_beacon,
    "exfil": _exfil,
    "dns_tunnel": _dns_tunnel,
}


def generate_session(attack: str, seed: int) -> list[Record]:
    """One capture: benign background plus one attack class (or benign only)."""
    rng = random.Random(seed)
    session = f"{attack}-{seed}"
    base_ts = 1_766_000_000.0 + seed * 1_000

    records: list[tuple[LogType, dict, str]] = []
    records.extend(_benign(rng, base_ts, rng.randint(30, 60)))
    if attack != "benign":
        records.extend(_GENERATORS[attack](rng, base_ts + rng.uniform(20, 40)))

    records.sort(key=lambda item: item[1]["ts"])
    return [Record(log_type, payload, label, session) for log_type, payload, label in records]
