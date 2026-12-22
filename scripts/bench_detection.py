"""Measure parse + rule-evaluation throughput on this machine.

Not a lab benchmark: it runs the shipped parser and the shipped rule engine over
generated conn records, with no database and no network in the loop. It answers one
question honestly -- how much per-event CPU the detection path costs.
"""
import json, random, statistics, sys, time
from pathlib import Path

REPO = Path("/workspace/SentinelX")
sys.path.insert(0, str(REPO / "backend"))
sys.path.insert(0, str(REPO / "shared"))

from app.services.rule_engine import RuleEngine
from sentinelx_shared.zeek_parser import parse_zeek_line

random.seed(7)
BASE_TS = 1766000000.0

def conn(i):
    attack = i % 50 == 0
    return {
        "ts": BASE_TS + i * 0.05,
        "uid": f"C{i:08d}",
        "id.orig_h": "172.28.10.10" if attack else "172.28.20.10",
        "id.orig_p": 40000 + (i % 2000),
        "id.resp_h": "172.28.20.10",
        "id.resp_p": (1 + i % 1000) if attack else 443,
        "proto": "tcp",
        "service": None,
        "duration": 0.02,
        "orig_bytes": 120,
        "resp_bytes": 480,
        "conn_state": "SF",
        "orig_pkts": 3,
        "resp_pkts": 4,
    }

N = 20000
lines = [(json.dumps(conn(i)), "conn") for i in range(N)]

engine = RuleEngine(REPO / "rules" / "detections", REPO / "rules" / "allowlists.yml")
print(f"rules loaded: {len(engine.rules)}")

parse_ns, rule_ns = [], []
alerts = 0
start = time.perf_counter()
for raw, log_type in lines:
    t0 = time.perf_counter()
    result = parse_zeek_line(raw, log_type, capture_id=None)
    t1 = time.perf_counter()
    if not result.ok:
        raise SystemExit(f"parse failed: {result.error}")
    fired = engine.process_event(result.event)
    t2 = time.perf_counter()
    parse_ns.append((t1 - t0) * 1e6)
    rule_ns.append((t2 - t1) * 1e6)
    alerts += len(fired)
total = time.perf_counter() - start

def pct(values, p):
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * p))]

print(json.dumps({
    "events": N,
    "alerts_fired": alerts,
    "wall_seconds": round(total, 3),
    "events_per_second": round(N / total, 1),
    "parse_p50_us": round(pct(parse_ns, 0.5), 1),
    "parse_p99_us": round(pct(parse_ns, 0.99), 1),
    "rule_p50_us": round(pct(rule_ns, 0.5), 1),
    "rule_p99_us": round(pct(rule_ns, 0.99), 1),
    "mean_total_us": round(statistics.mean([a + b for a, b in zip(parse_ns, rule_ns)]), 1),
}, indent=2))
