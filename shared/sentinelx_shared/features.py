"""Zero-leakage flow & window feature extraction shared by ML training and live inference.

IMPORTANT:
- No IP addresses, timestamps, UIDs, or ephemeral source ports are included in FLOW_FEATURE_NAMES.
- Training scripts and the live ML worker MUST import these exact functions so feature skew is zero.
"""

from __future__ import annotations

import math
from collections.abc import Sequence

from sentinelx_shared.schemas import LogType, NormalizedEvent

# Explicit, ordered numeric feature vector used by Isolation Forest, RF, and HistGradientBoosting.
FLOW_FEATURE_NAMES: tuple[str, ...] = (
    "duration",
    "orig_bytes",
    "resp_bytes",
    "total_bytes",
    "orig_pkts",
    "resp_pkts",
    "total_pkts",
    "bytes_ratio",
    "pkts_ratio",
    "bytes_per_pkt",
    "bytes_per_sec",
    "pkts_per_sec",
    "is_tcp",
    "is_udp",
    "is_icmp",
    "is_state_sf",
    "is_state_s0",
    "is_state_rej",
    "is_state_rsto",
    "is_well_known_dst_port",
    "dst_port_bucket_ssh",
    "dst_port_bucket_ftp",
    "dst_port_bucket_http",
    "dst_port_bucket_dns",
    "dst_port_bucket_https",
    "dns_query_len",
    "dns_subdomain_entropy",
    "dns_digit_ratio",
    "dns_label_count",
    "is_syn_only",
)


def _safe_div(num: float, den: float) -> float:
    return num / den if den > 0.0 else 0.0


def extract_flow_features(event: NormalizedEvent) -> dict[str, float]:
    """Extract a deterministic, leakage-free numeric feature dict from one NormalizedEvent."""
    duration = float(event.duration or 0.0)
    orig_bytes = float(event.orig_bytes or 0)
    resp_bytes = float(event.resp_bytes or 0)
    orig_pkts = float(event.orig_pkts or 0)
    resp_pkts = float(event.resp_pkts or 0)
    total_bytes = orig_bytes + resp_bytes
    total_pkts = orig_pkts + resp_pkts

    proto = (event.proto or "").lower()
    state = (event.conn_state or "").upper()
    dst_port = int(event.dst_port or 0)
    history = str(event.details.get("history") or "")

    qm = event.details.get("query_metrics") if event.log_type == LogType.DNS else None
    dns_query_len = float(qm.get("query_len", 0)) if isinstance(qm, dict) else 0.0
    dns_subdomain_entropy = float(qm.get("subdomain_entropy", 0.0)) if isinstance(qm, dict) else 0.0
    dns_digit_ratio = float(qm.get("digit_ratio", 0.0)) if isinstance(qm, dict) else 0.0
    dns_label_count = float(qm.get("label_count", 0)) if isinstance(qm, dict) else 0.0

    dur_eff = max(duration, 1e-3) if total_pkts > 0 else 0.0

    return {
        "duration": duration,
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "total_bytes": total_bytes,
        "orig_pkts": orig_pkts,
        "resp_pkts": resp_pkts,
        "total_pkts": total_pkts,
        "bytes_ratio": _safe_div(orig_bytes, total_bytes),
        "pkts_ratio": _safe_div(orig_pkts, total_pkts),
        "bytes_per_pkt": _safe_div(total_bytes, total_pkts),
        "bytes_per_sec": _safe_div(total_bytes, dur_eff),
        "pkts_per_sec": _safe_div(total_pkts, dur_eff),
        "is_tcp": 1.0 if proto == "tcp" else 0.0,
        "is_udp": 1.0 if proto == "udp" else 0.0,
        "is_icmp": 1.0 if proto == "icmp" else 0.0,
        "is_state_sf": 1.0 if state == "SF" else 0.0,
        "is_state_s0": 1.0 if state == "S0" else 0.0,
        "is_state_rej": 1.0 if state == "REJ" else 0.0,
        "is_state_rsto": 1.0 if state in {"RSTO", "RSTOS0", "RSTR"} else 0.0,
        "is_well_known_dst_port": 1.0 if 0 < dst_port <= 1024 else 0.0,
        "dst_port_bucket_ssh": 1.0 if dst_port == 22 else 0.0,
        "dst_port_bucket_ftp": 1.0 if dst_port in {20, 21} else 0.0,
        "dst_port_bucket_http": 1.0 if dst_port in {80, 8080, 8000} else 0.0,
        "dst_port_bucket_dns": 1.0 if dst_port == 53 else 0.0,
        "dst_port_bucket_https": 1.0 if dst_port in {443, 8443} else 0.0,
        "dns_query_len": dns_query_len,
        "dns_subdomain_entropy": dns_subdomain_entropy,
        "dns_digit_ratio": dns_digit_ratio,
        "dns_label_count": dns_label_count,
        "is_syn_only": 1.0 if history == "S" else 0.0,
    }


def extract_window_features(events: Sequence[NormalizedEvent]) -> dict[str, float]:
    """Compute aggregate behavioral stats for a sliding window of events from a source."""
    if not events:
        return {
            "event_count": 0.0,
            "unique_dst_ips": 0.0,
            "unique_dst_ports": 0.0,
            "syn_only_ratio": 0.0,
            "rej_ratio": 0.0,
            "total_orig_bytes": 0.0,
            "total_resp_bytes": 0.0,
            "iat_mean": 0.0,
            "iat_std": 0.0,
            "iat_cv": 0.0,
        }

    timestamps = sorted(ev.ts.timestamp() for ev in events)
    iats = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
    if iats:
        iat_mean = sum(iats) / len(iats)
        variance = sum((x - iat_mean) ** 2 for x in iats) / len(iats)
        iat_std = math.sqrt(variance)
        iat_cv = iat_std / iat_mean if iat_mean > 0 else 0.0
    else:
        iat_mean = iat_std = iat_cv = 0.0

    n = float(len(events))
    syn_only = sum(1 for e in events if str(e.details.get("history") or "") == "S" or e.conn_state == "S0")
    rej = sum(1 for e in events if (e.conn_state or "").upper() == "REJ")
    return {
        "event_count": n,
        "unique_dst_ips": float(len({e.dst_ip for e in events if e.dst_ip})),
        "unique_dst_ports": float(len({e.dst_port for e in events if e.dst_port is not None})),
        "syn_only_ratio": syn_only / n,
        "rej_ratio": rej / n,
        "total_orig_bytes": float(sum(e.orig_bytes or 0 for e in events)),
        "total_resp_bytes": float(sum(e.resp_bytes or 0 for e in events)),
        "iat_mean": round(iat_mean, 4),
        "iat_std": round(iat_std, 4),
        "iat_cv": round(iat_cv, 4),
    }
