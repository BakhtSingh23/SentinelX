"""Pure YAML-driven, stateful rule-based intrusion detection engine.

Zero DB/Redis imports so every rule can be evaluated deterministically in unit tests,
against replayed PCAPs, and inside the live streaming `rule_worker`.
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from sentinelx_shared.schemas import LogType, NormalizedEvent


class MitreMapping(BaseModel):
    model_config = ConfigDict(extra="ignore")
    tactic: str = "Unknown"
    technique: str = "T0000"


class DetectionRule(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    enabled: bool = True
    severity: str = Field(..., pattern="^(low|medium|high|critical)$")
    attack_stage: str = "anomaly"
    mitre: MitreMapping = Field(default_factory=MitreMapping)
    log_types: list[str]
    window_seconds: int = Field(..., ge=1, le=86400)
    cooldown_seconds: int = Field(default=60, ge=0, le=86400)
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    detection: dict[str, Any]
    description: str = ""
    source_file: str | None = None


class RuleAlertCandidate(BaseModel):
    """Alert emitted by the rule engine before DB persistence."""

    dedup_key: str
    engine: str = "rule"
    rule_id: str
    rule_name: str
    severity: str
    confidence: float
    attack_stage: str
    mitre_tactic: str
    mitre_technique: str
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    first_seen: datetime
    last_seen: datetime
    suppressed: bool = False
    explanation: dict[str, Any] = Field(default_factory=dict)
    related_event_ids: list[str] = Field(default_factory=list)


def load_rules_from_dir(rules_dir: Path) -> list[DetectionRule]:
    """Load and validate all YAML rule files from a directory."""
    if not rules_dir.exists():
        return []
    rules: list[DetectionRule] = []
    for path in sorted(rules_dir.glob("*.y*ml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not raw or not isinstance(raw, dict):
            continue
        raw["source_file"] = str(path)
        rules.append(DetectionRule.model_validate(raw))
    return rules


def load_allowlist_file(allowlist_path: Path) -> list[dict[str, Any]]:
    if not allowlist_path.exists():
        return []
    data = yaml.safe_load(allowlist_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return []
    entries = data.get("entries") or []
    return [e for e in entries if isinstance(e, dict)]


def load_playbooks_from_dir(playbooks_dir: Path) -> dict[str, dict[str, Any]]:
    if not playbooks_dir.exists():
        return {}
    result: dict[str, dict[str, Any]] = {}
    for path in sorted(playbooks_dir.glob("*.y*ml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict) and raw.get("category"):
            result[str(raw["category"])] = raw
    return result


def _get_field(event: NormalizedEvent, field: str) -> Any:
    if hasattr(event, field):
        return getattr(event, field)
    return event.details.get(field)


def _matches_filter(event: NormalizedEvent, match: dict[str, Any]) -> bool:
    if not match:
        return True

    if "dst_port" in match and event.dst_port != int(match["dst_port"]):
        return False
    if "dst_port_in" in match and event.dst_port not in {int(p) for p in match["dst_port_in"]}:
        return False
    if "proto_in" in match:
        allowed = {str(p).lower() for p in match["proto_in"]}
        if (event.proto or "").lower() not in allowed:
            return False
    if "conn_state_in" in match:
        allowed = {str(s).upper() for s in match["conn_state_in"]}
        if (event.conn_state or "").upper() not in allowed:
            return False
    if "method_in" in match:
        allowed = {str(m).upper() for m in match["method_in"]}
        if str(event.details.get("method") or "").upper() not in allowed:
            return False
    if "status_code_in" in match:
        allowed = {int(c) for c in match["status_code_in"]}
        code = event.details.get("status_code")
        if code is None or int(code) not in allowed:
            return False
    if "uri_contains_any" in match:
        uri = str(event.details.get("uri") or "").lower()
        needles = [str(n).lower() for n in match["uri_contains_any"]]
        if not any(n in uri for n in needles):
            return False
    return True


def _compute_dedup_key(rule_id: str, group_vals: tuple[Any, ...]) -> str:
    raw = f"{rule_id}|" + "|".join("" if v is None else str(v) for v in group_vals)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def is_suppressed_by_allowlist(
    candidate: RuleAlertCandidate,
    allowlist_entries: list[dict[str, Any]],
) -> bool:
    for entry in allowlist_entries:
        rule_filter = entry.get("rule_id")
        if rule_filter and rule_filter != candidate.rule_id:
            continue
        etype = str(entry.get("type") or entry.get("entry_type") or "").lower()
        value = str(entry.get("value") or "").strip()
        if not value:
            continue
        if etype == "ip" and candidate.src_ip == value:
            return True
        if etype == "cidr" and candidate.src_ip:
            try:
                if ipaddress.ip_address(candidate.src_ip) in ipaddress.ip_network(value, strict=False):
                    return True
            except ValueError:
                continue
    return False


class RuleEngine:
    """Stateful sliding-window evaluator for SentinelX YAML rules."""

    def __init__(
        self,
        rules_dir: Path,
        allowlist_path: Path | None = None,
    ) -> None:
        self.rules_dir = rules_dir
        self.allowlist_path = allowlist_path
        self.rules: list[DetectionRule] = []
        self.allowlist: list[dict[str, Any]] = []
        # (rule_id, group_key_tuple) -> deque of NormalizedEvent (ordered by ts)
        self._windows: dict[tuple[str, tuple[Any, ...]], deque[NormalizedEvent]] = defaultdict(deque)
        # dedup_key -> last emission timestamp (epoch seconds)
        self._last_fired: dict[str, float] = {}
        self.reload()

    def reload(self) -> int:
        self.rules = load_rules_from_dir(self.rules_dir)
        self.allowlist = load_allowlist_file(self.allowlist_path) if self.allowlist_path else []
        return len(self.rules)

    def reset_state(self) -> None:
        self._windows.clear()
        self._last_fired.clear()

    def process_event(
        self,
        event: NormalizedEvent,
        extra_allowlist: list[dict[str, Any]] | None = None,
    ) -> list[RuleAlertCandidate]:
        """Evaluate one NormalizedEvent against all enabled rules and return fired alerts."""
        alerts: list[RuleAlertCandidate] = []
        ev_ts = event.ts.timestamp()
        ev_lt = event.log_type.value if isinstance(event.log_type, LogType) else str(event.log_type)
        combined_allowlist = self.allowlist + (extra_allowlist or [])

        for rule in self.rules:
            if not rule.enabled:
                continue
            if ev_lt not in rule.log_types:
                continue

            det = rule.detection
            match = det.get("match") or {}
            if not _matches_filter(event, match):
                continue

            group_fields = det.get("group_by") or ["src_ip", "dst_ip"]
            group_vals = tuple(_get_field(event, f) for f in group_fields)
            # Require at least one non-null group key to avoid meaningless global buckets.
            if all(v is None or v == "" for v in group_vals):
                continue

            win_key = (rule.id, group_vals)
            window = self._windows[win_key]
            window.append(event)

            cutoff = ev_ts - rule.window_seconds
            while window and window[0].ts.timestamp() < cutoff:
                window.popleft()

            # Keep memory bounded on huge bursts.
            if len(window) > 5000:
                window.popleft()

            explanation = self._evaluate_window(rule, window)
            if explanation is None:
                continue

            dedup_key = _compute_dedup_key(rule.id, group_vals)
            last_ts = self._last_fired.get(dedup_key)
            if last_ts is not None and (ev_ts - last_ts) < rule.cooldown_seconds:
                continue
            self._last_fired[dedup_key] = ev_ts

            src_ip = event.src_ip
            dst_ip = event.dst_ip
            dst_port = event.dst_port
            if det.get("type") == "threshold_count" and group_fields == ["dst_ip", "dst_port"]:
                # For SYN floods targeting a host/port, source may vary across spoofed IPs.
                unique_srcs = {e.src_ip for e in window if e.src_ip}
                if len(unique_srcs) > 1:
                    src_ip = None
                    explanation["unique_src_ips"] = len(unique_srcs)

            if det.get("infer_success_note"):
                explanation["inference_note"] = str(det["infer_success_note"])

            first_seen = min(e.ts for e in window)
            last_seen = max(e.ts for e in window)
            related_ids = [e.event_id for e in list(window)[-25:]]

            candidate = RuleAlertCandidate(
                dedup_key=dedup_key,
                rule_id=rule.id,
                rule_name=rule.name,
                severity=rule.severity,
                confidence=rule.confidence,
                attack_stage=rule.attack_stage,
                mitre_tactic=rule.mitre.tactic,
                mitre_technique=rule.mitre.technique,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                first_seen=first_seen if first_seen.tzinfo else first_seen.replace(tzinfo=timezone.utc),
                last_seen=last_seen if last_seen.tzinfo else last_seen.replace(tzinfo=timezone.utc),
                explanation=explanation,
                related_event_ids=related_ids,
            )
            candidate.suppressed = is_suppressed_by_allowlist(candidate, combined_allowlist)
            alerts.append(candidate)

        return alerts

    def _evaluate_window(
        self,
        rule: DetectionRule,
        window: deque[NormalizedEvent],
    ) -> dict[str, Any] | None:
        det = rule.detection
        dtype = str(det.get("type") or "")

        if dtype == "threshold_count":
            threshold = int(det.get("threshold", 10))
            if len(window) >= threshold:
                return {
                    "detection_type": "threshold_count",
                    "observed_count": len(window),
                    "threshold": threshold,
                    "window_seconds": rule.window_seconds,
                    "summary": f"{len(window)} matching events in {rule.window_seconds}s (threshold {threshold})",
                }
            return None

        if dtype == "distinct_count":
            distinct_field = str(det.get("distinct_field", "dst_port"))
            threshold = int(det.get("threshold", 10))
            values = {_get_field(e, distinct_field) for e in window}
            values.discard(None)
            values.discard("")
            if len(values) >= threshold:
                sample = sorted(str(v) for v in values)[:15]
                return {
                    "detection_type": "distinct_count",
                    "distinct_field": distinct_field,
                    "observed_distinct": len(values),
                    "threshold": threshold,
                    "window_seconds": rule.window_seconds,
                    "sample_values": sample,
                    "summary": f"{len(values)} unique {distinct_field} values in {rule.window_seconds}s (threshold {threshold})",
                }
            return None

        if dtype == "dns_tunnel":
            min_queries = int(det.get("min_queries", 6))
            min_len = int(det.get("min_query_len", 35))
            min_ent = float(det.get("min_subdomain_entropy", 3.3))
            min_uniq = int(det.get("min_unique_subdomains", 5))
            suspicious_subdomains: set[str] = set()
            max_ent = 0.0
            max_len = 0
            hits = 0
            sample_queries: list[str] = []
            for e in window:
                qm = e.details.get("query_metrics")
                query = str(e.details.get("query") or "")
                if not isinstance(qm, dict):
                    continue
                qlen = int(qm.get("query_len", 0))
                sent = float(qm.get("subdomain_entropy", 0.0))
                sub = str(qm.get("subdomain") or "")
                if qlen >= min_len and sent >= min_ent:
                    hits += 1
                    if sub:
                        suspicious_subdomains.add(sub)
                    max_ent = max(max_ent, sent)
                    max_len = max(max_len, qlen)
                    if len(sample_queries) < 5 and query:
                        sample_queries.append(query)
            if hits >= min_queries and len(suspicious_subdomains) >= min_uniq:
                return {
                    "detection_type": "dns_tunnel",
                    "suspicious_queries": hits,
                    "unique_subdomains": len(suspicious_subdomains),
                    "max_subdomain_entropy": round(max_ent, 4),
                    "max_query_len": max_len,
                    "thresholds": {
                        "min_queries": min_queries,
                        "min_query_len": min_len,
                        "min_subdomain_entropy": min_ent,
                        "min_unique_subdomains": min_uniq,
                    },
                    "sample_queries": sample_queries,
                    "summary": (
                        f"{hits} high-entropy DNS queries ({len(suspicious_subdomains)} unique subdomains, "
                        f"max entropy {max_ent:.2f}) in {rule.window_seconds}s"
                    ),
                }
            return None

        if dtype == "beacon_regularity":
            min_conns = int(det.get("min_connections", 6))
            min_mean = float(det.get("min_mean_interval_seconds", 1.5))
            max_mean = float(det.get("max_mean_interval_seconds", 60.0))
            max_cv = float(det.get("max_cv", 0.18))
            if len(window) < min_conns:
                return None
            timestamps = sorted(e.ts.timestamp() for e in window)
            iats = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
            mean_iat = sum(iats) / len(iats)
            if mean_iat < min_mean or mean_iat > max_mean:
                return None
            variance = sum((x - mean_iat) ** 2 for x in iats) / len(iats)
            std_iat = math.sqrt(variance)
            cv = std_iat / mean_iat if mean_iat > 0 else 1.0
            if cv <= max_cv:
                return {
                    "detection_type": "beacon_regularity",
                    "connection_count": len(window),
                    "mean_interval_seconds": round(mean_iat, 3),
                    "std_interval_seconds": round(std_iat, 3),
                    "coefficient_of_variation": round(cv, 4),
                    "max_cv": max_cv,
                    "summary": (
                        f"{len(window)} periodic connections avg {mean_iat:.2f}s apart "
                        f"(jitter CV={cv:.3f} <= {max_cv})"
                    ),
                }
            return None

        if dtype == "byte_sum":
            byte_field = str(det.get("byte_field", "orig_bytes"))
            threshold_bytes = int(det.get("threshold_bytes", 524_288))
            total = sum(int(_get_field(e, byte_field) or 0) for e in window)
            if total >= threshold_bytes:
                return {
                    "detection_type": "byte_sum",
                    "byte_field": byte_field,
                    "observed_bytes": total,
                    "threshold_bytes": threshold_bytes,
                    "connection_count": len(window),
                    "window_seconds": rule.window_seconds,
                    "summary": (
                        f"{total:,} outbound bytes ({byte_field}) across {len(window)} flows "
                        f"in {rule.window_seconds}s (threshold {threshold_bytes:,})"
                    ),
                }
            return None

        return None
