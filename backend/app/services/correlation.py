"""Alert correlation and incident risk scoring.

Pure functions only: no database, no Redis. The service layer turns rows into the
small views below, calls these functions, and writes the result back. That keeps
the grouping rule and the risk formula reviewable and testable on their own, which
matters because the formula is a claim the README makes.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

# --------------------------------------------------------------------------- #
# Attack stages
# --------------------------------------------------------------------------- #
# Canonical progression the correlation engine reasons about. A stage further
# right means the attacker got further, which is what the progression component of
# the risk score measures.
STAGE_ORDER: tuple[str, ...] = ("recon", "access", "dos", "c2", "exfil")
STAGE_LABELS: dict[str, str] = {
    "recon": "Reconnaissance",
    "access": "Initial Access",
    "dos": "Impact",
    "c2": "Command and Control",
    "exfil": "Exfiltration",
    "anomaly": "Anomaly",
}


def stage_rank(stage: str) -> int:
    """Position of a stage in the kill chain; unknown stages sort last."""
    try:
        return STAGE_ORDER.index(stage)
    except ValueError:
        return len(STAGE_ORDER)


def order_stages(stages: set[str] | list[str]) -> list[str]:
    """Distinct stages in kill-chain order, unknown stages dropped from ordering."""
    return sorted({s for s in stages if s}, key=stage_rank)


# --------------------------------------------------------------------------- #
# Risk scoring
# --------------------------------------------------------------------------- #
# Weights sum to 1.0. Every component is normalised to 0-100 first, so the total is
# always 0-100 and each contribution is readable in the UI breakdown.
RISK_WEIGHTS: dict[str, float] = {
    "severity": 0.35,
    "confidence": 0.15,
    "asset_criticality": 0.15,
    "threat_intel": 0.15,
    "progression": 0.20,
}

SEVERITY_SCORE: dict[str, float] = {
    "low": 20.0,
    "medium": 45.0,
    "high": 70.0,
    "critical": 100.0,
}

RISK_FORMULA_VERSION = "1.0"


@dataclass(frozen=True)
class RiskInputs:
    """Everything the formula needs, already reduced to scalars."""

    max_severity: str
    max_confidence: float
    asset_criticality: int  # 1-5
    threat_intel_score: float  # 0-100, 0 when no enrichment is available
    stages: tuple[str, ...]


@dataclass(frozen=True)
class RiskResult:
    total: float
    breakdown: dict[str, object] = field(default_factory=dict)


def _clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))


def compute_risk(inputs: RiskInputs) -> RiskResult:
    """Score an incident 0-100 from severity, confidence, asset value, intel and progress.

    severity          worst alert severity in the incident, mapped to 20/45/70/100
    confidence        highest alert confidence, 0-1 scaled to 0-100
    asset_criticality the targeted asset's 1-5 criticality, scaled to 0-100
    threat_intel      worst threat-intel score seen on the incident's external IPs
    progression       distinct kill-chain stages reached, out of the five canonical
                      stages, scaled to 0-100

    The score is the weighted sum of the five normalised components. It is a
    prioritisation aid, not a probability: a score of 80 does not mean an 80%
    chance of compromise.
    """
    severity_component = SEVERITY_SCORE.get(inputs.max_severity.lower(), SEVERITY_SCORE["medium"])
    confidence_component = _clamp(inputs.max_confidence * 100.0)
    criticality_component = _clamp((max(1, min(5, inputs.asset_criticality)) - 1) / 4.0 * 100.0)
    ti_component = _clamp(inputs.threat_intel_score)
    canonical_stages = [s for s in set(inputs.stages) if s in STAGE_ORDER]
    progression_component = _clamp(len(canonical_stages) / len(STAGE_ORDER) * 100.0)

    raw = {
        "severity": severity_component,
        "confidence": confidence_component,
        "asset_criticality": criticality_component,
        "threat_intel": ti_component,
        "progression": progression_component,
    }
    contributions = {name: round(raw[name] * RISK_WEIGHTS[name], 2) for name in RISK_WEIGHTS}
    total = round(_clamp(sum(contributions.values())), 1)

    return RiskResult(
        total=total,
        breakdown={
            "formula_version": RISK_FORMULA_VERSION,
            "total": total,
            "components": {
                name: {
                    "raw": round(raw[name], 2),
                    "weight": RISK_WEIGHTS[name],
                    "contribution": contributions[name],
                }
                for name in RISK_WEIGHTS
            },
            "inputs": {
                "max_severity": inputs.max_severity,
                "max_confidence": round(inputs.max_confidence, 4),
                "asset_criticality": inputs.asset_criticality,
                "threat_intel_score": round(inputs.threat_intel_score, 2),
                "stages": list(inputs.stages),
            },
        },
    )


# --------------------------------------------------------------------------- #
# Grouping
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class AlertView:
    """The parts of an alert that correlation decisions depend on."""

    alert_id: uuid.UUID
    src_ip: str | None
    dst_ip: str | None
    dst_port: int | None
    severity: str
    confidence: float
    attack_stage: str
    mitre_technique: str | None
    first_seen: datetime
    last_seen: datetime
    ti_score: float = 0.0

    @property
    def hosts(self) -> frozenset[str]:
        return frozenset(ip for ip in (self.src_ip, self.dst_ip) if ip)


@dataclass(frozen=True)
class IncidentView:
    """The parts of an incident that correlation decisions depend on."""

    incident_id: uuid.UUID
    hosts: frozenset[str]
    first_seen: datetime
    last_seen: datetime
    status: str


CLOSED_STATUSES = frozenset({"resolved", "false_positive"})

DEFAULT_CORRELATION_WINDOW_SECONDS = 900


def choose_incident(
    alert: AlertView,
    candidates: list[IncidentView],
    window_seconds: int = DEFAULT_CORRELATION_WINDOW_SECONDS,
) -> uuid.UUID | None:
    """Pick the incident this alert belongs to, or None for a new one.

    Correlation is actor-centric: an alert joins an incident when the alert's
    *source* is already part of that incident and the alert falls inside the
    incident's time window. Sharing only the victim is not enough, because two
    unrelated sources hitting the same host are two cases, not one.

    Alerts with no source address (a SYN flood with spoofed origins is reported
    without one) fall back to host overlap.

    Closed incidents never absorb new alerts. Ties break on host overlap first
    (two shared hosts is a stronger signal than one), then on the most recently
    active incident, so a burst of related alerts keeps landing in the same case
    rather than spawning siblings.
    """
    window = timedelta(seconds=window_seconds)
    alert_hosts = alert.hosts
    if not alert_hosts:
        return None

    best: tuple[int, datetime, uuid.UUID] | None = None
    for candidate in candidates:
        if candidate.status in CLOSED_STATUSES:
            continue

        if alert.src_ip is not None:
            if alert.src_ip not in candidate.hosts:
                continue
        elif not (alert_hosts & candidate.hosts):
            continue

        if alert.first_seen > candidate.last_seen + window:
            continue
        if alert.last_seen < candidate.first_seen - window:
            continue

        overlap = len(alert_hosts & candidate.hosts)
        key = (overlap, candidate.last_seen, candidate.incident_id)
        if best is None or key > best:
            best = key
    return best[2] if best else None


def incident_title(alert: AlertView, ordered_stages: list[str]) -> str:
    """A stable, human title from the traffic the incident actually contains."""
    attacker = alert.src_ip or "unknown source"
    victim = alert.dst_ip or "multiple targets"
    if len(ordered_stages) > 1:
        return f"Multi-stage intrusion from {attacker} against {victim}"
    label = STAGE_LABELS.get(ordered_stages[0], ordered_stages[0]) if ordered_stages else "Alert"
    return f"{label} activity from {attacker} against {victim}"


def primary_pair(alert_views: list[AlertView]) -> tuple[str | None, str | None]:
    """The incident's representative (source, destination) pair.

    The most frequent destination is the asset under attack; the source is the
    address that produced the most alerts against it. Both are counts over real
    alerts, not a guess.
    """
    if not alert_views:
        return None, None
    dst_counts: dict[str, int] = {}
    for view in alert_views:
        if view.dst_ip:
            dst_counts[view.dst_ip] = dst_counts.get(view.dst_ip, 0) + 1
    primary_dst = max(dst_counts, key=lambda ip: dst_counts[ip]) if dst_counts else None

    src_counts: dict[str, int] = {}
    for view in alert_views:
        if view.src_ip and (primary_dst is None or view.dst_ip == primary_dst):
            src_counts[view.src_ip] = src_counts.get(view.src_ip, 0) + 1
    primary_src = max(src_counts, key=lambda ip: src_counts[ip]) if src_counts else None
    return primary_src, primary_dst
