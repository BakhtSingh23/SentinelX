"""Incident persistence: grouping alerts, recomputing risk, timeline and graph.

This layer owns every write to the incident tables. The grouping rule and the risk
formula live in ``services/correlation.py`` as pure functions; this module supplies
them with database-backed views and stores the result.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.base import IncidentStatus, LogTypeEnum, Severity
from app.models.tables import (
    Alert,
    Asset,
    AuditLog,
    Incident,
    IncidentAlert,
    IncidentNote,
    PlaybookItem,
    User,
    ZeekEvent,
)
from app.services.correlation import (
    DEFAULT_CORRELATION_WINDOW_SECONDS,
    AlertView,
    IncidentView,
    RiskInputs,
    choose_incident,
    compute_risk,
    incident_title,
    order_stages,
    primary_pair,
)

# Lifecycle from the build prompt: New -> Triaged -> Investigating -> Contained ->
# Resolved / False Positive. Closed states are terminal: a new alert on the same
# hosts opens a fresh incident instead of reopening a closed case.
ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    IncidentStatus.NEW.value: {IncidentStatus.TRIAGED.value, IncidentStatus.FALSE_POSITIVE.value},
    IncidentStatus.TRIAGED.value: {
        IncidentStatus.INVESTIGATING.value,
        IncidentStatus.CONTAINED.value,
        IncidentStatus.FALSE_POSITIVE.value,
    },
    IncidentStatus.INVESTIGATING.value: {
        IncidentStatus.CONTAINED.value,
        IncidentStatus.RESOLVED.value,
        IncidentStatus.FALSE_POSITIVE.value,
    },
    IncidentStatus.CONTAINED.value: {
        IncidentStatus.RESOLVED.value,
        IncidentStatus.INVESTIGATING.value,
    },
    IncidentStatus.RESOLVED.value: set(),
    IncidentStatus.FALSE_POSITIVE.value: set(),
}


class TransitionError(ValueError):
    """Raised when a requested status change is not allowed from the current state."""


def can_transition(current: IncidentStatus | str, target: IncidentStatus | str) -> bool:
    current_value = current.value if isinstance(current, IncidentStatus) else str(current)
    target_value = target.value if isinstance(target, IncidentStatus) else str(target)
    return target_value in ALLOWED_TRANSITIONS.get(current_value, set())


# --------------------------------------------------------------------------- #
# Views over stored rows
# --------------------------------------------------------------------------- #
def _ti_score(alert: Alert) -> float:
    """Worst threat-intel score recorded on the alert, 0 when not enriched."""
    enrichment = alert.ti_enrichment or {}
    score = enrichment.get("score")
    try:
        return float(score) if score is not None else 0.0
    except (TypeError, ValueError):
        return 0.0


def alert_to_view(alert: Alert) -> AlertView:
    return AlertView(
        alert_id=alert.id,
        src_ip=str(alert.src_ip) if alert.src_ip else None,
        dst_ip=str(alert.dst_ip) if alert.dst_ip else None,
        dst_port=alert.dst_port,
        severity=alert.severity.value if isinstance(alert.severity, Severity) else str(alert.severity),
        confidence=float(alert.confidence or 0.0),
        attack_stage=alert.attack_stage or "anomaly",
        mitre_technique=alert.mitre_technique,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        ti_score=_ti_score(alert),
    )


def _candidate_incidents(db: Session, alert: Alert, window_seconds: int) -> list[IncidentView]:
    """Open incidents whose activity window could contain this alert."""
    from datetime import timedelta

    window = timedelta(seconds=window_seconds)
    closed = [IncidentStatus.RESOLVED.value, IncidentStatus.FALSE_POSITIVE.value]
    stmt = (
        select(Incident)
        .where(Incident.status.notin_([IncidentStatus(s) for s in closed]))
        .where(Incident.last_seen >= alert.first_seen - window)
        .where(Incident.first_seen <= alert.last_seen + window)
    )
    incidents = list(db.scalars(stmt).all())
    if not incidents:
        return []

    incident_ids = [inc.id for inc in incidents]
    # Exact host sets: every IP that appears on any alert already linked.
    rows = db.execute(
        select(IncidentAlert.incident_id, Alert.src_ip, Alert.dst_ip)
        .join(Alert, Alert.id == IncidentAlert.alert_id)
        .where(IncidentAlert.incident_id.in_(incident_ids))
    ).all()

    hosts: dict[uuid.UUID, set[str]] = {incident_id: set() for incident_id in incident_ids}
    for incident_id, src_ip, dst_ip in rows:
        if src_ip:
            hosts[incident_id].add(str(src_ip))
        if dst_ip:
            hosts[incident_id].add(str(dst_ip))

    views: list[IncidentView] = []
    for inc in incidents:
        inc_hosts = hosts.get(inc.id, set())
        # A freshly created incident has no linked alerts yet: fall back to its pair.
        if not inc_hosts:
            if inc.primary_src_ip:
                inc_hosts.add(str(inc.primary_src_ip))
            if inc.primary_dst_ip:
                inc_hosts.add(str(inc.primary_dst_ip))
        views.append(
            IncidentView(
                incident_id=inc.id,
                hosts=frozenset(inc_hosts),
                first_seen=inc.first_seen,
                last_seen=inc.last_seen,
                status=inc.status.value,
            )
        )
    return views


def _asset_for(db: Session, ip: str | None) -> Asset | None:
    if not ip:
        return None
    return db.scalar(select(Asset).where(Asset.ip == ip))


def _linked_alerts(db: Session, incident_id: uuid.UUID) -> list[Alert]:
    return list(
        db.scalars(
            select(Alert)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .where(IncidentAlert.incident_id == incident_id)
            .order_by(Alert.first_seen.asc())
        ).all()
    )


def recompute_incident(db: Session, incident: Incident) -> Incident:
    """Recompute every derived field on an incident from its linked alerts."""
    alerts = _linked_alerts(db, incident.id)
    if not alerts:
        return incident

    views = [alert_to_view(a) for a in alerts]
    stages = order_stages({v.attack_stage for v in views})
    severities = [v.severity for v in views]
    worst_severity = max(severities, key=lambda s: list(Severity).index(Severity(s)))
    primary_src, primary_dst = primary_pair(views)
    asset = _asset_for(db, primary_dst)

    risk = compute_risk(
        RiskInputs(
            max_severity=worst_severity,
            max_confidence=max(v.confidence for v in views),
            asset_criticality=asset.criticality if asset else 3,
            threat_intel_score=max((v.ti_score for v in views), default=0.0),
            stages=tuple(stages),
        )
    )

    incident.severity = Severity(worst_severity)
    incident.risk_score = risk.total
    incident.risk_breakdown = risk.breakdown
    incident.attack_stages = stages
    incident.mitre_techniques = sorted({a.mitre_technique for a in alerts if a.mitre_technique})
    incident.primary_src_ip = primary_src
    incident.primary_dst_ip = primary_dst
    incident.primary_asset_id = asset.id if asset else None
    incident.first_seen = min(v.first_seen for v in views)
    incident.last_seen = max(v.last_seen for v in views)
    incident.title = incident_title(views[0], stages)
    db.commit()
    db.refresh(incident)
    return incident


def attach_alert(db: Session, alert: Alert, settings: Settings) -> tuple[Incident, bool]:
    """Group an alert into an incident. Returns (incident, created)."""
    window = getattr(settings, "correlation_window_seconds", DEFAULT_CORRELATION_WINDOW_SECONDS)
    existing_link = db.scalar(select(IncidentAlert).where(IncidentAlert.alert_id == alert.id))
    if existing_link is not None:
        incident = db.get(Incident, existing_link.incident_id)
        if incident is not None:
            return recompute_incident(db, incident), False

    view = alert_to_view(alert)
    candidates = _candidate_incidents(db, alert, window)
    target_id = choose_incident(view, candidates, window)

    created = False
    if target_id is not None:
        incident = db.get(Incident, target_id)
        if incident is None:  # deleted between query and use
            target_id = None
    if target_id is None:
        stages = order_stages({view.attack_stage})
        incident = Incident(
            title=incident_title(view, stages),
            status=IncidentStatus.NEW,
            severity=Severity(view.severity),
            risk_score=0.0,
            risk_breakdown={},
            primary_src_ip=view.src_ip,
            primary_dst_ip=view.dst_ip,
            attack_stages=stages,
            mitre_techniques=[view.mitre_technique] if view.mitre_technique else [],
            first_seen=view.first_seen,
            last_seen=view.last_seen,
            is_demo=False,
        )
        db.add(incident)
        db.commit()
        db.refresh(incident)
        created = True

    db.add(IncidentAlert(incident_id=incident.id, alert_id=alert.id))
    db.commit()
    return recompute_incident(db, incident), created


# --------------------------------------------------------------------------- #
# Lifecycle
# --------------------------------------------------------------------------- #
def record_audit(
    db: Session,
    action: str,
    target_type: str,
    target_id: str,
    actor: User | None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    entry = AuditLog(
        actor_id=actor.id if actor else None,
        actor_username=actor.username if actor else "system",
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details or {},
    )
    db.add(entry)
    db.commit()
    return entry


def transition_incident(
    db: Session,
    incident: Incident,
    target: IncidentStatus,
    actor: User,
    reason: str = "",
) -> Incident:
    if not can_transition(incident.status, target):
        raise TransitionError(
            f"Cannot move an incident from {incident.status.value} to {target.value}"
        )
    previous = incident.status
    incident.status = target
    if target in (IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE):
        incident.closed_at = datetime.now(timezone.utc)
    db.commit()
    record_audit(
        db,
        action="incident.status_changed",
        target_type="incident",
        target_id=str(incident.id),
        actor=actor,
        details={
            "from": previous.value,
            "to": target.value,
            "reason": reason,
        },
    )
    db.refresh(incident)
    return incident


def assign_incident(db: Session, incident: Incident, assignee: User, actor: User) -> Incident:
    incident.assigned_to = assignee.id
    db.commit()
    record_audit(
        db,
        action="incident.assigned",
        target_type="incident",
        target_id=str(incident.id),
        actor=actor,
        details={"assignee": assignee.username},
    )
    db.refresh(incident)
    return incident


def add_note(db: Session, incident: Incident, body: str, actor: User) -> IncidentNote:
    note = IncidentNote(incident_id=incident.id, author_id=actor.id, body=body)
    db.add(note)
    db.commit()
    db.refresh(note)
    record_audit(
        db,
        action="incident.note_added",
        target_type="incident",
        target_id=str(incident.id),
        actor=actor,
        details={"note_id": str(note.id), "length": len(body)},
    )
    return note


def ensure_playbook(db: Session, incident: Incident, playbooks: dict[str, dict[str, Any]]) -> int:
    """Create checklist items for the incident's stages. Idempotent per category."""
    existing = {
        item.category
        for item in db.scalars(
            select(PlaybookItem).where(PlaybookItem.incident_id == incident.id)
        ).all()
    }
    created = 0
    for stage in incident.attack_stages or []:
        if stage in existing:
            continue
        playbook = playbooks.get(stage)
        if not playbook:
            continue
        for order, step in enumerate(playbook.get("steps", []), start=1):
            db.add(
                PlaybookItem(
                    incident_id=incident.id,
                    category=stage,
                    step_order=order,
                    title=str(step.get("title", ""))[:255],
                    guidance=str(step.get("guidance", "")),
                    completed=False,
                )
            )
            created += 1
    if created:
        db.commit()
    return created


# --------------------------------------------------------------------------- #
# Timeline and graph
# --------------------------------------------------------------------------- #
def build_timeline(db: Session, incident: Incident) -> list[dict[str, Any]]:
    """Merge alerts, notes and audit entries into one ordered timeline."""
    entries: list[dict[str, Any]] = []

    for alert in _linked_alerts(db, incident.id):
        entries.append(
            {
                "ts": alert.first_seen,
                "kind": "alert",
                "title": alert.rule_name,
                "detail": (alert.explanation or {}).get("summary", ""),
                "severity": alert.severity.value,
                "attack_stage": alert.attack_stage,
                "mitre_technique": alert.mitre_technique,
                "ref": str(alert.id),
            }
        )

    for note in db.scalars(
        select(IncidentNote).where(IncidentNote.incident_id == incident.id)
    ).all():
        author = db.get(User, note.author_id) if note.author_id else None
        entries.append(
            {
                "ts": note.created_at,
                "kind": "note",
                "title": "Analyst note",
                "detail": note.body,
                "author": author.username if author else "system",
                "ref": str(note.id),
            }
        )

    for audit in db.scalars(
        select(AuditLog).where(
            AuditLog.target_type == "incident",
            AuditLog.target_id == str(incident.id),
        )
    ).all():
        entries.append(
            {
                "ts": audit.created_at,
                "kind": "audit",
                "title": audit.action,
                "detail": audit.details,
                "author": audit.actor_username,
                "ref": str(audit.id),
            }
        )

    entries.sort(key=lambda item: item["ts"])
    return entries


def build_graph(db: Session, incident: Incident) -> dict[str, Any]:
    """Nodes and edges for the incident's attack-path view.

    Nodes are the hosts that actually appear on the incident's alerts. Edges are
    the (source, destination, port) triples those alerts describe, enriched with
    byte volume from the Zeek flows in the same window so the line width in the
    renderer is measured rather than invented.
    """
    alerts = _linked_alerts(db, incident.id)
    views = [alert_to_view(a) for a in alerts]

    node_stats: dict[str, dict[str, Any]] = {}

    def _node(ip: str) -> dict[str, Any]:
        if ip not in node_stats:
            node_stats[ip] = {
                "id": ip,
                "ip": ip,
                "alert_count": 0,
                "stages": set(),
                "techniques": set(),
                "first_seen": None,
                "last_seen": None,
            }
        return node_stats[ip]

    edge_stats: dict[tuple[str, str, int | None], dict[str, Any]] = {}
    for view in views:
        if view.src_ip:
            node = _node(view.src_ip)
            node["alert_count"] += 1
            node["stages"].add(view.attack_stage)
            if view.mitre_technique:
                node["techniques"].add(view.mitre_technique)
            node["first_seen"] = view.first_seen if node["first_seen"] is None else min(node["first_seen"], view.first_seen)
            node["last_seen"] = view.last_seen if node["last_seen"] is None else max(node["last_seen"], view.last_seen)
        if view.dst_ip:
            node = _node(view.dst_ip)
            node["alert_count"] += 1
            node["stages"].add(view.attack_stage)
            if view.mitre_technique:
                node["techniques"].add(view.mitre_technique)
            node["first_seen"] = view.first_seen if node["first_seen"] is None else min(node["first_seen"], view.first_seen)
            node["last_seen"] = view.last_seen if node["last_seen"] is None else max(node["last_seen"], view.last_seen)

        if view.src_ip and view.dst_ip:
            key = (view.src_ip, view.dst_ip, view.dst_port)
            edge = edge_stats.setdefault(
                key,
                {
                    "src": view.src_ip,
                    "dst": view.dst_ip,
                    "dst_port": view.dst_port,
                    "alert_count": 0,
                    "stages": set(),
                    "techniques": set(),
                    "first_seen": view.first_seen,
                    "last_seen": view.last_seen,
                },
            )
            edge["alert_count"] += 1
            edge["stages"].add(view.attack_stage)
            if view.mitre_technique:
                edge["techniques"].add(view.mitre_technique)
            edge["first_seen"] = min(edge["first_seen"], view.first_seen)
            edge["last_seen"] = max(edge["last_seen"], view.last_seen)

    # Flow volume per (source, destination, port) over the incident window, from
    # the stored Zeek events. Grouping by port matters: the beacon edge and the
    # exfiltration edge go between the same two hosts and must not be given the
    # same weight.
    flow_by_triple: dict[tuple[str, str, int | None], dict[str, int]] = {}
    flow_by_pair: dict[tuple[str, str], dict[str, int]] = {}
    if node_stats:
        ips = list(node_stats)
        flow_rows = db.execute(
            select(
                ZeekEvent.src_ip,
                ZeekEvent.dst_ip,
                ZeekEvent.dst_port,
                func.count(ZeekEvent.id),
                func.coalesce(func.sum(ZeekEvent.orig_bytes), 0),
                func.coalesce(func.sum(ZeekEvent.resp_bytes), 0),
            )
            .where(ZeekEvent.src_ip.in_(ips))
            .where(ZeekEvent.dst_ip.in_(ips))
            # Only conn.log records are flows. Counting ssh.log or http.log rows
            # here would inflate the edge weight with protocol events.
            .where(ZeekEvent.log_type == LogTypeEnum.CONN)
            .where(ZeekEvent.ts >= incident.first_seen)
            .where(ZeekEvent.ts <= incident.last_seen)
            .group_by(ZeekEvent.src_ip, ZeekEvent.dst_ip, ZeekEvent.dst_port)
        ).all()
        for src, dst, port, count, orig, resp in flow_rows:
            if not src or not dst:
                continue
            triple = {"flows": int(count), "orig_bytes": int(orig), "resp_bytes": int(resp)}
            flow_by_triple[(str(src), str(dst), int(port) if port is not None else None)] = triple
            pair = flow_by_pair.setdefault((str(src), str(dst)), {"flows": 0, "orig_bytes": 0, "resp_bytes": 0})
            pair["flows"] += triple["flows"]
            pair["orig_bytes"] += triple["orig_bytes"]
            pair["resp_bytes"] += triple["resp_bytes"]

    edges: list[dict[str, Any]] = []
    for (src, dst, port), stats in edge_stats.items():
        flow = flow_by_triple.get((src, dst, port)) or flow_by_pair.get((src, dst), {})
        edges.append(
            {
                "id": f"{src}->{dst}:{port if port is not None else 'any'}",
                "src": src,
                "dst": dst,
                "dst_port": port,
                "alert_count": stats["alert_count"],
                "stages": order_stages(stats["stages"]),
                "techniques": sorted(stats["techniques"]),
                "first_seen": stats["first_seen"],
                "last_seen": stats["last_seen"],
                "flows": flow.get("flows", 0),
                "orig_bytes": flow.get("orig_bytes", 0),
                "resp_bytes": flow.get("resp_bytes", 0),
                "sampled": False,
            }
        )

    # A horizontal scan is reported once, attributed to the host that completed the
    # pattern. The alert already carries the destinations it saw, so the graph shows
    # the whole sweep rather than a single edge, marked as sampled from the alert's
    # own evidence.
    for alert in alerts:
        explanation = alert.explanation or {}
        if explanation.get("detection_type") != "distinct_count":
            continue
        if explanation.get("distinct_field") != "dst_ip":
            continue
        src_ip = str(alert.src_ip) if alert.src_ip else None
        if not src_ip:
            continue
        for sampled_dst in explanation.get("sample_values") or []:
            sampled_dst = str(sampled_dst)
            if sampled_dst in node_stats:
                continue
            node_stats[sampled_dst] = {
                "id": sampled_dst,
                "ip": sampled_dst,
                "alert_count": 0,
                "stages": {alert.attack_stage},
                "techniques": {alert.mitre_technique} if alert.mitre_technique else set(),
                "first_seen": alert.first_seen,
                "last_seen": alert.last_seen,
            }
            flow = flow_by_triple.get((src_ip, sampled_dst, alert.dst_port)) or {}
            edges.append(
                {
                    "id": f"{src_ip}->{sampled_dst}:{alert.dst_port if alert.dst_port is not None else 'any'}",
                    "src": src_ip,
                    "dst": sampled_dst,
                    "dst_port": alert.dst_port,
                    "alert_count": 0,
                    "stages": order_stages({alert.attack_stage}),
                    "techniques": [alert.mitre_technique] if alert.mitre_technique else [],
                    "first_seen": alert.first_seen,
                    "last_seen": alert.last_seen,
                    "flows": flow.get("flows", 0),
                    "orig_bytes": flow.get("orig_bytes", 0),
                    "resp_bytes": flow.get("resp_bytes", 0),
                    "sampled": True,
                }
            )

    # Rebuild nodes after the sampled sweep may have added hosts.
    asset_by_ip = {}
    if node_stats:
        for asset in db.scalars(select(Asset).where(Asset.ip.in_(list(node_stats)))).all():
            asset_by_ip[str(asset.ip)] = asset

    nodes = []
    for ip, stats in node_stats.items():
        asset = asset_by_ip.get(ip)
        role = "infrastructure"
        if ip == (str(incident.primary_src_ip) if incident.primary_src_ip else None):
            role = "attacker"
        elif ip == (str(incident.primary_dst_ip) if incident.primary_dst_ip else None):
            role = "victim"
        nodes.append(
            {
                "id": ip,
                "ip": ip,
                "hostname": asset.hostname if asset else None,
                "criticality": asset.criticality if asset else 3,
                "zone": asset.zone if asset else "unknown",
                "role": role,
                "alert_count": stats["alert_count"],
                "stages": order_stages(stats["stages"]),
                "techniques": sorted(stats["techniques"]),
                "first_seen": stats["first_seen"],
                "last_seen": stats["last_seen"],
            }
        )

    nodes.sort(key=lambda n: (-n["alert_count"], n["ip"]))
    edges.sort(key=lambda e: (-e["alert_count"], e["id"]))
    return {
        "incident_id": str(incident.id),
        "title": incident.title,
        "attack_stages": incident.attack_stages or [],
        "nodes": nodes,
        "edges": edges,
        "window": {"first_seen": incident.first_seen, "last_seen": incident.last_seen},
    }
