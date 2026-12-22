"""Incident API: list, detail, timeline, attack-path graph, lifecycle and notes."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import AnalystUser
from app.core.db import get_db
from app.models.base import IncidentStatus, Severity
from app.models.tables import Incident, IncidentNote, PlaybookItem, User
from app.services import incident_service as svc
from app.services.correlation import STAGE_LABELS

router = APIRouter(prefix="/incidents", tags=["incidents"])


# --------------------------------------------------------------------------- #
# Schemas
# --------------------------------------------------------------------------- #
class IncidentSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    status: IncidentStatus
    severity: Severity
    risk_score: float
    attack_stages: list[str]
    mitre_techniques: list[str]
    primary_src_ip: str | None
    primary_dst_ip: str | None
    alert_count: int = 0
    first_seen: datetime
    last_seen: datetime
    assigned_to: uuid.UUID | None = None
    is_demo: bool

    @field_validator("primary_src_ip", "primary_dst_ip", mode="before")
    @classmethod
    def _inet(cls, v: Any) -> str | None:
        return None if v is None else str(v)


class AlertRef(BaseModel):
    id: uuid.UUID
    rule_id: str | None
    rule_name: str
    engine: str
    severity: str
    confidence: float
    attack_stage: str
    mitre_tactic: str | None
    mitre_technique: str | None
    src_ip: str | None
    dst_ip: str | None
    dst_port: int | None
    first_seen: datetime
    last_seen: datetime
    hit_count: int
    suppressed: bool
    explanation: dict[str, Any]
    ti_enrichment: dict[str, Any]
    related_event_ids: list[str] = Field(default_factory=list)


class NoteOut(BaseModel):
    id: uuid.UUID
    body: str
    author: str | None
    created_at: datetime


class PlaybookItemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    category: str
    step_order: int
    title: str
    guidance: str
    completed: bool
    completed_at: datetime | None


class TimelineEntry(BaseModel):
    ts: datetime
    kind: str
    title: str
    detail: Any = None
    severity: str | None = None
    attack_stage: str | None = None
    mitre_technique: str | None = None
    author: str | None = None
    ref: str | None = None


class IncidentDetail(IncidentSummary):
    risk_breakdown: dict[str, Any]
    stage_labels: dict[str, str]
    alerts: list[AlertRef]
    notes: list[NoteOut]
    playbook: list[PlaybookItemOut]
    allowed_transitions: list[str]


class GraphNode(BaseModel):
    id: str
    ip: str
    hostname: str | None
    criticality: int
    zone: str
    role: str
    alert_count: int
    stages: list[str]
    techniques: list[str]
    first_seen: datetime | None
    last_seen: datetime | None


class GraphEdge(BaseModel):
    id: str
    src: str
    dst: str
    dst_port: int | None
    alert_count: int
    stages: list[str]
    techniques: list[str]
    first_seen: datetime | None
    last_seen: datetime | None
    flows: int
    orig_bytes: int
    resp_bytes: int
    # True for edges derived from a scan alert's own sample of swept hosts, rather
    # than from an alert attributed to that exact destination.
    sampled: bool = False


class IncidentGraph(BaseModel):
    incident_id: str
    title: str
    attack_stages: list[str]
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    window: dict[str, datetime]


class StatusChange(BaseModel):
    status: IncidentStatus
    reason: str = Field(default="", max_length=2000)


class AssignRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)


class NoteCreate(BaseModel):
    body: str = Field(min_length=1, max_length=8000)


class PlaybookToggle(BaseModel):
    completed: bool


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _alert_count(db: Session, incident_id: uuid.UUID) -> int:
    from app.models.tables import IncidentAlert

    return int(
        db.scalar(
            select(func.count(IncidentAlert.alert_id)).where(IncidentAlert.incident_id == incident_id)
        )
        or 0
    )


def _get_incident(db: Session, incident_id: uuid.UUID) -> Incident:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


def _summary(db: Session, incident: Incident) -> IncidentSummary:
    return IncidentSummary.model_validate(incident).model_copy(
        update={"alert_count": _alert_count(db, incident.id)}
    )


def _alert_ref(alert: Any) -> AlertRef:
    return AlertRef(
        id=alert.id,
        rule_id=alert.rule_id,
        rule_name=alert.rule_name,
        engine=alert.engine.value,
        severity=alert.severity.value,
        confidence=alert.confidence,
        attack_stage=alert.attack_stage,
        mitre_tactic=alert.mitre_tactic,
        mitre_technique=alert.mitre_technique,
        src_ip=str(alert.src_ip) if alert.src_ip else None,
        dst_ip=str(alert.dst_ip) if alert.dst_ip else None,
        dst_port=alert.dst_port,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        hit_count=alert.hit_count,
        suppressed=alert.suppressed,
        explanation=alert.explanation or {},
        ti_enrichment=alert.ti_enrichment or {},
        related_event_ids=list(alert.related_event_ids or []),
    )


# --------------------------------------------------------------------------- #
# Endpoints
# --------------------------------------------------------------------------- #
@router.get("", response_model=list[IncidentSummary])
def list_incidents(
    user: AnalystUser,
    db: Session = Depends(get_db),
    status: IncidentStatus | None = None,
    severity: Severity | None = None,
    min_risk: float | None = Query(default=None, ge=0, le=100),
    host: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> Any:
    stmt = select(Incident)
    if status is not None:
        stmt = stmt.where(Incident.status == status)
    if severity is not None:
        stmt = stmt.where(Incident.severity == severity)
    if min_risk is not None:
        stmt = stmt.where(Incident.risk_score >= min_risk)
    if host:
        stmt = stmt.where((Incident.primary_src_ip == host) | (Incident.primary_dst_ip == host))
    stmt = stmt.order_by(Incident.risk_score.desc(), Incident.last_seen.desc()).limit(limit).offset(offset)
    return [_summary(db, incident) for incident in db.scalars(stmt).all()]


@router.get("/{incident_id}", response_model=IncidentDetail)
def get_incident(
    incident_id: uuid.UUID,
    user: AnalystUser,
    db: Session = Depends(get_db),
) -> Any:
    incident = _get_incident(db, incident_id)
    alerts = svc._linked_alerts(db, incident.id)
    notes = list(
        db.scalars(
            select(IncidentNote)
            .where(IncidentNote.incident_id == incident.id)
            .order_by(IncidentNote.created_at.asc())
        ).all()
    )
    authors = {
        user_id: db.get(User, user_id)
        for user_id in {note.author_id for note in notes if note.author_id}
    }
    playbook = list(
        db.scalars(
            select(PlaybookItem)
            .where(PlaybookItem.incident_id == incident.id)
            .order_by(PlaybookItem.step_order.asc())
        ).all()
    )
    return IncidentDetail(
        **_summary(db, incident).model_dump(),
        risk_breakdown=incident.risk_breakdown or {},
        stage_labels=STAGE_LABELS,
        alerts=[_alert_ref(a) for a in alerts],
        notes=[
            NoteOut(
                id=n.id,
                body=n.body,
                author=(authors.get(n.author_id).username if authors.get(n.author_id) else None),
                created_at=n.created_at,
            )
            for n in notes
        ],
        playbook=[PlaybookItemOut.model_validate(item) for item in playbook],
        allowed_transitions=sorted(svc.ALLOWED_TRANSITIONS.get(incident.status.value, set())),
    )


@router.get("/{incident_id}/timeline", response_model=list[TimelineEntry])
def get_timeline(
    incident_id: uuid.UUID,
    user: AnalystUser,
    db: Session = Depends(get_db),
) -> Any:
    incident = _get_incident(db, incident_id)
    return [TimelineEntry(**entry) for entry in svc.build_timeline(db, incident)]


@router.get("/{incident_id}/graph", response_model=IncidentGraph)
def get_graph(
    incident_id: uuid.UUID,
    user: AnalystUser,
    db: Session = Depends(get_db),
) -> Any:
    """Hosts and attack paths for the incident, for the 3D console view."""
    incident = _get_incident(db, incident_id)
    return IncidentGraph(**svc.build_graph(db, incident))


@router.patch("/{incident_id}/status", response_model=IncidentSummary)
def change_status(
    incident_id: uuid.UUID,
    payload: StatusChange,
    user: AnalystUser,
    db: Session = Depends(get_db),
) -> Any:
    incident = _get_incident(db, incident_id)
    try:
        incident = svc.transition_incident(db, incident, payload.status, user, payload.reason)
    except svc.TransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return _summary(db, incident)


@router.post("/{incident_id}/assign", response_model=IncidentSummary)
def assign(
    incident_id: uuid.UUID,
    payload: AssignRequest,
    user: AnalystUser,
    db: Session = Depends(get_db),
) -> Any:
    incident = _get_incident(db, incident_id)
    assignee = db.scalar(select(User).where(func.lower(User.username) == payload.username.lower()))
    if assignee is None or not assignee.is_active:
        raise HTTPException(status_code=404, detail="User not found")
    incident = svc.assign_incident(db, incident, assignee, user)
    return _summary(db, incident)


@router.post("/{incident_id}/notes", response_model=NoteOut)
def add_note(
    incident_id: uuid.UUID,
    payload: NoteCreate,
    user: AnalystUser,
    db: Session = Depends(get_db),
) -> Any:
    incident = _get_incident(db, incident_id)
    note = svc.add_note(db, incident, payload.body, user)
    return NoteOut(id=note.id, body=note.body, author=user.username, created_at=note.created_at)


@router.patch("/{incident_id}/playbook/{item_id}", response_model=PlaybookItemOut)
def toggle_playbook_item(
    incident_id: uuid.UUID,
    item_id: uuid.UUID,
    payload: PlaybookToggle,
    user: AnalystUser,
    db: Session = Depends(get_db),
) -> Any:
    incident = _get_incident(db, incident_id)
    item = db.get(PlaybookItem, item_id)
    if item is None or item.incident_id != incident.id:
        raise HTTPException(status_code=404, detail="Playbook item not found")

    from datetime import timezone

    item.completed = payload.completed
    item.completed_by = user.id if payload.completed else None
    item.completed_at = datetime.now(timezone.utc) if payload.completed else None
    db.commit()
    db.refresh(item)
    svc.record_audit(
        db,
        action="incident.playbook_step",
        target_type="incident",
        target_id=str(incident.id),
        actor=user,
        details={"item_id": str(item.id), "completed": payload.completed},
    )
    return PlaybookItemOut.model_validate(item)
