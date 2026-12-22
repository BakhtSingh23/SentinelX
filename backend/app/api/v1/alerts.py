"""Alert query API endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.models.base import AlertEngine, Severity
from app.models.tables import Alert

router = APIRouter(prefix="/alerts", tags=["alerts"])


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    dedup_key: str
    engine: AlertEngine
    rule_id: str | None
    rule_name: str
    severity: Severity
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
    related_event_ids: list[str]
    created_at: datetime

    @field_validator("src_ip", "dst_ip", mode="before")
    @classmethod
    def _inet_to_str(cls, v: Any) -> str | None:
        return None if v is None else str(v)


@router.get("", response_model=list[AlertOut])
def list_alerts(
    severity: Severity | None = None,
    engine: AlertEngine | None = None,
    rule_id: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    attack_stage: str | None = None,
    suppressed: bool | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> Any:
    stmt = select(Alert)
    if severity is not None:
        stmt = stmt.where(Alert.severity == severity)
    if engine is not None:
        stmt = stmt.where(Alert.engine == engine)
    if rule_id is not None:
        stmt = stmt.where(Alert.rule_id == rule_id)
    if src_ip is not None:
        stmt = stmt.where(Alert.src_ip == src_ip)
    if dst_ip is not None:
        stmt = stmt.where(Alert.dst_ip == dst_ip)
    if attack_stage is not None:
        stmt = stmt.where(Alert.attack_stage == attack_stage)
    if suppressed is not None:
        stmt = stmt.where(Alert.suppressed == suppressed)
    stmt = stmt.order_by(Alert.last_seen.desc()).limit(limit).offset(offset)
    return list(db.scalars(stmt).all())


@router.get("/summary")
def alerts_summary(db: Session = Depends(get_db)) -> dict[str, Any]:
    by_sev = {
        sev.value: int(cnt)
        for sev, cnt in db.execute(
            select(Alert.severity, func.count(Alert.id)).group_by(Alert.severity)
        ).all()
    }
    by_rule = {
        (rid or "unknown"): int(cnt)
        for rid, cnt in db.execute(
            select(Alert.rule_id, func.sum(Alert.hit_count)).group_by(Alert.rule_id)
        ).all()
    }
    return {"total": sum(by_sev.values()), "by_severity": by_sev, "by_rule_hits": by_rule}


@router.get("/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: uuid.UUID, db: Session = Depends(get_db)) -> Any:
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert
