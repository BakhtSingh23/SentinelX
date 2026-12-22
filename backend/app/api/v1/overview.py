"""Single-call dashboard payload.

Every number here is an aggregate over stored rows. The console renders these
directly rather than computing its own summaries, so what an operator sees on the
overview is the same data the API will return to anyone else asking.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import AnalystUser
from app.api.v1.alerts import AlertOut
from app.core.db import get_db
from app.models.base import AlertEngine, IncidentStatus, LogTypeEnum, Severity
from app.models.tables import Alert, Incident, ZeekEvent

router = APIRouter(prefix="/overview", tags=["overview"])

OPEN_STATUSES = [
    IncidentStatus.NEW,
    IncidentStatus.TRIAGED,
    IncidentStatus.INVESTIGATING,
    IncidentStatus.CONTAINED,
]


@router.get("")
def overview(
    user: AnalystUser,
    db: Session = Depends(get_db),
    window_minutes: int = Query(default=5, ge=1, le=1440),
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    since = now - timedelta(minutes=window_minutes)

    total_events = int(db.scalar(select(func.count(ZeekEvent.id))) or 0)
    by_log_type = {
        lt.value: int(count)
        for lt, count in db.execute(
            select(ZeekEvent.log_type, func.count(ZeekEvent.id)).group_by(ZeekEvent.log_type)
        ).all()
    }
    events_in_window = int(
        db.scalar(select(func.count(ZeekEvent.id)).where(ZeekEvent.ts >= since)) or 0
    )

    total_alerts = int(db.scalar(select(func.count(Alert.id))) or 0)
    by_severity = {
        sev.value: int(count)
        for sev, count in db.execute(
            select(Alert.severity, func.count(Alert.id)).group_by(Alert.severity)
        ).all()
    }
    by_engine = {
        eng.value: int(count)
        for eng, count in db.execute(
            select(Alert.engine, func.count(Alert.id)).group_by(Alert.engine)
        ).all()
    }
    alerts_in_window = int(
        db.scalar(select(func.count(Alert.id)).where(Alert.created_at >= since)) or 0
    )
    suppressed = int(db.scalar(select(func.count(Alert.id)).where(Alert.suppressed.is_(True))) or 0)

    open_incidents = int(
        db.scalar(select(func.count(Incident.id)).where(Incident.status.in_(OPEN_STATUSES))) or 0
    )
    by_status = {
        status.value: int(count)
        for status, count in db.execute(
            select(Incident.status, func.count(Incident.id)).group_by(Incident.status)
        ).all()
    }
    highest_risk = db.scalar(select(func.max(Incident.risk_score)).where(Incident.status.in_(OPEN_STATUSES)))
    mean_risk = db.scalar(select(func.avg(Incident.risk_score)).where(Incident.status.in_(OPEN_STATUSES)))

    talkers = db.execute(
        select(
            ZeekEvent.src_ip,
            func.count(ZeekEvent.id).label("flows"),
            func.coalesce(func.sum(ZeekEvent.orig_bytes), 0).label("orig_bytes"),
            func.coalesce(func.sum(ZeekEvent.resp_bytes), 0).label("resp_bytes"),
        )
        .where(ZeekEvent.log_type == LogTypeEnum.CONN)
        .where(ZeekEvent.src_ip.is_not(None))
        .group_by(ZeekEvent.src_ip)
        .order_by(func.count(ZeekEvent.id).desc())
        .limit(6)
    ).all()
    top_talkers = [
        {
            "ip": str(ip),
            "flows": int(flows),
            "orig_bytes": int(orig),
            "resp_bytes": int(resp),
            "total_bytes": int(orig) + int(resp),
        }
        for ip, flows, orig, resp in talkers
    ]

    recent = list(
        db.scalars(select(Alert).order_by(Alert.created_at.desc()).limit(8)).all()
    )

    last_event_at = db.scalar(select(func.max(ZeekEvent.ts)))
    last_alert_at = db.scalar(select(func.max(Alert.created_at)))

    return {
        "generated_at": now,
        "window_minutes": window_minutes,
        "events": {
            "total": total_events,
            "in_window": events_in_window,
            "per_minute": round(events_in_window / window_minutes, 2),
            "by_log_type": by_log_type,
            "last_event_at": last_event_at,
        },
        "alerts": {
            "total": total_alerts,
            "in_window": alerts_in_window,
            "suppressed": suppressed,
            "by_severity": by_severity,
            "by_engine": by_engine,
            "last_alert_at": last_alert_at,
        },
        "incidents": {
            "open": open_incidents,
            "by_status": by_status,
            "highest_risk": round(float(highest_risk), 1) if highest_risk is not None else None,
            "mean_risk": round(float(mean_risk), 1) if mean_risk is not None else None,
        },
        "top_talkers": top_talkers,
        "recent_alerts": [AlertOut.model_validate(a).model_dump(mode="json") for a in recent],
    }
