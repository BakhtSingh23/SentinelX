"""Threat-intel API: indicator lookup, feed status, and incident enrichment."""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AnalystUser
from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.models.tables import Alert, Incident, IncidentAlert
from app.services.threat_intel import (
    IndicatorError,
    LocalFeedProvider,
    ThreatIntelService,
    build_providers,
    normalise_indicator,
)

router = APIRouter(prefix="/intel", tags=["threat-intel"])

DbSession = Annotated[Session, Depends(get_db)]
Config = Annotated[Settings, Depends(get_settings)]


class LookupRequest(BaseModel):
    indicators: list[str] = Field(min_length=1, max_length=50)


class FeedStatus(BaseModel):
    local_feed_path: str
    local_feed_entries: int
    providers: list[str]
    remote_enabled: bool
    cache_ttl_hours: int
    note: str


def _service(db: Session, settings: Settings) -> ThreatIntelService:
    return ThreatIntelService(db, settings)


@router.get("/feed", response_model=FeedStatus)
def feed_status(user: AnalystUser, db: DbSession, settings: Config) -> FeedStatus:
    """What intel can actually answer here, so the console can say so instead of implying more."""
    providers = build_providers(settings)
    names = [p.name for p in providers]
    local = next((p for p in providers if isinstance(p, LocalFeedProvider)), None)
    if not settings.intel_remote_enabled:
        note = "Remote providers are disabled; lookups use the local feed only."
    elif len(names) == 1:
        note = (
            "No remote provider key is configured, so only the local feed answers. "
            "Set ABUSEIPDB_API_KEY or OTX_API_KEY to enrich public indicators."
        )
    else:
        note = "Internal addresses are answered by the local feed only and are never sent to a provider."
    return FeedStatus(
        local_feed_path=str(settings.intel_local_feed_path),
        local_feed_entries=local.size if local else 0,
        providers=names,
        remote_enabled=settings.intel_remote_enabled,
        cache_ttl_hours=settings.intel_cache_ttl_hours,
        note=note,
    )


@router.get("/lookup")
async def lookup_indicator(
    user: AnalystUser,
    db: DbSession,
    settings: Config,
    indicator: str = Query(min_length=1, max_length=255),
) -> dict[str, Any]:
    try:
        normalise_indicator(indicator)
    except IndicatorError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    result = await _service(db, settings).lookup(indicator)
    return result.to_dict()


@router.post("/lookup")
async def lookup_many(
    payload: LookupRequest,
    user: AnalystUser,
    db: DbSession,
    settings: Config,
) -> dict[str, Any]:
    service = _service(db, settings)
    results = []
    for value in payload.indicators[:50]:
        try:
            results.append((await service.lookup(value)).to_dict())
        except IndicatorError as exc:
            results.append({"indicator": value, "error": str(exc)})
    return {"count": len(results), "results": results}


def _incident_indicators(db: Session, incident_id: uuid.UUID) -> list[str]:
    rows = db.execute(
        select(Alert.src_ip, Alert.dst_ip)
        .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
        .where(IncidentAlert.incident_id == incident_id)
    ).all()
    seen: list[str] = []
    for src, dst in rows:
        for value in (src, dst):
            if value is None:
                continue
            text = str(value)
            if text not in seen:
                seen.append(text)
    return seen


@router.get("/incidents/{incident_id}")
async def enrich_incident(
    incident_id: uuid.UUID,
    user: AnalystUser,
    db: DbSession,
    settings: Config,
) -> dict[str, Any]:
    """Look up every address the incident names. Read-only: nothing is written back."""
    if db.get(Incident, incident_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    service = _service(db, settings)
    indicators = _incident_indicators(db, incident_id)
    results = [await service.lookup(value) for value in indicators]
    return {
        "incident_id": str(incident_id),
        "indicator_count": len(results),
        "results": [r.to_dict() for r in results],
    }


@router.post("/incidents/{incident_id}/enrich")
async def store_incident_enrichment(
    incident_id: uuid.UUID,
    user: AnalystUser,
    db: DbSession,
    settings: Config,
) -> dict[str, Any]:
    """Look up the incident's addresses and store the verdict on each alert."""
    if db.get(Incident, incident_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    service = _service(db, settings)
    indicators = _incident_indicators(db, incident_id)
    results = {r.indicator: r.to_dict() for r in [await service.lookup(v) for v in indicators]}

    alerts = db.execute(
        select(Alert)
        .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
        .where(IncidentAlert.incident_id == incident_id)
    ).scalars().all()
    updated = 0
    for alert in alerts:
        enrichment = dict(alert.ti_enrichment or {})
        changed = False
        for value in (alert.src_ip, alert.dst_ip):
            if value is None:
                continue
            verdict = results.get(str(value))
            if verdict is not None:
                enrichment[str(value)] = {
                    "is_malicious": verdict["is_malicious"],
                    "score": verdict["score"],
                    "providers": verdict["providers"],
                    "skipped": verdict["skipped"],
                }
                changed = True
        if changed:
            alert.ti_enrichment = enrichment
            updated += 1
    db.commit()
    return {
        "incident_id": str(incident_id),
        "alerts_updated": updated,
        "indicator_count": len(results),
        "malicious_indicators": [i for i, v in results.items() if v["is_malicious"]],
        "results": list(results.values()),
    }
