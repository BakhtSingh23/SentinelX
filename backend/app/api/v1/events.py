"""Read-only Zeek event query endpoints for Phase 1 ingestion verification."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.models.base import LogTypeEnum, SourceTypeEnum
from app.models.tables import ZeekEvent

router = APIRouter(prefix="/events", tags=["events"])


class ZeekEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    event_id: str
    source_type: SourceTypeEnum
    capture_id: uuid.UUID | None
    log_type: LogTypeEnum
    ts: datetime
    uid: str
    src_ip: str | None
    src_port: int | None
    dst_ip: str | None
    dst_port: int | None
    proto: str | None
    service: str | None
    duration: float | None
    orig_bytes: int | None
    resp_bytes: int | None
    orig_pkts: int | None
    resp_pkts: int | None
    conn_state: str | None
    details: dict[str, Any]

    @field_validator("src_ip", "dst_ip", mode="before")
    @classmethod
    def _inet_to_str(cls, v: Any) -> str | None:
        return None if v is None else str(v)


@router.get("", response_model=list[ZeekEventOut])
def list_events(
    log_type: LogTypeEnum | None = None,
    capture_id: uuid.UUID | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> Any:
    stmt = select(ZeekEvent)
    if log_type is not None:
        stmt = stmt.where(ZeekEvent.log_type == log_type)
    if capture_id is not None:
        stmt = stmt.where(ZeekEvent.capture_id == capture_id)
    if src_ip is not None:
        stmt = stmt.where(ZeekEvent.src_ip == src_ip)
    if dst_ip is not None:
        stmt = stmt.where(ZeekEvent.dst_ip == dst_ip)
    stmt = stmt.order_by(ZeekEvent.ts.desc()).limit(limit).offset(offset)
    return list(db.scalars(stmt).all())


@router.get("/summary")
def events_summary(
    capture_id: uuid.UUID | None = None,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(ZeekEvent.log_type, func.count(ZeekEvent.id)).group_by(ZeekEvent.log_type)
    if capture_id is not None:
        stmt = stmt.where(ZeekEvent.capture_id == capture_id)
    rows = db.execute(stmt).all()
    counts = {lt.value: int(cnt) for lt, cnt in rows}
    return {"total": sum(counts.values()), "by_log_type": counts}
