"""PCAP upload & Zeek replay status endpoints (strict size, extension, and magic-byte checks)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.redis import get_redis_client
from app.models.base import LogTypeEnum, PcapJobStatus
from app.models.tables import PcapJob, ZeekEvent
from app.services.ingestion import (
    PcapValidationError,
    enqueue_pcap_replay_job,
    validate_and_save_pcap,
)

router = APIRouter(prefix="/pcaps", tags=["pcaps"])


class PcapJobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    original_filename: str
    sha256: str
    size_bytes: int
    status: PcapJobStatus
    event_count: int
    flow_count: int
    dlq_count: int
    error_message: str | None = None
    created_at: datetime
    completed_at: datetime | None = None
    # Live recount from zeek_events, so a stored count that disagrees with the
    # events actually present is visible rather than hidden. Null on list views.
    live_event_count: int | None = None
    live_flow_count: int | None = None


@router.post("/upload", response_model=PcapJobOut, status_code=status.HTTP_202_ACCEPTED)
async def upload_pcap(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Any:
    # Stream-read with cap (+1 byte) to reject oversized uploads before consuming RAM.
    max_bytes = settings.max_pcap_upload_bytes
    content = await file.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"PCAP exceeds maximum size of {settings.max_pcap_upload_mb} MB",
        )

    try:
        safe_name, stored_path, sha256_hex, size_bytes = validate_and_save_pcap(
            filename=file.filename or "upload.pcap",
            content=content,
            upload_dir=settings.upload_dir,
            max_bytes=max_bytes,
        )
    except PcapValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    existing = db.scalar(select(PcapJob).where(PcapJob.sha256 == sha256_hex))
    if existing:
        # Avoid duplicate replay storage for identical captures.
        try:
            stored_path.unlink(missing_ok=True)
        except OSError:
            pass
        return existing

    job = PcapJob(
        original_filename=safe_name,
        stored_path=str(stored_path),
        sha256=sha256_hex,
        size_bytes=size_bytes,
        status=PcapJobStatus.QUEUED,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    try:
        r = get_redis_client(settings)
        enqueue_pcap_replay_job(r, str(job.id), str(stored_path), settings)
    except Exception as exc:
        job.status = PcapJobStatus.FAILED
        job.error_message = f"Failed to enqueue replay job: {exc}"
        db.commit()
        db.refresh(job)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="PCAP saved but replay queue is unavailable",
        ) from exc

    return job


@router.get("", response_model=list[PcapJobOut])
def list_pcap_jobs(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> Any:
    stmt = select(PcapJob).order_by(PcapJob.created_at.desc()).limit(limit)
    return list(db.scalars(stmt).all())


@router.get("/{job_id}", response_model=PcapJobOut)
def get_pcap_job(job_id: uuid.UUID, db: Session = Depends(get_db)) -> Any:
    job = db.get(PcapJob, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="PCAP job not found")

    # The replay worker owns event_count, flow_count, dlq_count and completed_at,
    # because it is the only component that knows when a capture finished and what
    # it produced. This endpoint reports those stored values and adds a read-only
    # recount so a stale row is visible instead of being papered over by a write in
    # a GET handler.
    live_events = db.scalar(
        select(func.count(ZeekEvent.id)).where(ZeekEvent.capture_id == job_id)
    ) or 0
    live_flows = db.scalar(
        select(func.count(ZeekEvent.id)).where(
            ZeekEvent.capture_id == job_id,
            ZeekEvent.log_type == LogTypeEnum.CONN,
        )
    ) or 0
    return PcapJobOut.model_validate(job).model_copy(
        update={"live_event_count": int(live_events), "live_flow_count": int(live_flows)}
    )
