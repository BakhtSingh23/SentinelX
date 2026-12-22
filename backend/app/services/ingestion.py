"""Ingestion helpers: Redis Streams publishing and idempotent batch DB writes."""

from __future__ import annotations

import uuid
from collections.abc import Sequence

import redis
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.redis import publish_stream_message
from app.models.base import LogTypeEnum, SourceTypeEnum
from app.models.tables import ZeekEvent
from app.services.pcap_validation import (
    PcapValidationError,
    sanitize_filename,
    validate_and_save_pcap,
    validate_pcap_header,
)
from sentinelx_shared.schemas import NormalizedEvent

__all__ = [
    "PcapValidationError",
    "batch_insert_events",
    "enqueue_pcap_replay_job",
    "event_to_row",
    "publish_events_to_stream",
    "sanitize_filename",
    "validate_and_save_pcap",
    "validate_pcap_header",
]


def publish_events_to_stream(
    client: redis.Redis,
    events: Sequence[NormalizedEvent],
    settings: Settings,
) -> int:
    """Publish normalized events to Redis Streams with bounded MAXLEN backpressure."""
    if not events:
        return 0
    pipe = client.pipeline(transaction=False)
    for ev in events:
        pipe.xadd(
            name=settings.redis_stream_events,
            fields=ev.to_stream_dict(),
            maxlen=settings.redis_events_maxlen,
            approximate=True,
        )
    pipe.execute()
    return len(events)


def enqueue_pcap_replay_job(
    client: redis.Redis,
    job_id: str,
    stored_path: str,
    settings: Settings,
) -> str:
    """Push a PCAP replay request to the Zeek replay stream."""
    return publish_stream_message(
        client,
        settings.zeek_replay_queue,
        fields={"job_id": job_id, "pcap_path": stored_path},
        maxlen=1_000,
    )


def event_to_row(ev: NormalizedEvent) -> dict[str, object]:
    capture_uuid: uuid.UUID | None = None
    if ev.capture_id:
        try:
            capture_uuid = uuid.UUID(ev.capture_id)
        except ValueError:
            capture_uuid = None

    return {
        "event_id": ev.event_id,
        "source_type": SourceTypeEnum(ev.source_type.value),
        "capture_id": capture_uuid,
        "log_type": LogTypeEnum(ev.log_type.value),
        "ts": ev.ts,
        "uid": ev.uid,
        "src_ip": ev.src_ip,
        "src_port": ev.src_port,
        "dst_ip": ev.dst_ip,
        "dst_port": ev.dst_port,
        "proto": ev.proto,
        "service": ev.service,
        "duration": ev.duration,
        "orig_bytes": ev.orig_bytes,
        "resp_bytes": ev.resp_bytes,
        "orig_pkts": ev.orig_pkts,
        "resp_pkts": ev.resp_pkts,
        "conn_state": ev.conn_state,
        "details": ev.details,
    }


def batch_insert_events(db: Session, events: Sequence[NormalizedEvent]) -> int:
    """Idempotently bulk-insert NormalizedEvents into zeek_events (dedup via event_id).

    Returns number of rows newly inserted (duplicates silently skipped). Counted
    with RETURNING because drivers report rowcount as -1 for some multi-row
    inserts, which would make the ingest metric meaningless.
    """
    if not events:
        return 0
    rows = [event_to_row(ev) for ev in events]
    stmt = (
        pg_insert(ZeekEvent)
        .values(rows)
        .on_conflict_do_nothing(index_elements=["event_id"])
        .returning(ZeekEvent.id)
    )
    inserted = len(db.execute(stmt).all())
    db.commit()
    return inserted
