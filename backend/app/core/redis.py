"""Redis Streams utilities with bounded MAXLEN backpressure, consumer groups, and DLQ."""

from __future__ import annotations

from typing import Any

import redis
from redis.exceptions import ResponseError

from app.core.config import Settings, get_settings


def get_redis_client(settings: Settings | None = None) -> redis.Redis:
    cfg = settings or get_settings()
    return redis.Redis.from_url(cfg.redis_url, decode_responses=True, health_check_interval=30)


def ensure_consumer_group(
    client: redis.Redis,
    stream: str,
    group: str,
    start_id: str = "0-0",
) -> None:
    """Create a consumer group idempotently (creates the stream if absent)."""
    try:
        client.xgroup_create(name=stream, groupname=group, id=start_id, mkstream=True)
    except ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise


def publish_stream_message(
    client: redis.Redis,
    stream: str,
    fields: dict[str, Any],
    maxlen: int,
) -> str:
    """Append a message to a Redis Stream with approximate MAXLEN cap for backpressure."""
    msg_id = client.xadd(name=stream, fields=fields, maxlen=maxlen, approximate=True)
    return str(msg_id)


def push_dlq(
    client: redis.Redis,
    dlq_stream: str,
    source: str,
    reason: str,
    raw: str,
    maxlen: int = 20_000,
) -> str:
    """Record malformed or unprocessable messages in the dead-letter stream."""
    return publish_stream_message(
        client,
        dlq_stream,
        fields={"source": source, "reason": reason[:512], "raw": raw[:2048]},
        maxlen=maxlen,
    )
