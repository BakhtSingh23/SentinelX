"""Server-sent alert stream over WebSocket, fed from the Redis alert stream.

The rule worker publishes ``alert.created`` / ``alert.updated`` onto
``stream:alerts``. This endpoint tails that stream and forwards the full alert row,
so the console never has to poll and never renders a number the pipeline did not
produce.

Authentication uses a query parameter because browsers cannot set an Authorization
header on a WebSocket handshake. The token is never logged.
"""

from __future__ import annotations

import asyncio
import logging
import uuid

import redis.asyncio as aioredis
from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from app.api.v1.alerts import AlertOut
from app.core.config import get_settings
from app.core.db import SessionLocal
from app.core.security import TokenError, decode_token
from app.models.tables import Alert

logger = logging.getLogger("sentinelx.ws")

router = APIRouter(tags=["stream"])

HEARTBEAT_SECONDS = 15
READ_COUNT = 50


def _load_alert(alert_id: str) -> dict[str, object] | None:
    """Read one alert row for the stream payload. Runs in a worker thread."""
    try:
        alert_uuid = uuid.UUID(alert_id)
    except ValueError:
        return None
    with SessionLocal() as db:
        alert = db.scalar(select(Alert).where(Alert.id == alert_uuid))
        if alert is None:
            return None
        return AlertOut.model_validate(alert).model_dump(mode="json")


@router.websocket("/ws/alerts")
async def alert_stream(
    websocket: WebSocket,
    token: str = Query(default=""),
    since: str = Query(default="$"),
) -> None:
    settings = get_settings()
    try:
        claims = decode_token(
            token,
            settings.jwt_secret_key,
            settings.jwt_algorithm,
            expected_type="access",
        )
    except TokenError as exc:
        # Reject the handshake rather than accepting and then dropping the client.
        await websocket.close(code=1008, reason=str(exc)[:120])
        return

    await websocket.accept()

    client = aioredis.from_url(settings.redis_url, decode_responses=True)
    stream = settings.redis_stream_alerts
    last_id = since or "$"
    try:
        await websocket.send_json(
            {
                "type": "ready",
                "stream": stream,
                "since": last_id,
                "user": claims.username,
                "role": claims.role,
            }
        )
        while True:
            try:
                response = await client.xread({stream: last_id}, count=READ_COUNT, block=HEARTBEAT_SECONDS * 1000)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # Redis went away mid-stream
                logger.warning("alert stream read failed: %s", exc)
                await websocket.send_json({"type": "error", "detail": "alert stream unavailable"})
                break

            if not response:
                await websocket.send_json({"type": "heartbeat"})
                continue

            for _stream_name, messages in response:
                for message_id, fields in messages:
                    last_id = message_id
                    alert = await run_in_threadpool(_load_alert, fields.get("alert_id", ""))
                    if alert is None:
                        # The alert row was deleted between publish and read.
                        continue
                    await websocket.send_json(
                        {
                            "type": fields.get("event_kind", "alert.created"),
                            "stream_id": message_id,
                            "alert": alert,
                        }
                    )
    except WebSocketDisconnect:
        pass
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("alert stream closed: %s", exc)
    finally:
        await client.aclose()
