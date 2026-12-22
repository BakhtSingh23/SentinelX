"""Redis Streams consumer group worker persisting normalized Zeek events to PostgreSQL."""

from __future__ import annotations

import logging
import os
import signal
import socket
import time

from app.core.config import get_settings
from app.core.db import SessionLocal
from app.core.redis import ensure_consumer_group, get_redis_client, push_dlq
from app.services.ingestion import batch_insert_events
from sentinelx_shared.schemas import NormalizedEvent

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s [ingestor] %(message)s",
)
logger = logging.getLogger("sentinelx.ingestor")

GROUP_NAME = "cg-db-writer"
BATCH_SIZE = 200
BLOCK_MS = 1000
RECLAIM_IDLE_MS = 60_000


class IngestorWorker:
    def __init__(self) -> None:
        self.settings = get_settings()
        self.redis = get_redis_client(self.settings)
        self.consumer_name = f"ingestor-{socket.gethostname()}-{os.getpid()}"
        self.running = True
        self._last_reclaim = time.monotonic()

    def stop(self, *_: object) -> None:
        logger.info("Shutdown signal received; draining current batch...")
        self.running = False

    def _process_messages(self, messages: list[tuple[str, dict[str, str]]]) -> None:
        if not messages:
            return
        events: list[NormalizedEvent] = []
        ack_ids: list[str] = []

        for msg_id, fields in messages:
            try:
                ev = NormalizedEvent.from_stream_dict(fields)
                events.append(ev)
                ack_ids.append(msg_id)
            except Exception as exc:
                logger.warning("Malformed event message %s -> DLQ: %s", msg_id, exc)
                push_dlq(
                    self.redis,
                    self.settings.redis_stream_dlq,
                    source="ingestor",
                    reason=str(exc),
                    raw=str(fields),
                    maxlen=self.settings.redis_dlq_maxlen,
                )
                self.redis.xack(self.settings.redis_stream_events, GROUP_NAME, msg_id)

        if events:
            with SessionLocal() as db:
                inserted = batch_insert_events(db, events)
            # ACK only after DB commit succeeds (at-least-once + idempotent dedup).
            self.redis.xack(self.settings.redis_stream_events, GROUP_NAME, *ack_ids)
            logger.debug("Persisted batch: received=%d inserted=%d", len(events), inserted)

    def _reclaim_stale(self) -> None:
        if time.monotonic() - self._last_reclaim < 30.0:
            return
        self._last_reclaim = time.monotonic()
        try:
            _, claimed, _ = self.redis.xautoclaim(
                name=self.settings.redis_stream_events,
                groupname=GROUP_NAME,
                consumername=self.consumer_name,
                min_idle_time=RECLAIM_IDLE_MS,
                start_id="0-0",
                count=BATCH_SIZE,
            )
            if claimed:
                logger.info("Reclaimed %d stale pending messages", len(claimed))
                self._process_messages(claimed)
        except Exception as exc:
            logger.warning("xautoclaim failed: %s", exc)

    def run(self) -> None:
        ensure_consumer_group(self.redis, self.settings.redis_stream_events, GROUP_NAME)
        logger.info(
            "Started consumer=%s group=%s stream=%s",
            self.consumer_name,
            GROUP_NAME,
            self.settings.redis_stream_events,
        )
        while self.running:
            try:
                self._reclaim_stale()
                resp = self.redis.xreadgroup(
                    groupname=GROUP_NAME,
                    consumername=self.consumer_name,
                    streams={self.settings.redis_stream_events: ">"},
                    count=BATCH_SIZE,
                    block=BLOCK_MS,
                )
                if not resp:
                    continue
                for _, messages in resp:
                    self._process_messages(messages)
            except Exception as exc:
                logger.exception("Error in ingestor loop: %s", exc)
                time.sleep(1.0)


def main() -> None:
    worker = IngestorWorker()
    signal.signal(signal.SIGTERM, worker.stop)
    signal.signal(signal.SIGINT, worker.stop)
    worker.run()


if __name__ == "__main__":
    main()
