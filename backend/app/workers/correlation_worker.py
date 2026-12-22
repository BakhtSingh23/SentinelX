"""Redis Streams consumer that groups alerts into incidents.

Runs between the rule worker and the API: it reads ``alert.created`` and
``alert.updated`` events from ``stream:alerts``, attaches each alert to an incident
using the correlation rule, recomputes the incident's risk score, materialises the
playbook checklist for the stages it has reached, and publishes the result on
``stream:incidents``.

Kept as its own consumer group so a slow incident write never blocks detection.
"""

from __future__ import annotations

import logging
import os
import signal
import socket
import time
from pathlib import Path

from sqlalchemy import select

from app.core.config import get_settings
from app.core.db import SessionLocal
from app.core.redis import ensure_consumer_group, get_redis_client, publish_stream_message, push_dlq
from app.models.tables import Alert
from app.services import incident_service as svc
from app.services.rule_engine import load_playbooks_from_dir

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s [correlation] %(message)s",
)
logger = logging.getLogger("sentinelx.correlation")

GROUP_NAME = "cg-correlation"
BATCH_SIZE = 100
BLOCK_MS = 1000
PLAYBOOKS_DIR = Path(os.getenv("PLAYBOOKS_DIR", "/app/rules/playbooks"))


class CorrelationWorker:
    def __init__(self) -> None:
        self.settings = get_settings()
        self.redis = get_redis_client(self.settings)
        self.consumer_name = f"corr-{socket.gethostname()}-{os.getpid()}"
        self.running = True
        self.playbooks = load_playbooks_from_dir(PLAYBOOKS_DIR)
        self._last_playbook_load = time.monotonic()

    def stop(self, *_: object) -> None:
        self.running = False

    def _maybe_reload_playbooks(self) -> None:
        if time.monotonic() - self._last_playbook_load < 30.0:
            return
        self._last_playbook_load = time.monotonic()
        try:
            self.playbooks = load_playbooks_from_dir(PLAYBOOKS_DIR)
        except Exception as exc:
            logger.warning("playbook reload failed: %s", exc)

    def _handle(self, alert_id: str) -> None:
        import uuid

        try:
            alert_uuid = uuid.UUID(alert_id)
        except ValueError:
            logger.warning("invalid alert id on stream: %r", alert_id[:64])
            return

        with SessionLocal() as db:
            alert = db.scalar(select(Alert).where(Alert.id == alert_uuid))
            if alert is None:
                return
            if alert.suppressed:
                # Suppressed alerts stay in the alert table for the audit trail but
                # never open or extend an incident.
                return

            incident, created = svc.attach_alert(db, alert, self.settings)
            added = svc.ensure_playbook(db, incident, self.playbooks)
            publish_stream_message(
                self.redis,
                self.settings.redis_stream_incidents,
                fields={
                    "incident_id": str(incident.id),
                    "event_kind": "incident.created" if created else "incident.updated",
                    "risk_score": f"{incident.risk_score:.1f}",
                    "severity": incident.severity.value,
                    "status": incident.status.value,
                    "alert_id": str(alert.id),
                },
                maxlen=self.settings.redis_incidents_maxlen,
            )
            logger.info(
                "alert=%s -> incident=%s risk=%.1f stages=%s new=%s playbook_steps_added=%d",
                alert.id,
                incident.id,
                incident.risk_score,
                ",".join(incident.attack_stages or []),
                created,
                added,
            )

    def run(self) -> None:
        ensure_consumer_group(self.redis, self.settings.redis_stream_alerts, GROUP_NAME)
        logger.info(
            "correlation worker started consumer=%s stream=%s window=%ss playbooks=%d",
            self.consumer_name,
            self.settings.redis_stream_alerts,
            self.settings.correlation_window_seconds,
            len(self.playbooks),
        )
        while self.running:
            try:
                self._maybe_reload_playbooks()
                response = self.redis.xreadgroup(
                    groupname=GROUP_NAME,
                    consumername=self.consumer_name,
                    streams={self.settings.redis_stream_alerts: ">"},
                    count=BATCH_SIZE,
                    block=BLOCK_MS,
                )
                if not response:
                    continue
                for _stream, messages in response:
                    ack_ids: list[str] = []
                    for message_id, fields in messages:
                        try:
                            self._handle(fields.get("alert_id", ""))
                        except Exception as exc:
                            logger.exception("correlation failed for %s: %s", message_id, exc)
                            push_dlq(
                                self.redis,
                                self.settings.redis_stream_dlq,
                                source="correlation",
                                reason=str(exc),
                                raw=str(fields),
                                maxlen=self.settings.redis_dlq_maxlen,
                            )
                        ack_ids.append(message_id)
                    if ack_ids:
                        self.redis.xack(self.settings.redis_stream_alerts, GROUP_NAME, *ack_ids)
            except Exception as exc:
                logger.exception("correlation loop error: %s", exc)
                time.sleep(1.0)


def main() -> None:
    worker = CorrelationWorker()
    signal.signal(signal.SIGTERM, worker.stop)
    signal.signal(signal.SIGINT, worker.stop)
    worker.run()


if __name__ == "__main__":
    main()
