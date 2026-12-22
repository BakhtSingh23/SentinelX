"""Redis Streams consumer group worker running the YAML rule engine and storing alerts."""

from __future__ import annotations

import logging
import os
import signal
import socket
import time
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import SessionLocal
from app.core.redis import ensure_consumer_group, get_redis_client, publish_stream_message, push_dlq
from app.models.base import AlertEngine, Severity
from app.models.tables import Alert, AllowlistEntry
from app.services.rule_engine import RuleAlertCandidate, RuleEngine
from sentinelx_shared.schemas import NormalizedEvent

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s [rule-worker] %(message)s",
)
logger = logging.getLogger("sentinelx.rule_worker")

GROUP_NAME = "cg-rule-engine"
BATCH_SIZE = 200
BLOCK_MS = 1000
RULES_DIR = Path(os.getenv("RULES_DIR", "/app/rules/detections"))
ALLOWLIST_PATH = Path(os.getenv("ALLOWLIST_PATH", "/app/rules/allowlists.yml"))


def persist_alert_candidate(db: Session, candidate: RuleAlertCandidate) -> tuple[Alert, bool]:
    """Persist alert with sliding-window dedup update. Returns (alert, is_new)."""
    existing = db.scalar(
        select(Alert)
        .where(
            Alert.dedup_key == candidate.dedup_key,
            Alert.last_seen >= candidate.first_seen,
        )
        .order_by(Alert.last_seen.desc())
        .limit(1)
    )
    if existing:
        existing.hit_count += 1
        existing.last_seen = max(existing.last_seen, candidate.last_seen)
        existing.explanation = candidate.explanation
        existing.related_event_ids = list(
            dict.fromkeys((existing.related_event_ids or []) + candidate.related_event_ids)
        )[-50:]
        db.commit()
        db.refresh(existing)
        return existing, False

    alert = Alert(
        dedup_key=candidate.dedup_key,
        engine=AlertEngine.RULE,
        rule_id=candidate.rule_id,
        rule_name=candidate.rule_name,
        severity=Severity(candidate.severity),
        confidence=candidate.confidence,
        attack_stage=candidate.attack_stage,
        mitre_tactic=candidate.mitre_tactic,
        mitre_technique=candidate.mitre_technique,
        src_ip=candidate.src_ip,
        dst_ip=candidate.dst_ip,
        dst_port=candidate.dst_port,
        first_seen=candidate.first_seen,
        last_seen=candidate.last_seen,
        hit_count=1,
        suppressed=candidate.suppressed,
        explanation=candidate.explanation,
        related_event_ids=candidate.related_event_ids,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert, True


def _load_db_allowlist(db: Session) -> list[dict[str, object]]:
    entries = db.scalars(select(AllowlistEntry)).all()
    return [
        {"entry_type": e.entry_type, "value": e.value, "rule_id": e.rule_id}
        for e in entries
    ]


class RuleWorker:
    def __init__(self) -> None:
        self.settings = get_settings()
        self.redis = get_redis_client(self.settings)
        self.engine = RuleEngine(RULES_DIR, ALLOWLIST_PATH)
        self.consumer_name = f"rule-{socket.gethostname()}-{os.getpid()}"
        self.running = True
        self._last_reload = time.monotonic()
        self._db_allowlist: list[dict[str, object]] = []
        self._reload_signal_key = "sentinelx:rules:reload_ts"
        self._seen_reload_ts = self.redis.get(self._reload_signal_key) or ""

    def stop(self, *_: object) -> None:
        self.running = False

    def _maybe_reload(self) -> None:
        if time.monotonic() - self._last_reload < 5.0:
            return
        self._last_reload = time.monotonic()
        try:
            sig = self.redis.get(self._reload_signal_key) or ""
            if sig != self._seen_reload_ts:
                count = self.engine.reload()
                self._seen_reload_ts = sig
                logger.info("Hot-reloaded %d YAML rules on signal", count)
            with SessionLocal() as db:
                self._db_allowlist = _load_db_allowlist(db)
        except Exception as exc:
            logger.warning("Rule reload check failed: %s", exc)

    def run(self) -> None:
        ensure_consumer_group(self.redis, self.settings.redis_stream_events, GROUP_NAME)
        logger.info(
            "Started rule worker consumer=%s rules=%d dir=%s",
            self.consumer_name,
            len(self.engine.rules),
            RULES_DIR,
        )
        while self.running:
            try:
                self._maybe_reload()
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
                    ack_ids: list[str] = []
                    for msg_id, fields in messages:
                        try:
                            ev = NormalizedEvent.from_stream_dict(fields)
                        except Exception as exc:
                            push_dlq(
                                self.redis,
                                self.settings.redis_stream_dlq,
                                source="rule-worker",
                                reason=str(exc),
                                raw=str(fields),
                                maxlen=self.settings.redis_dlq_maxlen,
                            )
                            ack_ids.append(msg_id)
                            continue

                        candidates = self.engine.process_event(ev, extra_allowlist=self._db_allowlist)
                        if candidates:
                            with SessionLocal() as db:
                                for cand in candidates:
                                    alert, is_new = persist_alert_candidate(db, cand)
                                    publish_stream_message(
                                        self.redis,
                                        self.settings.redis_stream_alerts,
                                        fields={
                                            "alert_id": str(alert.id),
                                            "event_kind": "alert.created" if is_new else "alert.updated",
                                            "severity": alert.severity.value,
                                            "rule_id": alert.rule_id or "",
                                            "suppressed": str(alert.suppressed).lower(),
                                        },
                                        maxlen=self.settings.redis_alerts_maxlen,
                                    )
                        ack_ids.append(msg_id)

                    if ack_ids:
                        self.redis.xack(self.settings.redis_stream_events, GROUP_NAME, *ack_ids)
            except Exception as exc:
                logger.exception("Error in rule worker loop: %s", exc)
                time.sleep(1.0)


def main() -> None:
    worker = RuleWorker()
    signal.signal(signal.SIGTERM, worker.stop)
    signal.signal(signal.SIGINT, worker.stop)
    worker.run()


if __name__ == "__main__":
    main()
