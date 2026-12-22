"""Engine-agnostic alert writer.

The rule engine and the ML engine produce the same kind of alert from different
evidence, so they share one write path. Keeping this separate from the rule
worker's own persistence means the ML engine cannot accidentally diverge on
deduplication or on how a repeat hit is recorded.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.base import AlertEngine, Severity
from app.models.tables import Alert


@dataclass
class AlertCandidate:
    """One alert, from any engine, before persistence."""

    engine: AlertEngine
    rule_name: str
    severity: str
    confidence: float
    attack_stage: str
    first_seen: datetime
    last_seen: datetime
    rule_id: str | None = None
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    suppressed: bool = False
    explanation: dict[str, Any] = field(default_factory=dict)
    related_event_ids: list[str] = field(default_factory=list)
    model_version_id: uuid.UUID | None = None
    dedup_key: str | None = None

    def compute_dedup_key(self) -> str:
        """Stable per (engine, label, host pair, port) so a burst is one alert."""
        if self.dedup_key:
            return self.dedup_key
        raw = "|".join(
            [
                self.engine.value,
                self.rule_id or self.rule_name,
                self.src_ip or "",
                self.dst_ip or "",
                str(self.dst_port if self.dst_port is not None else ""),
            ]
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def upsert_alert(db: Session, candidate: AlertCandidate) -> tuple[Alert, bool]:
    """Insert a new alert, or fold a repeat into the existing one.

    Returns (alert, is_new). A repeat increments hit_count and extends last_seen
    rather than writing a second row, which is what keeps a 400-flow exfiltration
    from becoming 400 alerts.
    """
    dedup_key = candidate.compute_dedup_key()
    existing = db.scalar(
        select(Alert)
        .where(Alert.dedup_key == dedup_key)
        .where(Alert.last_seen >= candidate.first_seen)
        .order_by(Alert.last_seen.desc())
        .limit(1)
    )

    if existing is not None:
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
        dedup_key=dedup_key,
        engine=candidate.engine,
        rule_id=candidate.rule_id,
        rule_name=candidate.rule_name,
        model_version_id=candidate.model_version_id,
        severity=Severity(candidate.severity),
        confidence=max(0.0, min(1.0, candidate.confidence)),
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


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
