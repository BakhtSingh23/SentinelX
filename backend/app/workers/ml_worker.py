"""Score every normalized event with the active model and emit ML alerts.

Runs as its own Redis Streams consumer group, so a slow model load or a scoring
stall cannot hold up rule-based detection. Alerts go into the same ``stream:alerts``
channel the rule engine uses, which means the correlation worker, the incident API
and the console's WebSocket pick them up with no special casing.

If no verified artifact is present the worker logs that plainly and idles. It does
not fall back to a heuristic and call it a model.
"""

from __future__ import annotations

import logging
import os
import signal
import socket
import time
from datetime import datetime
from pathlib import Path

from sqlalchemy import select

from app.core.config import get_settings
from app.core.db import SessionLocal
from app.core.redis import ensure_consumer_group, get_redis_client, publish_stream_message, push_dlq
from app.models.base import AlertEngine
from app.models.tables import MLModel
from app.services.alert_writer import AlertCandidate, upsert_alert
from app.services.ml_inference import ModelBundle, ModelLoadError, latest_model_dir, load_bundle
from sentinelx_shared.schemas import NormalizedEvent

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s [ml-worker] %(message)s",
)
logger = logging.getLogger("sentinelx.ml_worker")

GROUP_NAME = "cg-ml-engine"
BATCH_SIZE = 200
BLOCK_MS = 1000
ARTIFACTS_DIR = Path(os.getenv("ML_ARTIFACTS_DIR", "/app/ml/artifacts"))
CLASSIFIER_PREFERENCE = os.getenv("ML_CLASSIFIER", "random_forest")
# Below this probability the classifier stays quiet. A label with 0.4 confidence is
# a guess, and a SOC that alerts on guesses stops being read.
CLASSIFIER_THRESHOLD = float(os.getenv("ML_CLASSIFIER_THRESHOLD", "0.75"))

# Only classes the rules also cover get mapped; anything else is reported as an
# anomaly with no ATT&CK claim, rather than borrowing a technique it has not earned.
CLASS_METADATA: dict[str, dict[str, str]] = {
    "port_scan": {"severity": "medium", "stage": "recon", "tactic": "Reconnaissance", "technique": "T1046"},
    "brute_force": {"severity": "high", "stage": "access", "tactic": "Credential Access", "technique": "T1110.001"},
    "c2_beacon": {"severity": "high", "stage": "c2", "tactic": "Command and Control", "technique": "T1071.001"},
    "dns_tunnel": {"severity": "high", "stage": "c2", "tactic": "Command and Control", "technique": "T1071.004"},
    "exfil": {"severity": "high", "stage": "exfil", "tactic": "Exfiltration", "technique": "T1041"},
}


def _ensure_model_row(db, bundle: ModelBundle) -> object:
    """Register this version in ml_models so alerts can point at it."""
    row = db.scalar(select(MLModel).where(MLModel.version == bundle.version))
    if row is not None:
        return row.id
    metrics = bundle.metrics or {}
    row = MLModel(
        name="sentinelx-detection",
        version=bundle.version,
        dataset_name=str(metrics.get("dataset", {}).get("source", "lab-generator")),
        split_strategy=str(metrics.get("split", {}).get("strategy", "by session")),
        artifact_path=str(bundle.path),
        artifact_sha256=str((metrics.get("artifacts") or {}).get("model_rf.joblib", "")),
        feature_names=list(bundle.feature_names),
        metrics=metrics,
        lab_eval_metrics=metrics.get("models", {}),
        is_active=True,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row.id


class MLWorker:
    def __init__(self) -> None:
        self.settings = get_settings()
        self.redis = get_redis_client(self.settings)
        self.consumer_name = f"ml-{socket.gethostname()}-{os.getpid()}"
        self.running = True
        self.bundle: ModelBundle | None = None
        self.model_row_id = None
        self._last_load_attempt = 0.0
        self._load()

    def _load(self) -> None:
        self._last_load_attempt = time.monotonic()
        model_dir = latest_model_dir(ARTIFACTS_DIR)
        if model_dir is None:
            logger.warning(
                "no model artifact under %s; ML engine idle. Run 'make ml-train' and restart.",
                ARTIFACTS_DIR,
            )
            return
        try:
            self.bundle = load_bundle(model_dir, prefer=CLASSIFIER_PREFERENCE)
        except ModelLoadError as exc:
            logger.error("refusing to load %s: %s", model_dir, exc)
            self.bundle = None
            return
        try:
            with SessionLocal() as db:
                self.model_row_id = _ensure_model_row(db, self.bundle)
        except Exception as exc:
            logger.warning("could not register model version: %s", exc)
        logger.info(
            "loaded model %s from %s classes=%s threshold=%.2f",
            self.bundle.version,
            model_dir,
            self.bundle.classes,
            CLASSIFIER_THRESHOLD,
        )

    def stop(self, *_: object) -> None:
        self.running = False

    def _candidates(self, event: NormalizedEvent) -> list[AlertCandidate]:
        assert self.bundle is not None
        scored = self.bundle.score(event)
        out: list[AlertCandidate] = []
        first_seen = event.ts
        related = [event.event_id]

        label = scored.get("label")
        confidence = float(scored.get("confidence", 0.0))
        if label and label != "benign" and confidence >= CLASSIFIER_THRESHOLD:
            meta = CLASS_METADATA.get(str(label), {})
            out.append(
                AlertCandidate(
                    engine=AlertEngine.ML_CLF,
                    rule_id=f"ml:{label}",
                    rule_name=f"Model classified {str(label).replace('_', ' ')}",
                    severity=meta.get("severity", "medium"),
                    confidence=confidence,
                    attack_stage=meta.get("stage", "anomaly"),
                    mitre_tactic=meta.get("tactic"),
                    mitre_technique=meta.get("technique"),
                    src_ip=event.src_ip,
                    dst_ip=event.dst_ip,
                    dst_port=event.dst_port,
                    first_seen=first_seen,
                    last_seen=first_seen,
                    explanation={
                        "summary": f"Model {self.bundle.version} classified this flow as {label} at {confidence:.2f}",
                        "model_version": self.bundle.version,
                        "label": label,
                        "class_probabilities": scored.get("class_probabilities", {}),
                        "top_features": scored.get("top_features", []),
                        "shap": scored.get("shap_top", []),
                    },
                    related_event_ids=related,
                    model_version_id=self.model_row_id,  # type: ignore[arg-type]
                )
            )

        if scored.get("is_anomaly"):
            anomaly_score = float(scored.get("anomaly_score", 0.0))
            out.append(
                AlertCandidate(
                    engine=AlertEngine.ML_IF,
                    rule_id="ml:anomaly",
                    rule_name="Anomalous flow (Isolation Forest)",
                    severity="medium",
                    # Map the raw score into 0-1 without pretending it is a probability.
                    confidence=max(0.05, min(0.95, 0.5 + abs(anomaly_score) / 2.0)),
                    attack_stage="anomaly",
                    src_ip=event.src_ip,
                    dst_ip=event.dst_ip,
                    dst_port=event.dst_port,
                    first_seen=first_seen,
                    last_seen=first_seen,
                    explanation={
                        "summary": f"Isolation Forest scored this flow {anomaly_score:.3f} (below the fitted threshold)",
                        "model_version": self.bundle.version,
                        "anomaly_score": anomaly_score,
                        "top_features": scored.get("top_features", []),
                        "shap": scored.get("shap_top", []),
                        "note": "anomaly score is not a probability",
                    },
                    related_event_ids=related,
                    model_version_id=self.model_row_id,  # type: ignore[arg-type]
                )
            )
        return out

    def _process(self, messages: list[tuple[str, dict[str, str]]]) -> None:
        if not messages or self.bundle is None:
            return
        ack_ids: list[str] = []
        for message_id, fields in messages:
            try:
                event = NormalizedEvent.from_stream_dict(fields)
            except Exception as exc:
                push_dlq(
                    self.redis,
                    self.settings.redis_stream_dlq,
                    source="ml-worker",
                    reason=str(exc),
                    raw=str(fields),
                    maxlen=self.settings.redis_dlq_maxlen,
                )
                ack_ids.append(message_id)
                continue

            try:
                candidates = self._candidates(event)
            except Exception as exc:
                logger.warning("scoring failed for %s: %s", message_id, exc)
                ack_ids.append(message_id)
                continue

            if candidates:
                with SessionLocal() as db:
                    for candidate in candidates:
                        alert, is_new = upsert_alert(db, candidate)
                        publish_stream_message(
                            self.redis,
                            self.settings.redis_stream_alerts,
                            fields={
                                "alert_id": str(alert.id),
                                "event_kind": "alert.created" if is_new else "alert.updated",
                                "severity": alert.severity.value,
                                "rule_id": alert.rule_id or "",
                                "engine": alert.engine.value,
                                "suppressed": str(alert.suppressed).lower(),
                            },
                            maxlen=self.settings.redis_alerts_maxlen,
                        )
            ack_ids.append(message_id)

        if ack_ids:
            self.redis.xack(self.settings.redis_stream_events, GROUP_NAME, *ack_ids)

    def run(self) -> None:
        if self.bundle is None:
            logger.warning("ML engine has no model; staying up and idle")
            while self.running:
                time.sleep(5.0)
                # A model can appear while the stack is running: retry every 60s.
                if time.monotonic() - self._last_load_attempt > 60.0:
                    self._load()
                    if self.bundle is not None:
                        break
            if self.bundle is None:
                return

        ensure_consumer_group(self.redis, self.settings.redis_stream_events, GROUP_NAME)
        logger.info(
            "ML worker started consumer=%s stream=%s model=%s",
            self.consumer_name,
            self.settings.redis_stream_events,
            self.bundle.version,
        )
        while self.running:
            try:
                response = self.redis.xreadgroup(
                    groupname=GROUP_NAME,
                    consumername=self.consumer_name,
                    streams={self.settings.redis_stream_events: ">"},
                    count=BATCH_SIZE,
                    block=BLOCK_MS,
                )
                if not response:
                    continue
                for _stream, messages in response:
                    self._process(messages)
            except Exception as exc:
                logger.exception("ML worker loop error: %s", exc)
                time.sleep(1.0)


def main() -> None:
    worker = MLWorker()
    signal.signal(signal.SIGTERM, worker.stop)
    signal.signal(signal.SIGINT, worker.stop)
    worker.run()


if __name__ == "__main__":
    main()
