"""Load a trained model version and score flows with it.

Inference must use the same feature function as training, so this module only ever
calls ``sentinelx_shared.features.extract_flow_features``. It never re-derives
features, because that is how train/serve skew starts.

The loader is deliberately strict: a model directory missing its metrics, its
feature list, or a hash that does not match the artifact is refused rather than
loaded with a warning. An unverifiable model is worse than no model.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentinelx_shared.features import FLOW_FEATURE_NAMES, extract_flow_features
from sentinelx_shared.schemas import NormalizedEvent

logger = logging.getLogger("sentinelx.ml")

# A flow is only scored if the model was trained on exactly this feature vector,
# in this order. Changing one without the other is the bug this guards against.
EXPECTED_FEATURES = list(FLOW_FEATURE_NAMES)


class ModelLoadError(RuntimeError):
    """Raised when an artifact directory cannot be trusted."""


@dataclass
class ModelBundle:
    version: str
    path: Path
    feature_names: list[str]
    metrics: dict[str, Any]
    iso: Any = None
    classifier: Any = None
    classes: list[str] = field(default_factory=list)

    def score(self, event: NormalizedEvent) -> dict[str, Any]:
        """Score one event. Returns the label, confidence and top contributing features."""
        import numpy as np

        features = extract_flow_features(event)
        vector = np.array([[features[name] for name in self.feature_names]], dtype=float)

        result: dict[str, Any] = {
            "model_version": self.version,
            "features": {name: round(float(features[name]), 6) for name in self.feature_names},
        }

        if self.iso is not None:
            iso_score = float(self.iso.score_samples(vector)[0])
            result["anomaly_score"] = round(iso_score, 6)
            result["is_anomaly"] = bool(self.iso.predict(vector)[0] == -1)

        if self.classifier is not None and self.classes:
            proba = self.classifier.predict_proba(vector)[0]
            index = int(np.argmax(proba))
            result["label"] = self.classes[index]
            result["confidence"] = round(float(proba[index]), 6)
            result["class_probabilities"] = {
                name: round(float(p), 6) for name, p in zip(self.classifier.classes_, proba)
            }
            result["top_features"] = top_contributing_features(self.classifier, features)

        return result


def top_contributing_features(
    classifier: Any,
    features: dict[str, float],
    limit: int = 5,
) -> list[dict[str, float]]:
    """Rank features by global importance times this flow's value.

    This is the cheap, honest explanation: it is not SHAP. It says which features
    the model leans on most overall and which of those this flow actually has a
    value for. A SHAP-based attribution is the next step and is tracked as such in
    the model card rather than being quietly claimed here.
    """
    importances = getattr(classifier, "feature_importances_", None)
    if importances is None:
        return []
    pairs = []
    for name, importance in zip(FLOW_FEATURE_NAMES, importances):
        value = float(features.get(name, 0.0))
        if value == 0.0:
            continue
        pairs.append(
            {
                "feature": name,  # type: ignore[dict-item]
                "value": round(value, 6),
                "importance": round(float(importance), 6),
                "weight": round(float(importance) * abs(value), 6),
            }
        )
    pairs.sort(key=lambda item: item["weight"], reverse=True)
    return pairs[:limit]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_bundle(model_dir: Path, prefer: str = "random_forest") -> ModelBundle:
    """Load and verify one versioned model directory."""
    import joblib

    metrics_path = model_dir / "metrics.json"
    features_path = model_dir / "feature_names.json"
    if not metrics_path.exists() or not features_path.exists():
        raise ModelLoadError(f"{model_dir} is missing metrics.json or feature_names.json")

    metrics = json.loads(metrics_path.read_text())
    feature_names = json.loads(features_path.read_text())
    if feature_names != EXPECTED_FEATURES:
        raise ModelLoadError(
            "feature list does not match FLOW_FEATURE_NAMES; retrain rather than serving a skewed model"
        )

    artifacts = metrics.get("artifacts", {})
    iso = None
    classifier = None

    iso_path = model_dir / "model_if.joblib"
    if iso_path.exists():
        expected = artifacts.get("model_if.joblib")
        if expected and expected != _sha256(iso_path):
            raise ModelLoadError(f"hash mismatch for {iso_path.name}")
        iso = joblib.load(iso_path)

    clf_name = "model_rf.joblib" if prefer == "random_forest" else "model_hgb.joblib"
    clf_path = model_dir / clf_name
    if clf_path.exists():
        expected = artifacts.get(clf_name)
        if expected and expected != _sha256(clf_path):
            raise ModelLoadError(f"hash mismatch for {clf_path.name}")
        classifier = joblib.load(clf_path)

    if iso is None and classifier is None:
        raise ModelLoadError(f"{model_dir} contains no loadable model")

    return ModelBundle(
        version=str(metrics.get("version", model_dir.name)),
        path=model_dir,
        feature_names=feature_names,
        metrics=metrics,
        iso=iso,
        classifier=classifier,
        classes=[str(name) for name in (classifier.classes_ if classifier is not None else [])],
    )


def latest_model_dir(artifacts_root: Path) -> Path | None:
    if not artifacts_root.exists():
        return None
    candidates = sorted(
        (path for path in artifacts_root.iterdir() if path.is_dir() and (path / "metrics.json").exists()),
        key=lambda path: path.name,
    )
    return candidates[-1] if candidates else None
