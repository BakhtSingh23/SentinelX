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
                name: round(float(p), 6) for name, p in zip(self.classifier.classes_, proba, strict=False)
            }
            result["top_features"] = top_contributing_features(self.classifier, features)
            shap_top = explain_with_shap(self.classifier, self.feature_names, features)
            if shap_top:
                result["shap_top"] = shap_top

        return result


def explain_with_shap(
    classifier: Any,
    feature_names: list[str],
    features: dict[str, float],
    limit: int = 5,
) -> list[dict[str, float]]:
    """Per-flow SHAP attribution for the predicted class.

    SHAP answers "how much did this flow's own feature values move the prediction",
    which is a different and better question than global importance. It is wrapped
    in a guard because it is an optional dependency: when shap is missing or the
    model type is unsupported, this returns an empty list and the caller falls back
    to the importance heuristic rather than failing the alert.
    """
    try:
        import numpy as np
        import shap
    except ImportError:
        return []

    try:
        explainer = shap.TreeExplainer(classifier)
        vector = np.array([[features[name] for name in feature_names]], dtype=float)
        values = explainer.shap_values(vector)
        if isinstance(values, list):
            proba = classifier.predict_proba(vector)[0]
            predicted = int(np.argmax(proba))
            attributions = np.asarray(values[predicted])[0]
        else:
            array = np.asarray(values)
            if array.ndim == 3:
                proba = classifier.predict_proba(vector)[0]
                predicted = int(np.argmax(proba))
                attributions = array[0, :, predicted]
            else:
                attributions = array[0]
    except Exception:
        return []

    pairs = [
        {
            "feature": name,  # type: ignore[dict-item]
            "value": round(float(features[name]), 6),
            "shap": round(float(attribution), 6),
        }
        for name, attribution in zip(feature_names, attributions, strict=False)
        if abs(float(attribution)) > 1e-9
    ]
    pairs.sort(key=lambda item: abs(item["shap"]), reverse=True)  # type: ignore[arg-type]
    return pairs[:limit]


def top_contributing_features(
    classifier: Any,
    features: dict[str, float],
    limit: int = 5,
) -> list[dict[str, float]]:
    """Rank features by global importance times this flow's value.

    The fallback when SHAP is unavailable. It says which features the model leans
    on most overall and which of those this flow actually carries a value for; it
    is a coarser statement than a per-flow SHAP attribution, and the alert carries
    both keys separately so the UI can label which one it is showing.
    """
    importances = getattr(classifier, "feature_importances_", None)
    if importances is None:
        return []
    pairs = []
    for name, importance in zip(FLOW_FEATURE_NAMES, importances, strict=False):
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
