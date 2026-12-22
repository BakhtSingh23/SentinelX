"""Tests for the ML inference contract.

These do not depend on a trained artifact being present: the bundle is built
in-process from a tiny model, so the checks are about the contract (feature order,
hash verification, explanation shape) rather than about model quality.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from app.services.ml_inference import (
    EXPECTED_FEATURES,
    ModelBundle,
    ModelLoadError,
    latest_model_dir,
    load_bundle,
)
from sentinelx_shared.features import FLOW_FEATURE_NAMES
from sentinelx_shared.schemas import LogType
from sentinelx_shared.zeek_parser import parse_zeek_line

sklearn = pytest.importorskip("sklearn", reason="scikit-learn is an optional [ml] extra")


def _event(conn_state: str = "SF", dst_port: int = 8443, orig_bytes: int = 200):
    raw = json.dumps(
        {
            "ts": 1734900000.0,
            "uid": "Cml1",
            "id.orig_h": "172.28.10.10",
            "id.orig_p": 45000,
            "id.resp_h": "172.28.20.10",
            "id.resp_p": dst_port,
            "proto": "tcp",
            "duration": 0.02,
            "orig_bytes": orig_bytes,
            "resp_bytes": 140,
            "orig_pkts": 2,
            "resp_pkts": 2,
            "conn_state": conn_state,
            "history": "ShADadFf",
        }
    )
    parsed = parse_zeek_line(raw, LogType.CONN)
    assert parsed.ok and parsed.event is not None
    return parsed.event


def _tiny_bundle() -> ModelBundle:
    import numpy as np
    from sklearn.ensemble import IsolationForest, RandomForestClassifier

    rows = []
    labels = []
    for index in range(40):
        row = {name: 0.0 for name in FLOW_FEATURE_NAMES}
        row["dst_port_bucket_https"] = 1.0
        row["total_bytes"] = 100.0 + index
        rows.append([row[name] for name in FLOW_FEATURE_NAMES])
        labels.append("benign" if index % 2 else "c2_beacon")
    X = np.array(rows)
    iso = IsolationForest(n_estimators=10, random_state=0).fit(X)
    clf = RandomForestClassifier(n_estimators=10, random_state=0).fit(X, labels)
    return ModelBundle(
        version="test",
        path=Path("/tmp/does-not-exist"),
        feature_names=list(FLOW_FEATURE_NAMES),
        metrics={},
        iso=iso,
        classifier=clf,
        classes=[str(name) for name in clf.classes_],
    )


def test_feature_list_is_the_shared_contract() -> None:
    assert EXPECTED_FEATURES == list(FLOW_FEATURE_NAMES)


def test_score_returns_label_confidence_and_contributions() -> None:
    bundle = _tiny_bundle()
    result = bundle.score(_event())
    assert result["model_version"] == "test"
    assert result["label"] in {"benign", "c2_beacon"}
    assert 0.0 <= result["confidence"] <= 1.0
    assert "anomaly_score" in result and "is_anomaly" in result
    assert result["top_features"], "an explanation is required, not optional"
    top = result["top_features"][0]
    assert {"feature", "value", "importance", "weight"} <= set(top)
    # Only features the flow actually carries are offered as explanations.
    assert all(entry["value"] != 0.0 for entry in result["top_features"])


def test_top_features_are_ranked_by_weight() -> None:
    bundle = _tiny_bundle()
    features = bundle.score(_event())["top_features"]
    weights = [entry["weight"] for entry in features]
    assert weights == sorted(weights, reverse=True)


def test_loader_refuses_a_feature_list_that_does_not_match(tmp_path: Path) -> None:
    (tmp_path / "metrics.json").write_text(json.dumps({"version": "x", "artifacts": {}}))
    (tmp_path / "feature_names.json").write_text(json.dumps(["duration", "orig_bytes"]))
    with pytest.raises(ModelLoadError, match="does not match"):
        load_bundle(tmp_path)


def test_loader_refuses_a_tampered_artifact(tmp_path: Path) -> None:
    import joblib

    (tmp_path / "feature_names.json").write_text(json.dumps(list(FLOW_FEATURE_NAMES)))
    bundle = _tiny_bundle()
    joblib.dump(bundle.classifier, tmp_path / "model_rf.joblib")
    (tmp_path / "metrics.json").write_text(
        json.dumps({"version": "x", "artifacts": {"model_rf.joblib": "deadbeef" * 8}})
    )
    with pytest.raises(ModelLoadError, match="hash mismatch"):
        load_bundle(tmp_path)


def test_latest_model_dir_picks_the_newest_version(tmp_path: Path) -> None:
    for name in ("20260101T000000Z-lab", "20260202T000000Z-lab"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "metrics.json").write_text("{}")
    (tmp_path / "not-a-version").mkdir()
    latest = latest_model_dir(tmp_path)
    assert latest is not None and latest.name == "20260202T000000Z-lab"
    assert latest_model_dir(tmp_path / "missing") is None
