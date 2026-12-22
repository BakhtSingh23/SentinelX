"""Tests for the training pipeline's contract, not its accuracy.

Accuracy on generated lab traffic is reported in the model card; these tests pin
the things that would silently invalidate it: a leaking split, a feature order that
drifts from the serving contract, a missing class, and a dataset that loads when it
should fail.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("sklearn", reason="scikit-learn is an optional [ml] extra")
pytest.importorskip("pandas", reason="pandas is an optional [ml] extra")

from sentinelx_shared.features import FLOW_FEATURE_NAMES  # noqa: E402

from ml.dataset import build_from_csv, build_from_lab  # noqa: E402
from ml.labgen import ATTACK_CLASSES  # noqa: E402
from ml.train import split_by_session  # noqa: E402


@pytest.fixture(scope="module")
def dataset():
    return build_from_lab(sessions_per_class=2, seed=11)


def test_dataset_covers_every_attack_class(dataset) -> None:
    assert set(dataset.labels) == set(ATTACK_CLASSES)
    summary = dataset.summary()
    for label in ATTACK_CLASSES:
        assert summary["by_label"][label] > 0, f"{label} produced no flows"


def test_feature_order_matches_the_serving_contract(dataset) -> None:
    # The order is what the model was fitted on; inference builds its vector from
    # FLOW_FEATURE_NAMES, so a mismatch here is a silent skew bug.
    assert dataset.feature_names == FLOW_FEATURE_NAMES
    for row in dataset.rows[:20]:
        assert list(row.keys()) == list(FLOW_FEATURE_NAMES)


def test_no_identifier_leaks_into_the_features(dataset) -> None:
    forbidden = {"src_ip", "dst_ip", "ts", "uid", "src_port", "event_id"}
    assert forbidden.isdisjoint(set(dataset.feature_names))


def test_session_split_has_no_overlap(dataset) -> None:
    train_idx, test_idx = split_by_session(dataset)
    assert len(train_idx) > 0 and len(test_idx) > 0
    train_sessions = {dataset.sessions[i] for i in train_idx}
    test_sessions = {dataset.sessions[i] for i in test_idx}
    assert train_sessions.isdisjoint(test_sessions), "a session appears in both halves"
    assert len(train_sessions | test_sessions) == len(set(dataset.sessions))


def test_split_is_deterministic(dataset) -> None:
    first = split_by_session(dataset)
    second = split_by_session(dataset)
    assert list(first[0]) == list(second[0])
    assert list(first[1]) == list(second[1])


def test_csv_loader_refuses_a_file_without_features(tmp_path: Path) -> None:
    path = tmp_path / "broken.csv"
    path.write_text("duration,label\n1.0,benign\n")
    with pytest.raises(SystemExit, match="missing feature columns"):
        build_from_csv(path)


def test_csv_loader_refuses_a_file_without_labels(tmp_path: Path) -> None:
    import pandas as pd

    path = tmp_path / "nolabels.csv"
    pd.DataFrame([{name: 0.0 for name in FLOW_FEATURE_NAMES}]).to_csv(path, index=False)
    with pytest.raises(SystemExit, match="no label column"):
        build_from_csv(path)


def test_csv_loader_accepts_a_well_formed_file(tmp_path: Path) -> None:
    import pandas as pd

    rows = [{name: float(i) for name in FLOW_FEATURE_NAMES} for i in range(6)]
    frame = pd.DataFrame(rows)
    frame["label"] = ["benign", "benign", "port_scan", "port_scan", "exfil", "exfil"]
    frame["session"] = ["s1", "s1", "s2", "s2", "s3", "s3"]
    path = tmp_path / "good.csv"
    frame.to_csv(path, index=False)

    dataset = build_from_csv(path)
    assert len(dataset) == 6
    assert dataset.feature_names == FLOW_FEATURE_NAMES
    assert dataset.summary()["sessions"] == 3


def test_dataset_digest_changes_when_the_data_changes(dataset) -> None:
    other = build_from_lab(sessions_per_class=2, seed=12)
    assert other.summary()["digest"] != dataset.summary()["digest"]
    # Same seed, same digest: the generator is reproducible.
    again = build_from_lab(sessions_per_class=2, seed=11)
    assert again.summary()["digest"] == dataset.summary()["digest"]
    json.dumps(dataset.summary())  # summary must stay JSON-serialisable for the artifact
