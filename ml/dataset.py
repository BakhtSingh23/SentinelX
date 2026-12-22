"""Build the labelled feature dataset the models train on.

Two sources, in priority order:

1. ``--public-csv``: a CIC-IDS2017 or UNSW-NB15 CSV that has already been put
   through this repo's Zeek pipeline (see docs/model-card.md for the exact
   procedure). Not bundled, not downloadable here.
2. The repo's own lab generator (``ml/labgen.py``), which emits Zeek records for a
   known attack class per session.

Either way the feature vector comes from
``sentinelx_shared.features.extract_flow_features`` — the same call live inference
makes — so training and serving cannot drift.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from sentinelx_shared.features import FLOW_FEATURE_NAMES, extract_flow_features
from sentinelx_shared.schemas import LogType
from sentinelx_shared.zeek_parser import parse_zeek_line

from ml.labgen import ATTACK_CLASSES, generate_session

# conn.log records are flows; dns.log records are scored too, because DNS
# tunnelling is only visible in the query, not in the connection. The feature
# vector already carries query length, subdomain entropy, digit ratio and label
# count, and inference scores the same two log types.
FLOW_LOG_TYPES = {LogType.CONN, LogType.DNS}


@dataclass
class Dataset:
    rows: list[dict[str, float]]
    labels: list[str]
    sessions: list[str]
    feature_names: tuple[str, ...]
    digest: str

    def __len__(self) -> int:
        return len(self.rows)

    def summary(self) -> dict[str, object]:
        by_label: dict[str, int] = {}
        for label in self.labels:
            by_label[label] = by_label.get(label, 0) + 1
        return {
            "flows": len(self.rows),
            "sessions": len(set(self.sessions)),
            "by_label": by_label,
            "features": len(self.feature_names),
            "digest": self.digest,
        }


def _digest(rows: list[dict[str, float]], labels: list[str]) -> str:
    payload = json.dumps(
        {"features": FLOW_FEATURE_NAMES, "rows": rows, "labels": labels},
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def build_from_lab(sessions_per_class: int, seed: int = 7) -> Dataset:
    rows: list[dict[str, float]] = []
    labels: list[str] = []
    sessions: list[str] = []

    for class_index, attack in enumerate(ATTACK_CLASSES):
        for n in range(sessions_per_class):
            session_seed = seed * 1000 + class_index * 100 + n
            records = generate_session(attack, session_seed)
            for record in records:
                if record.log_type not in FLOW_LOG_TYPES:
                    continue
                parsed = parse_zeek_line(
                    json.dumps(record.payload), record.log_type, capture_id=record.session
                )
                if not parsed.ok or parsed.event is None:
                    continue
                features = extract_flow_features(parsed.event)
                rows.append(features)
                labels.append(record.label)
                sessions.append(record.session)

    return Dataset(rows, labels, sessions, FLOW_FEATURE_NAMES, _digest(rows, labels))


def build_from_csv(path: Path) -> Dataset:
    """Load a pre-processed CSV: one column per feature, plus label and session."""
    import pandas as pd

    frame = pd.read_csv(path)
    missing = [name for name in FLOW_FEATURE_NAMES if name not in frame.columns]
    if missing:
        raise SystemExit(f"{path} is missing feature columns: {', '.join(missing[:6])}")
    if "label" not in frame.columns:
        raise SystemExit(f"{path} has no label column")

    session_col = "session" if "session" in frame.columns else None
    rows = frame[list(FLOW_FEATURE_NAMES)].astype(float).to_dict(orient="records")
    labels = [str(value) for value in frame["label"].tolist()]
    sessions = (
        [str(value) for value in frame[session_col].tolist()]
        if session_col
        else [f"row-{index}" for index in range(len(frame))]
    )
    return Dataset(rows, labels, sessions, FLOW_FEATURE_NAMES, _digest(rows, labels))


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the SentinelX training dataset")
    parser.add_argument("--sessions", type=int, default=12, help="sessions per class (lab source)")
    parser.add_argument("--public-csv", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=Path("ml/artifacts/dataset.json"))
    args = parser.parse_args()

    dataset = build_from_csv(args.public_csv) if args.public_csv else build_from_lab(args.sessions)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(dataset.summary(), indent=2))
    print(json.dumps(dataset.summary(), indent=2))


if __name__ == "__main__":
    main()
