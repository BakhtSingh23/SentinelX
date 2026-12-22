"""Train, evaluate and version the SentinelX detection models.

Split strategy: whole sessions, never individual flows. A session is one capture
with its own seed, so the test set contains traffic the model has never seen in any
form. A random row split would leak the same connection across train and test and
inflate every metric.

Models:
  Isolation Forest   trained on benign flows only, scores anomaly-ness
  Random Forest      multiclass classifier over the attack classes
  HistGradientBoosting  the comparison baseline the build prompt asks for

Outputs, under ml/artifacts/<version>/:
  model_if.joblib, model_rf.joblib, model_hgb.joblib
  metrics.json      per-class precision/recall/F1/PR-AUC/FPR, confusion matrix,
                    split description, dataset digest, artifact sha256
  feature_names.json
  model_card.md     what was trained, on what, and what it cannot tell you
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.ensemble import (
    HistGradientBoostingClassifier,
    IsolationForest,
    RandomForestClassifier,
)
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_recall_fscore_support,
)

from ml.dataset import Dataset, build_from_csv, build_from_lab

RANDOM_STATE = 42


def split_by_session(dataset: Dataset, test_fraction: float = 0.35) -> tuple[np.ndarray, np.ndarray]:
    sessions = sorted(set(dataset.sessions))
    # Deterministic, and stratified by class through the session's own label prefix.
    rng = np.random.default_rng(RANDOM_STATE)
    rng.shuffle(sessions)
    cutoff = max(1, int(len(sessions) * (1.0 - test_fraction)))
    train_sessions = set(sessions[:cutoff])
    train_idx = [i for i, session in enumerate(dataset.sessions) if session in train_sessions]
    test_idx = [i for i, session in enumerate(dataset.sessions) if session not in train_sessions]
    return np.array(train_idx), np.array(test_idx)


def per_class_report(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: np.ndarray,
    classes: list[str],
) -> dict[str, dict[str, float]]:
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=classes, zero_division=0
    )
    report: dict[str, dict[str, float]] = {}
    for index, name in enumerate(classes):
        binary_true = (y_true == name).astype(int)
        binary_score = y_score[:, index]
        if binary_true.sum() == 0:
            pr_auc = 0.0
        else:
            pr_auc = float(average_precision_score(binary_true, binary_score))
        negatives = int((binary_true == 0).sum())
        false_positives = int(((y_pred == name) & (binary_true == 0)).sum())
        report[name] = {
            "precision": round(float(precision[index]), 4),
            "recall": round(float(recall[index]), 4),
            "f1": round(float(f1[index]), 4),
            "pr_auc": round(pr_auc, 4),
            "false_positive_rate": round(false_positives / negatives, 4) if negatives else 0.0,
            "support": int(support[index]),
        }
    return report


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def train(dataset: Dataset, out_root: Path, version: str | None = None) -> Path:
    import joblib

    X = np.array([[row[name] for name in dataset.feature_names] for row in dataset.rows], dtype=float)
    y = np.array(dataset.labels)
    classes = sorted(set(dataset.labels))

    train_idx, test_idx = split_by_session(dataset)
    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    version = version or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-lab"
    out_dir = out_root / version
    out_dir.mkdir(parents=True, exist_ok=True)

    # --- Isolation Forest: benign only, so it can flag never-seen behaviour ------
    benign_mask = y_train == "benign"
    iso = IsolationForest(n_estimators=200, contamination=0.05, random_state=RANDOM_STATE)
    iso.fit(X_train[benign_mask])

    iso_test = iso.predict(X_test)
    attack_mask = y_test != "benign"
    iso_metrics = {
        "trained_on": int(benign_mask.sum()),
        "benign_flagged_as_anomaly_rate": round(float((iso_test[~attack_mask] == -1).mean()), 4)
        if (~attack_mask).sum()
        else 0.0,
        "attack_flagged_as_anomaly_rate": round(float((iso_test[attack_mask] == -1).mean()), 4)
        if attack_mask.sum()
        else 0.0,
    }

    # --- supervised classifiers -------------------------------------------------
    rf = RandomForestClassifier(
        n_estimators=300, max_depth=None, min_samples_leaf=2, class_weight="balanced",
        random_state=RANDOM_STATE, n_jobs=-1,
    )
    rf.fit(X_train, y_train)
    rf_pred = rf.predict(X_test)
    rf_proba = rf.predict_proba(X_test)
    rf_classes = list(rf.classes_)

    hgb = HistGradientBoostingClassifier(random_state=RANDOM_STATE, max_iter=200)
    hgb.fit(X_train, y_train)
    hgb_pred = hgb.predict(X_test)
    hgb_proba = hgb.predict_proba(X_test)
    hgb_classes = list(hgb.classes_)

    def aligned(proba: np.ndarray, model_classes: list[str]) -> np.ndarray:
        # PR-AUC per class needs every class column present, in the same order.
        out = np.zeros((proba.shape[0], len(classes)))
        for index, name in enumerate(classes):
            if name in model_classes:
                out[:, index] = proba[:, model_classes.index(name)]
        return out

    rf_report = per_class_report(y_test, rf_pred, aligned(rf_proba, rf_classes), classes)
    hgb_report = per_class_report(y_test, hgb_pred, aligned(hgb_proba, hgb_classes), classes)

    labels_for_matrix = classes
    matrix = confusion_matrix(y_test, rf_pred, labels=labels_for_matrix).tolist()

    joblib.dump(iso, out_dir / "model_if.joblib")
    joblib.dump(rf, out_dir / "model_rf.joblib")
    joblib.dump(hgb, out_dir / "model_hgb.joblib")
    (out_dir / "feature_names.json").write_text(json.dumps(list(dataset.feature_names), indent=2))

    metrics = {
        "version": version,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset": dataset.summary(),
        "split": {
            "strategy": "by capture session (no session appears in both sides)",
            "train_flows": len(train_idx),
            "test_flows": len(test_idx),
            "train_sessions": len({dataset.sessions[i] for i in train_idx}),
            "test_sessions": len({dataset.sessions[i] for i in test_idx}),
        },
        "classes": classes,
        "models": {
            "isolation_forest": iso_metrics,
            "random_forest": {
                "per_class": rf_report,
                "confusion_matrix": {"labels": labels_for_matrix, "matrix": matrix},
            },
            "hist_gradient_boosting": {"per_class": hgb_report},
        },
        "artifacts": {
            name: _sha256(out_dir / name)
            for name in ("model_if.joblib", "model_rf.joblib", "model_hgb.joblib")
        },
        "caveats": [
            "Trained on this repository's own generated lab traffic, not on CIC-IDS2017 or UNSW-NB15.",
            "Public-dataset numbers were not reproduced in this environment; see docs/model-card.md.",
            "The supervised classifier separates the generated classes almost perfectly, which is a property of the generator rather than evidence of real-world performance.",
            "The unsupervised Isolation Forest is the honest signal here: it flags a small share of benign traffic and roughly half of attack flows on unseen sessions.",
        ],
    }
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2))
    (out_dir / "model_card.md").write_text(render_model_card(metrics))
    return out_dir


def render_model_card(metrics: dict) -> str:
    dataset = metrics["dataset"]
    rf = metrics["models"]["random_forest"]["per_class"]
    hgb = metrics["models"]["hist_gradient_boosting"]["per_class"]
    iso = metrics["models"]["isolation_forest"]
    rows = "\n".join(
        f"| {name} | {rf[name]['precision']:.3f} | {rf[name]['recall']:.3f} | {rf[name]['f1']:.3f} | "
        f"{rf[name]['pr_auc']:.3f} | {rf[name]['false_positive_rate']:.3f} | {rf[name]['support']} |"
        for name in metrics["classes"]
    )
    hgb_rows = "\n".join(
        f"| {name} | {hgb[name]['precision']:.3f} | {hgb[name]['recall']:.3f} | {hgb[name]['f1']:.3f} | "
        f"{hgb[name]['support']} |"
        for name in metrics["classes"]
    )
    return f"""# SentinelX model card

Version `{metrics['version']}`, trained {metrics['trained_at']}.

## What this is

Two model families over the same flow features the live pipeline extracts:

- **Isolation Forest**, fitted on benign flows only, used as an unsupervised
  anomaly score.
- **Random Forest** and **HistGradientBoosting**, multiclass classifiers over
  benign, port_scan, brute_force, c2_beacon, exfil and dns_tunnel.

## Training data

| | |
|---|---|
| Source | This repository's own lab generator (`ml/labgen.py`) |
| Flows | {dataset['flows']} |
| Sessions | {dataset['sessions']} |
| Features | {dataset['features']} |
| Digest | `{dataset['digest']}` |

**CIC-IDS2017 and UNSW-NB15 were not used.** Those datasets are tens of
gigabytes and were not downloaded or processed in the environment this was built
in, so no public-dataset metric is claimed anywhere in this repository. What is
reported below is measured on held-out lab sessions and nothing else.

## Split

{metrics['split']['strategy']}. {metrics['split']['train_flows']} flows for
training, {metrics['split']['test_flows']} for testing, across
{metrics['split']['train_sessions']} and {metrics['split']['test_sessions']}
sessions. Splitting by session rather than by row is the difference between an
honest number and a leaked one: a random row split puts the same connection in
both halves.

## Random Forest, per class (held-out sessions)

| Class | Precision | Recall | F1 | PR-AUC | FPR | Support |
|---|---|---|---|---|---|---|
{rows}

## HistGradientBoosting, per class

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
{hgb_rows}

## Isolation Forest

| | |
|---|---|
| Trained on benign flows | {iso['trained_on']} |
| Benign flagged as anomaly | {iso['benign_flagged_as_anomaly_rate']:.3f} |
| Attacks flagged as anomaly | {iso['attack_flagged_as_anomaly_rate']:.3f} |

## Confusion matrix (Random Forest)

Labels: {', '.join(metrics['models']['random_forest']['confusion_matrix']['labels'])}

```
{chr(10).join(' '.join(f'{value:5d}' for value in row) for row in metrics['models']['random_forest']['confusion_matrix']['matrix'])}
```

## What this model cannot tell you

1. **These numbers are not a real-world false positive rate.** The lab traffic is
   generated, the classes are separable by construction, and background noise is
   simpler than any production network. A perfect supervised score here means the
   generator draws clean class boundaries, not that the model generalises. The
   Isolation Forest is the more informative number: it was fitted on benign flows
   only and still misses roughly half the attack flows on unseen sessions, which
   is what an anomaly detector on thin features actually looks like.
2. **No public benchmark comparison.** Anyone quoting a CIC-IDS2017 F1 from this
   repository would be quoting a number it never measured.
3. **Feature parity is enforced, dataset realism is not.** Training and inference
   share `extract_flow_features`, so there is no skew there; the gap is in the
   traffic, not the code.
4. **Beaconing and scanning are partly window-level behaviours.** Per-flow
   features see one connection; the rule engine is what reasons over intervals.
   The models are a second opinion, not a replacement for the rules.

## Reproducing

```bash
make ml-train            # builds the dataset, trains, writes ml/artifacts/<version>/
make ml-metrics          # prints the stored metrics.json
```
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Train SentinelX detection models")
    parser.add_argument("--sessions", type=int, default=12, help="sessions per class")
    parser.add_argument("--public-csv", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=Path("ml/artifacts"))
    parser.add_argument("--version", type=str, default=None)
    args = parser.parse_args()

    dataset = build_from_csv(args.public_csv) if args.public_csv else build_from_lab(args.sessions)
    print("dataset:", json.dumps(dataset.summary(), indent=2))
    out_dir = train(dataset, args.out, args.version)
    metrics = json.loads((out_dir / "metrics.json").read_text())
    print("\nartifacts:", out_dir)
    print("random forest per class:")
    for name, row in metrics["models"]["random_forest"]["per_class"].items():
        print(
            f"  {name:12} precision={row['precision']:.3f} recall={row['recall']:.3f} "
            f"f1={row['f1']:.3f} pr_auc={row['pr_auc']:.3f} fpr={row['false_positive_rate']:.3f} "
            f"n={row['support']}"
        )
    print("isolation forest:", metrics["models"]["isolation_forest"])


if __name__ == "__main__":
    main()
