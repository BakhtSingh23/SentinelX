# SentinelX model card

Version `20261222T201351Z-lab`, trained 2026-12-22T20:13:53.963532+00:00.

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
| Flows | 4908 |
| Sessions | 84 |
| Features | 30 |
| Digest | `a73e79abd8de6428` |

**CIC-IDS2017 and UNSW-NB15 were not used.** Those datasets are tens of
gigabytes and were not downloaded or processed in the environment this was built
in, so no public-dataset metric is claimed anywhere in this repository. What is
reported below is measured on held-out lab sessions and nothing else.

## Split

by capture session (no session appears in both sides). 3168 flows for
training, 1740 for testing, across
54 and 30
sessions. Splitting by session rather than by row is the difference between an
honest number and a leaked one: a random row split puts the same connection in
both halves.

## Random Forest, per class (held-out sessions)

| Class | Precision | Recall | F1 | PR-AUC | FPR | Support |
|---|---|---|---|---|---|---|
| benign | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 1462 |
| brute_force | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 42 |
| c2_beacon | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 52 |
| dns_tunnel | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 45 |
| exfil | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 20 |
| port_scan | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 119 |

## HistGradientBoosting, per class

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| benign | 0.999 | 1.000 | 1.000 | 1462 |
| brute_force | 1.000 | 1.000 | 1.000 | 42 |
| c2_beacon | 1.000 | 0.981 | 0.990 | 52 |
| dns_tunnel | 1.000 | 1.000 | 1.000 | 45 |
| exfil | 1.000 | 1.000 | 1.000 | 20 |
| port_scan | 1.000 | 1.000 | 1.000 | 119 |

## Isolation Forest

| | |
|---|---|
| Trained on benign flows | 2551 |
| Benign flagged as anomaly | 0.046 |
| Attacks flagged as anomaly | 0.504 |

## Confusion matrix (Random Forest)

Labels: benign, brute_force, c2_beacon, dns_tunnel, exfil, port_scan

```
 1462     0     0     0     0     0
    0    42     0     0     0     0
    0     0    52     0     0     0
    0     0     0    45     0     0
    0     0     0     0    20     0
    0     0     0     0     0   119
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
