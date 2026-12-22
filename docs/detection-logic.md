# Detection logic

Three layers: rules that fire on behaviour across events, correlation that turns alerts into
cases, and models that catch what the rules were not written for. Each layer is described
below with what it can and cannot see.

## 1. Rules

Ten rules live in `rules/detections/`, one YAML file each. A rule declares what it watches,
how long it watches it, and how confident it is when it fires:

```yaml
id: rule_port_scan_vertical
name: Vertical Port Scan
severity: medium
attack_stage: recon
mitre: { tactic: Reconnaissance, technique: T1046 }
log_types: [conn]
window_seconds: 60
cooldown_seconds: 60
confidence: 0.85
detection:
  type: distinct_count
  group_by: [src_ip, dst_ip]
  distinct_field: dst_port
  match: { gte: 15 }
```

| Rule | Sees | Fires when |
| --- | --- | --- |
| Vertical port scan | conn | one source hits 15+ distinct ports on one host in 60 s |
| Horizontal port scan | conn | one source hits the same port on 15+ hosts in 60 s |
| SSH brute force | conn/ssh | 10+ failed SSH connections from one source in 120 s |
| FTP brute force | conn/ftp | the same shape against FTP |
| HTTP brute force | http | repeated 401/403 responses for one source against one host |
| SYN flood | conn | connection attempts with no completed handshake above a rate threshold |
| C2 beaconing | conn | regular low-volume connections to one destination with a narrow interval spread |
| DNS tunnelling | dns | long, high-entropy query names or a query rate far above the host's baseline |
| Unusual outbound volume | conn | bytes out of one host well above its own recent baseline |
| Abnormal connection rate | conn | connections per minute far above the host's baseline |

Why sliding windows and not per-event matching: none of these behaviours exist in a single
record. One SYN to one port is a connection attempt. Fifteen distinct ports from one source in
a minute is a scan. The engine keeps a deque per `(rule, group_key)` ordered by timestamp,
drops entries older than the window on every event, and applies the rule's predicate to what
remains.

Two controls keep a noisy network usable:

- **Cooldown.** After a rule fires for a group key it stays quiet for `cooldown_seconds`, so
  one long scan produces one alert rather than one per packet.
- **Allowlists.** `rules/allowlists.yml` names hosts, rule ids and reasons, with optional
  expiry. A matching alert is recorded as suppressed rather than dropped, so the console can
  show what the allowlist hid. Analysts can add a temporary entry without a redeploy.

Confidence is per rule and fixed, not computed. A rule either matches its predicate or does
not; the confidence expresses how much the predicate means on its own, and it feeds the risk
score rather than pretending to be a probability.

## 2. Correlation

Alerts are grouped into incidents by actor and target inside `correlation_window_seconds`
(default 900). Grouping is actor-centric: an incident is a claim about one source acting on
one target, so two different sources hitting the same victim stay two cases even when they
overlap in time. That was a bug once, found by running the real pipeline: a naive
"same destination" rule merged two unrelated intrusions into one case.

Risk score, recomputed on every alert added to the case:

```
risk = 0.30 * severity
     + 0.25 * confidence
     + 0.20 * asset_criticality
     + 0.15 * threat_intel
     + 0.10 * kill_chain_progression
```

Each component is 0 to 100 and the weights sum to 1. The breakdown, with every component's
raw value and contribution, is stored on the incident and shown in the console and the PDF
report, so a reviewer can see why a case ranks where it does.

The kill-chain component rewards breadth: a case that reached reconnaissance, access and
exfiltration scores higher than three unrelated low-severity alerts on the same pair, which is
the point of correlating at all.

Threat intel contributes zero until an indicator is enriched. It is never guessed, so an
un-enriched case is not penalised, it simply has nothing in that component.

Attack path graph: nodes are hosts, edges are `(src, dst, dst_port)` pairs weighted by alert
count, and each node and edge carries the stages and techniques seen on it. The console draws
that in 3D with a replay slider, with a 2D fallback for machines without WebGL.

## 3. Models

An Isolation Forest for novelty and a Random Forest for classification into `benign`,
`port_scan`, `brute_force`, `c2_beacon`, `dns_tunnel` and `exfil`, over 30 per-flow features
(durations, byte and packet counts, rates, flag counts, port and protocol encodings).

Training data comes from `ml/labgen.py`, which generates labelled sessions: benign browsing
and transfers, and each attack class with the shape that class actually has. Splits are by
session, not by row, so no session appears on both sides. The model card records the dataset
digest, the split, the per-class metrics and the caveats.

What the models cannot do, and why the rules stay primary:

- A single SYN looks benign. Scans are a property of many flows, and per-flow features cannot
  express that.
- Beacon regularity is temporal. A model scoring one flow sees a small transfer, not a
  rhythm.
- Trained on generated traffic, the classifier has learned the generator's idea of each class.
  On a real network the distributions differ, and the honest expectation is degraded recall
  rather than the 1.000 seen on the synthetic set.

Where ML earns its place: exfiltration and DNS tunnelling, where the individual flow is
anomalous in shape (volume relative to peers, query name length and entropy) even before any
sequence is considered.

## 4. Where this is weak

- Thresholds were chosen against a small lab, not a real network. The rules will need tuning,
  and the allowlist mechanism exists because of that.
- C2 detection assumes a roughly constant interval. Jittered beaconing with a wide spread
  will pass, and that is the normal evolution of the technique.
- DNS tunnelling uses name length and entropy. A tunnel over a short label with high volume
  would be caught by the rate component, not the name component.
- Correlation has no concept of a campaign spanning days, and closed cases are terminal: a
  new alert on the same hosts opens a fresh case instead of reopening a resolved one.
