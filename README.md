# SentinelX

A network intrusion detection and incident response platform. Zeek feeds it flows, ten
detection rules and two machine-learning models score them, alerts are correlated into
incidents with a risk score and an attack path, and an analyst can work the case: read the
timeline, follow the playbook, collect evidence with hashes, render a PDF report, look up
indicators, and block a host once a second person approves it.

It runs as a Docker Compose stack on one machine, with a staged attack in an isolated lab so
the whole pipeline can be demonstrated end to end.

**Recorded demo:** https://bakhtsingh23.github.io/SentinelX/ - a static recording of a real
session, replayed from stored responses. No backend runs behind it, every screen carries a
banner saying so, and actions that would change state are refused rather than faked.

![Overview](docs/screenshots/02-overview.png)

## What this is honest about

The environment this was built in had no Docker daemon and no outbound network, so a few
things are written and reviewed but not executed here. They are marked as such, and CI
covers the parts a runner can.

| Area | State |
| --- | --- |
| Zeek parser, rule engine, correlation, risk scoring | Executed: 148 tests, plus runs against a real PostgreSQL |
| Auth, roles, REST API, WebSocket stream | Executed against real Postgres, with the Redis transport stubbed by fakeredis |
| Console (every screen) | Built, typechecked, and each screen captured from the running app |
| Evidence slices, PDF report, threat intel, block workflow | Executed against the running API; artifacts and hashes verified |
| ML training, evaluation, inference, SHAP | Executed on the generated lab dataset; those metrics are real for that dataset |
| Container stack, Zeek capture, Redis Streams between workers, the demo | Not executed here. Written and reviewed only |
| CIC-IDS2017 / UNSW-NB15 numbers | Not reproduced. None are claimed anywhere |

Every number in the console comes from stored rows. There is no seeded dashboard data.

## Architecture

```
              isolated lab   172.28.10.0/24 (attacker)  ->  172.28.20.0/24 (victim)
                                        |
                                  [ Zeek sensor ]
                                        | JSON logs (conn, dns, http, ssl, ssh, notice)
                                        v
  pcap upload --> [ ingestor ] --stream:events--> [ rule-worker ] ---+
                      |                            (10 YAML rules)    |
                      |                                               v
                      |                                        [ correlation-worker ]
                      |                                      grouping, risk score,
                      |                                      attack path, playbook
                      |                                               |
                      +--------------> PostgreSQL <--------------------+
                                            ^                |
                                            |                v
                                      [ backend API ] <-- stream:alerts --> [ ml-worker ]
                                   REST + /ws/alerts          (Isolation Forest,
                                            ^                 Random Forest, SHAP)
                                            |
                                   [ React console ]
```

Redis Streams carry work between services with consumer groups and a dead-letter stream.
PostgreSQL holds events, alerts, incidents, evidence, response actions and an append-only
audit log, which a trigger enforces rather than a convention.

The backend never touches a firewall. An approved block writes an atomic JSON blocklist and
`lab/firewall/apply.sh` renders it into nftables rules, so the web tier holds no network
privileges and a bad blocklist can be read before it is enforced.

## Quick start

```bash
cp .env.example .env          # set the JWT secret and the two seed passwords
make up                       # build and start the stack
open http://localhost:8080    # console
open http://localhost:8000/docs
```

The staged attack, end to end:

```bash
make demo                     # stack plus the attacker container
make demo-watch               # follow attacker, rule, correlation and ingestor logs
make demo-status              # alert and incident counts
make incidents                # the cases it produced, with risk scores
```

The attacker walks a chain: vertical port scan, SSH brute force, a successful login, C2
beaconing, then exfiltration. Each stage is a real tool invocation against the victim
container, and each stage is meant to land in the console as its own alert.

## The console

| | |
| --- | --- |
| ![Live alerts](docs/screenshots/03-alerts.png) | ![Incidents](docs/screenshots/04-incidents.png) |
| Live alerts, filterable by severity, engine and attack stage | Incidents ranked by risk, with the stages each case reached |
| ![Attack path](docs/screenshots/05-incident-attack-path.png) | ![Timeline](docs/screenshots/06-incident-timeline.png) |
| The 3D attack path (React Three Fiber), with a 2D fallback and a replay slider | The merged timeline of alerts, notes and status changes |
| ![Workbench](docs/screenshots/12-incident-workbench.png) | ![Detection](docs/screenshots/11-detection.png) |
| Evidence with hashes, the block workflow, per-indicator verdicts | Per-class precision, recall, F1, PR-AUC and FPR from the stored metrics |

More in [docs/screenshots](docs/screenshots): the ATT&CK matrix, the playbook, the 2D graph,
the threat intel page.

## Detection

Ten YAML rules cover port scans (vertical and horizontal), SSH/FTP/HTTP brute force, SYN
floods, C2 beaconing, DNS tunnelling, unusual outbound volume and abnormal connection rate.
Each carries a severity, an ATT&CK technique, a window and a cooldown. They are stateful
sliding-window evaluators rather than per-event pattern matches, because the behaviours that
matter (scanning, brute force, beaconing) only exist across events.

Correlation groups alerts into an incident by actor and target inside a time window, then
scores it:

```
risk = 0.30 * severity + 0.25 * confidence + 0.20 * asset_criticality
     + 0.15 * threat_intel + 0.10 * kill_chain_progression
```

That is a ranking device, not a probability, and the console says so. The full logic,
including how the window and the allowlists work and where the rules are weak, is in
[docs/detection-logic.md](docs/detection-logic.md).

## Machine learning

Two models, trained on traffic the lab generates rather than a downloaded dataset: an
Isolation Forest for novelty and a Random Forest (with a histogram gradient boosting
comparison) for classification into `benign`, `port_scan`, `brute_force`, `c2_beacon`,
`dns_tunnel` and `exfil`. Splits are by capture session, so no session contributes flows to
both sides.

On the generated dataset (4,908 flows, 84 sessions, 30 features, 30 test sessions) the
Random Forest scores 1.000 precision and recall on every class. Read that as what it is: the
generator's classes are separable and a synthetic dataset is easier than a real one. The
Isolation Forest flags 4.6% of benign flows and 50.4% of attack flows as anomalies, which is
the more informative number. No CIC-IDS2017 or UNSW-NB15 figure is claimed, because neither
was run; the model card says so in its own words and CI fails if that sentence disappears.

ML earns its place on exfiltration and DNS tunnelling. Per-flow features cannot see a scan or
a beacon, since one SYN looks benign and regularity is temporal. Rules stay primary.

## Measured here

Parse plus rule evaluation, single thread, over generated conn records, with no database or
network in the loop (`scripts/bench_detection.py`):

| Metric | Value |
| --- | --- |
| Throughput | 481 events/s |
| Parse p50 / p99 | 57 µs / 90 µs |
| Rule evaluation p50 / p99 | 2.18 ms / 3.40 ms |

Rule evaluation dominates, because each event is tested against every rule's window. One
rule-worker process therefore handles roughly 480 events/s on this hardware, and the honest
conclusion is that scaling means partitioning rule state by source rather than adding CPU.
Numbers and reasoning in [docs/performance.md](docs/performance.md).

## Repository layout

```
backend/    FastAPI app, SQLAlchemy models, Alembic migrations, workers, 148 tests
frontend/   React + TypeScript + Vite + Tailwind console, React Three Fiber attack graph
shared/     Zeek parser, schemas, IP safety guards, ML feature extraction
ml/         Dataset builder, lab traffic generator, training and evaluation
rules/      Detection rules, playbooks, allowlists, the offline intel feed
lab/        Attacker, victim, benign and sensor containers, sample captures, firewall script
docs/       Detection logic, threat model, limitations, performance, screenshots
```

## Tests and CI

```bash
make test-local     # 148 pytest tests on the host
cd frontend && npm test && npm run typecheck && npm run build
make ml-train       # rebuild the dataset, train, evaluate, write a model card
```

CI runs four jobs: lint and pytest with `alembic upgrade head` and `alembic check` against a
real Postgres, the console's typecheck/tests/build, an ML smoke run that asserts the split
and metrics it actually produced, and validation of both compose files.

## Security

JWT access and refresh tokens, bcrypt password hashing, an admin/analyst split where
approving a block or reloading rules needs admin, login rate limiting per username and
source, and an append-only audit log. Attack simulation and block actions are restricted to
the lab CIDRs by a guard that refuses public targets, and internal addresses are never sent
to a third-party threat intel provider. The threat model, including what it does not defend
against, is in [docs/threat-model.md](docs/threat-model.md).

## Limitations

Read [docs/limitations.md](docs/limitations.md) before judging the numbers. The short
version: no public dataset was reproduced, the container stack and Zeek capture were not
executed in the build environment, the rules are tuned against a small lab rather than a real
network, and the ML models are trained on synthetic traffic.
