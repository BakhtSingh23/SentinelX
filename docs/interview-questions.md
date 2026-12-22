# Interview questions

Questions an interviewer is likely to ask about this project, with the answer this code
supports. Written for the person who has to defend it, so each answer points at the file that
holds the evidence.

## Architecture and design

**Why a separate rule worker rather than evaluating rules inside the API?**
Detection is a stateful, CPU-bound stream consumer. Putting it in the API makes request
latency depend on event volume and forces the web tier to hold window state that a restart
would lose. Splitting them also means a bad rule cannot take down the console.
`backend/app/workers/rule_worker.py`, `backend/app/services/rule_engine.py`.

**Why Redis Streams rather than Kafka or RabbitMQ?**
Consumer groups, acknowledgements and pending-entry reclaim are enough for at-least-once
delivery at this scale, and it is one dependency instead of two since Redis is already there
for rate limiting and pub/sub. The tradeoff is no long retention and no replay of history.
`backend/app/core/redis.py`.

**Why is the risk score a weighted sum and not a probability?**
Because the inputs are not probabilities: rule confidence is fixed per rule, severity is a
label, asset criticality is an operator judgement. A weighted sum is honest about being a
ranking device, and the breakdown is stored so a reviewer can see the arithmetic.
`backend/app/services/correlation.py`.

**How does correlation avoid merging unrelated incidents?**
Grouping is actor-centric: the key includes the source, so two attackers hitting the same
victim stay two cases. The first version grouped on destination and merged two intrusions;
running the real pipeline on seeded data caught it. `backend/app/services/correlation.py`.

## Detection

**Why sliding windows?**
Scanning, brute force and beaconing are properties of many events. One SYN is a connection
attempt. Fifteen distinct ports in a minute is a scan. `rule_engine.py` keeps a timestamp-
ordered deque per rule and group key.

**How do you stop one scan producing a thousand alerts?**
Per-rule, per-group-key cooldown, plus dedup on a key built from rule, source, destination and
port. The alert row carries `hit_count` instead of a new row per hit.
`backend/app/services/alert_writer.py`.

**What is a false positive you would expect, and how is it handled?**
A vulnerability scanner is indistinguishable from an attacker at the rule layer. The answer is
an allowlist with a reason and an expiry, and the alert is recorded as suppressed rather than
dropped so the console can show what was hidden. `rules/allowlists.yml`.

## Machine learning

**Why train on generated data?**
CIC-IDS2017 is tens of gigabytes and needs Zeek processing; the build environment had no
network and no Docker. Rather than invent metrics, the pipeline generates labelled sessions
with the shape each attack class actually has, and the model card states that the public
benchmarks were not reproduced. `ml/labgen.py`, `ml/artifacts/*/model_card.md`.

**Why split by session and not by row?**
Flows from one capture session are correlated: the same connection, the same host, the same
burst. A random row split leaks the test set into training and inflates every metric. The CI
job asserts that the split accounts for every session exactly once. `ml/train.py`.

**Your per-class scores are 1.000. Do you believe them?**
No, and the README says so. The generator's classes are separable, so perfect scores measure
the pipeline rather than the model. The informative number is the Isolation Forest flagging
4.6% of benign and 50.4% of attack flows.

**Why keep rules if you have a model?**
A per-flow model cannot see a scan (one SYN looks benign) or a beacon (regularity is temporal).
ML earns its place on exfiltration and DNS tunnelling, where a single flow is anomalous in
shape. Rules stay primary and the ML alerts are labelled as ML in the console.

**How do you explain a model decision?**
SHAP values over the same feature vector the model scored, stored with the alert and rendered
in the console, replacing an earlier hand-rolled importance heuristic.
`backend/app/services/ml_inference.py`.

## Security

**How does the block action avoid taking down something real?**
Three gates: the target must be inside the configured lab CIDRs at proposal time and again at
execution, a second user with the admin role must approve it, and the API only writes a
blocklist file that a separate script renders into nftables rules.
`backend/app/services/responder.py`, `lab/firewall/apply.sh`.

**Why can't the requester approve their own block?**
Because the approval step exists to catch a mistake, and the person who made the mistake is the
worst person to catch it. Enforced in the service, not only in the route, so an internal caller
cannot skip it.

**What stops internal addresses leaking to AbuseIPDB?**
A guard that refuses anything not globally routable before the request is built, not after a
response comes back. Internal indicators are answered by the offline feed, which never leaves
the host. `shared/sentinelx_shared/ip_guards.py`.

**How do you know evidence has not been altered?**
SHA-256 at collection, recomputed on download, 409 on mismatch. Paths are resolved against the
evidence root so an artifact record cannot read elsewhere on disk.
`backend/app/services/evidence.py`.

**How is the audit log tamper-proof?**
A PostgreSQL trigger rejects updates and deletes on the table. It is append-only at the
database, not by convention in the application. `backend/alembic/versions`.

## Operations

**What breaks first under load?**
Rule evaluation: 2.18 ms p50 per event, 97% of the per-event cost, single process. One worker
is roughly 480 events/s here. The fix is partitioning rule state by source address, not more
CPU. `docs/performance.md`.

**What is not proven?**
The container stack, live Zeek capture, the Redis Streams semantics between workers, the demo
end to end, and nftables enforcement. The build environment had no Docker daemon. That list is
in the README and in `docs/limitations.md` rather than being discovered in the interview.

**What would you do first with another week?**
Run the stack on a real machine, capture the demo end to end, and replace the synthetic dataset
with a documented CIC-IDS2017 subset plus the Zeek processing script, so the ML numbers mean
something outside this repository.
