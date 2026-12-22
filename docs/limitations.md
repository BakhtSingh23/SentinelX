# Limitations

Written to be read before the numbers. Each item says what is missing, why, and what would
change it.

## Not executed in the build environment

The machine this was built on had no Docker daemon, no PostgreSQL server and no outbound
network. Those constraints shaped what could be proven:

- **The container stack.** `docker-compose.yml`, `docker-compose.demo.yml` and the four lab
  images are written and reviewed. CI validates that both compose files render. Nothing more
  has been proven about them here.
- **Zeek.** The sensor configuration and the log pipeline are written against Zeek's JSON
  output, and the parser is tested against the repository's sample capture, but a live Zeek
  process never ran. The PCAP-to-Zeek path is therefore the least proven part of the system.
- **Redis Streams between workers.** Every worker is written against consumer groups with
  acknowledgements and a dead-letter stream. In verification the transport was substituted
  with fakeredis, so the worker logic ran against real PostgreSQL but the stream semantics
  (pending entries, claims, redelivery) did not.
- **The demo.** The attack chain is real tooling in a container, but the full
  `make demo` sequence was never run end to end here.
- **The WebSocket under a live worker.** The stream authenticates and delivers; it has not
  been exercised with a worker pushing at production rate.

## Not reproduced

- **CIC-IDS2017 and UNSW-NB15.** Tens of gigabytes, needing download and Zeek processing.
  Neither was run, and no metric from either appears anywhere in this repository. The model
  card states this, and CI fails if that statement is removed.
- **Real-provider threat intel.** The AbuseIPDB and OTX clients are tested against a mocked
  transport. No live provider response has been seen, and the shipped offline feed contains
  the two lab hosts rather than a downloaded blocklist.
- **nftables enforcement.** `lab/firewall/apply.sh` has not been run against a kernel here.
  The blocklist file it consumes is written and tested.

## Modelling weaknesses

- The ML metrics (1.000 precision and recall per class) are on a generated dataset whose
  classes are separable. They say the pipeline is correct, not that the model is good. The
  Isolation Forest's 4.6% benign / 50.4% attack anomaly rate is the more honest signal.
- Rules are threshold-based and tuned on a small lab. Expect tuning on a real network.
- Jittered C2 with a wide interval spread will pass the beaconing rule.
- Correlation has no cross-day campaign view, and closed cases are terminal by design.

## Operational gaps

- Single-tenant. There is no concept of separate organisations or data boundaries.
- No retention policy or partitioning on the event table yet; it will grow without bound.
- Rule state lives in one process, so the rule worker does not scale horizontally as written.
  Partitioning by source address is the intended fix.
- Backups, migrations rollback and key rotation are documented but not automated.
- The console has no mobile layout. It is built for a desk.
