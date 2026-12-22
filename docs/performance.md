# Performance

Measured on the build machine, single thread, Python 3.10, with no database and no network in
the loop. The harness is `scripts/bench_detection.py` and it uses the shipped parser and the
shipped rule engine over 20,000 generated conn records, so the numbers are about per-event CPU
cost rather than about a deployment.

| Metric | Value |
| --- | --- |
| Events | 20,000 |
| Wall time | 41.5 s |
| Throughput | 481 events/s |
| Parse p50 / p99 | 57 µs / 90 µs |
| Rule evaluation p50 / p99 | 2.18 ms / 3.40 ms |
| Mean per event (parse + rules) | 2.08 ms |
| Alerts fired | 34 |

## What the numbers mean

Rule evaluation is 97% of the cost. Each event is evaluated against every enabled rule, and
each rule that groups by a key has to age its window and evaluate its predicate. That is
O(rules × window) per event, and it is the thing to fix before adding hardware.

Parsing is cheap by comparison at 57 µs, which is what you would expect from a JSON decode
plus Pydantic validation.

## What to do about it

1. **Partition rule state by source address.** The rule worker is single-process because
   windows are in-process state. Sharding on `src_ip` across workers makes the layer scale
   linearly and keeps each window owned by exactly one process.
2. **Index rules by log type and group key.** Most events match a handful of rules; evaluating
   all ten for every event is wasted work.
3. **Move window state to Redis** only if sharding by source is not enough. It costs a round
   trip per event, which at 2 ms of CPU per event is affordable but not free.

## Not measured

End-to-end latency from Zeek to the console, WebSocket delivery under load, database write
throughput under sustained alert volume, and correlation throughput at scale. Each needs the
container stack, which the build environment did not have. The correlation path was exercised
functionally (143 events to 6 alerts to 1 incident) but not timed.
