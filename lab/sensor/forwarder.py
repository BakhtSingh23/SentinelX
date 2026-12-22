"""Zeek JSON log forwarder + one-shot PCAP replay worker for SentinelX.

Uses `sentinelx_shared.zeek_parser` directly so live capture, PCAP upload replay,
ML training, and live inference share the exact same parsing contract.
"""

from __future__ import annotations

import argparse
import logging
import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

import redis

from sentinelx_shared.schemas import LOG_TYPES, SourceType
from sentinelx_shared.zeek_parser import parse_zeek_line

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s [sensor] %(message)s",
)
logger = logging.getLogger("sentinelx.sensor")

REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")
STREAM_EVENTS = os.getenv("REDIS_STREAM_EVENTS", "stream:events")
STREAM_DLQ = os.getenv("REDIS_STREAM_DLQ", "stream:dlq")
STREAM_PCAP_JOBS = os.getenv("ZEEK_REPLAY_QUEUE", "stream:pcap_jobs")
EVENTS_MAXLEN = int(os.getenv("REDIS_EVENTS_MAXLEN", "200000"))
DLQ_MAXLEN = int(os.getenv("REDIS_DLQ_MAXLEN", "20000"))
ZEEK_LOG_DIR = Path(os.getenv("ZEEK_LOG_DIR", "/var/lib/sentinelx/zeek-logs"))
LOCAL_ZEEK = os.getenv("LOCAL_ZEEK_PATH", "/etc/zeek/sentinelx/local.zeek")
DATABASE_URL = os.getenv("DATABASE_URL", "")


def _db_dsn() -> str | None:
    """Translate the SQLAlchemy DSN into a libpq one, or None when unset."""
    if not DATABASE_URL:
        return None
    for prefix in ("postgresql+psycopg://", "postgresql+psycopg2://", "postgres+psycopg://"):
        if DATABASE_URL.startswith(prefix):
            return "postgresql://" + DATABASE_URL[len(prefix) :]
    return DATABASE_URL


def update_pcap_job(
    job_id: str | None,
    status: str,
    event_count: int | None = None,
    flow_count: int | None = None,
    dlq_count: int | None = None,
    error_message: str | None = None,
) -> bool:
    """Write replay progress back to the pcap_jobs row that queued this job.

    The replay worker is the only component that knows when a capture has finished
    and what it produced, so it owns these columns. Without this the API would
    report every upload as permanently queued.

    Returns False when the database is not configured or the write failed; the
    replay itself still succeeded and its counts are in the log line either way.
    """
    dsn = _db_dsn()
    if not dsn or not job_id:
        return False
    try:
        import psycopg
    except ImportError:  # pragma: no cover - psycopg is installed in the image
        logger.warning("psycopg unavailable; pcap job %s status not persisted", job_id)
        return False

    sets = ["status = %s::pcap_job_status"]
    params: list[object] = [status]
    for column, value in (
        ("event_count", event_count),
        ("flow_count", flow_count),
        ("dlq_count", dlq_count),
    ):
        if value is not None:
            sets.append(f"{column} = %s")
            params.append(int(value))
    if error_message is not None:
        sets.append("error_message = %s")
        params.append(error_message[:2000])
    if status in {"completed", "failed"}:
        sets.append("completed_at = now()")

    params.append(job_id)
    sql = f"UPDATE pcap_jobs SET {', '.join(sets)} WHERE id = %s"
    try:
        with psycopg.connect(dsn, connect_timeout=5) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
            conn.commit()
        return True
    except Exception as exc:
        logger.warning("Failed to persist pcap job %s status=%s: %s", job_id, status, exc)
        return False


def _push_dlq(client: redis.Redis, source: str, reason: str, raw: str) -> None:
    client.xadd(
        STREAM_DLQ,
        {"source": source, "reason": reason[:512], "raw": raw[:2048]},
        maxlen=DLQ_MAXLEN,
        approximate=True,
    )


def publish_zeek_dir(
    client: redis.Redis,
    log_dir: Path,
    source_type: SourceType,
    capture_id: str | None = None,
) -> tuple[int, int, int]:
    """Parse all 6 Zeek log types in a directory and publish to Redis Streams.

    Returns (events_published, flow_count, dlq_count).
    """
    events_published = 0
    flow_count = 0
    dlq_count = 0

    for log_type in LOG_TYPES:
        log_file = log_dir / f"{log_type}.log"
        if not log_file.exists():
            continue
        pipe = client.pipeline(transaction=False)
        queued = 0
        with log_file.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                res = parse_zeek_line(
                    line,
                    log_type=log_type,
                    source_type=source_type,
                    capture_id=capture_id,
                )
                if not res.ok:
                    if res.error in {"empty_line", "comment_line"}:
                        continue
                    dlq_count += 1
                    _push_dlq(client, f"zeek:{log_type}", res.error or "unknown", res.raw or "")
                    continue
                assert res.event is not None
                pipe.xadd(
                    STREAM_EVENTS,
                    res.event.to_stream_dict(),
                    maxlen=EVENTS_MAXLEN,
                    approximate=True,
                )
                events_published += 1
                if log_type == "conn":
                    flow_count += 1
                queued += 1
                if queued >= 200:
                    pipe.execute()
                    pipe = client.pipeline(transaction=False)
                    queued = 0
        if queued > 0:
            pipe.execute()

    return events_published, flow_count, dlq_count


def replay_pcap(client: redis.Redis, pcap_path: Path, capture_id: str | None = None) -> tuple[int, int, int]:
    """Run Zeek offline against pcap_path in a clean temp dir and publish events."""
    if not pcap_path.exists():
        raise FileNotFoundError(f"PCAP not found: {pcap_path}")

    tmp_dir = Path(tempfile.mkdtemp(prefix="zeek_replay_"))
    try:
        cmd = ["zeek", "-C", "-r", str(pcap_path)]
        if Path(LOCAL_ZEEK).exists():
            cmd.append(LOCAL_ZEEK)
        else:
            cmd.extend(["LogAscii::use_json=T"])
        logger.info("Running Zeek replay: %s", " ".join(cmd))
        proc = subprocess.run(cmd, cwd=tmp_dir, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"Zeek failed ({proc.returncode}): {proc.stderr.strip()}")
        return publish_zeek_dir(client, tmp_dir, SourceType.PCAP, capture_id=capture_id)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


class LiveLogTailer:
    """Follows live Zeek JSON log files with inode & byte offset tracking."""

    def __init__(self, client: redis.Redis, log_dir: Path) -> None:
        self.client = client
        self.log_dir = log_dir
        self.state: dict[str, tuple[int, int]] = {}  # log_type -> (inode, offset)

    def poll_once(self) -> int:
        published = 0
        pipe = self.client.pipeline(transaction=False)
        queued = 0

        for log_type in LOG_TYPES:
            path = self.log_dir / f"{log_type}.log"
            if not path.exists():
                continue
            stat = path.stat()
            prev_inode, prev_offset = self.state.get(log_type, (stat.st_ino, 0))
            if stat.st_ino != prev_inode or stat.st_size < prev_offset:
                prev_offset = 0

            if stat.st_size == prev_offset:
                continue

            with path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(prev_offset)
                while True:
                    line = fh.readline()
                    if not line:
                        break
                    if not line.endswith("\n"):
                        # Partial write in progress; retry next poll.
                        break
                    prev_offset = fh.tell()
                    res = parse_zeek_line(line, log_type=log_type, source_type=SourceType.LIVE)
                    if not res.ok:
                        if res.error in {"empty_line", "comment_line"}:
                            continue
                        _push_dlq(self.client, f"live:{log_type}", res.error or "unknown", res.raw or "")
                        continue
                    assert res.event is not None
                    pipe.xadd(
                        STREAM_EVENTS,
                        res.event.to_stream_dict(),
                        maxlen=EVENTS_MAXLEN,
                        approximate=True,
                    )
                    published += 1
                    queued += 1
                    if queued >= 200:
                        pipe.execute()
                        pipe = self.client.pipeline(transaction=False)
                        queued = 0

            self.state[log_type] = (stat.st_ino, prev_offset)

        if queued > 0:
            pipe.execute()
        return published


def run_live_and_replay_loop() -> None:
    client = redis.Redis.from_url(REDIS_URL, decode_responses=True, health_check_interval=30)
    tailer = LiveLogTailer(client, ZEEK_LOG_DIR)

    try:
        client.xgroup_create(STREAM_PCAP_JOBS, "cg-replay", id="0-0", mkstream=True)
    except redis.exceptions.ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise

    running = True

    def _stop(*_: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    logger.info("Forwarder active: tailing %s -> %s", ZEEK_LOG_DIR, STREAM_EVENTS)
    while running:
        try:
            tailer.poll_once()
            # Also drain any uploaded PCAP replay jobs non-blockingly.
            jobs = client.xreadgroup(
                "cg-replay",
                "sensor-replay",
                {STREAM_PCAP_JOBS: ">"},
                count=1,
                block=250,
            )
            if jobs:
                for _, messages in jobs:
                    for msg_id, fields in messages:
                        job_id = fields.get("job_id")
                        pcap_path = Path(fields.get("pcap_path", ""))
                        update_pcap_job(job_id, "processing")
                        try:
                            ev_cnt, fl_cnt, dlq_cnt = replay_pcap(client, pcap_path, capture_id=job_id)
                            logger.info(
                                "Replayed job=%s events=%d flows=%d dlq=%d",
                                job_id,
                                ev_cnt,
                                fl_cnt,
                                dlq_cnt,
                            )
                            update_pcap_job(
                                job_id,
                                "completed",
                                event_count=ev_cnt,
                                flow_count=fl_cnt,
                                dlq_count=dlq_cnt,
                            )
                        except Exception as exc:
                            logger.exception("Replay failed for job=%s: %s", job_id, exc)
                            _push_dlq(client, "pcap_replay", str(exc), str(fields))
                            update_pcap_job(job_id, "failed", error_message=str(exc))
                        finally:
                            client.xack(STREAM_PCAP_JOBS, "cg-replay", msg_id)
        except Exception as exc:
            logger.exception("Forwarder error: %s", exc)
            time.sleep(1.0)


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelX Zeek live forwarder & PCAP replay")
    parser.add_argument("--pcap", type=Path, help="One-shot replay a PCAP file")
    parser.add_argument("--capture-id", type=str, default=None, help="Optional UUID capture_id")
    args = parser.parse_args()

    if args.pcap:
        client = redis.Redis.from_url(REDIS_URL, decode_responses=True)
        ev_cnt, fl_cnt, dlq_cnt = replay_pcap(client, args.pcap, capture_id=args.capture_id)
        print(f"replayed events={ev_cnt} flows={fl_cnt} dlq={dlq_cnt}")
    else:
        run_live_and_replay_loop()


if __name__ == "__main__":
    main()
