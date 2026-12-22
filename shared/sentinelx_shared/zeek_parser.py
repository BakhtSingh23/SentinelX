"""Tolerant, deterministic JSON parser for Zeek conn, dns, http, ssl, ssh, and notice logs."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from typing import Any

from sentinelx_shared.entropy import dns_query_metrics
from sentinelx_shared.schemas import LogType, NormalizedEvent, ParseResult, SourceType

# Canonical field names extracted into `details` per Zeek log type.
_DETAIL_FIELDS: dict[LogType, tuple[str, ...]] = {
    LogType.CONN: (
        "history",
        "missed_bytes",
        "local_orig",
        "local_resp",
        "orig_ip_bytes",
        "resp_ip_bytes",
        "tunnel_parents",
    ),
    LogType.DNS: (
        "trans_id",
        "query",
        "qclass",
        "qclass_name",
        "qtype",
        "qtype_name",
        "rcode",
        "rcode_name",
        "AA",
        "TC",
        "RD",
        "RA",
        "Z",
        "answers",
        "TTLs",
        "rejected",
    ),
    LogType.HTTP: (
        "trans_depth",
        "method",
        "host",
        "uri",
        "referrer",
        "version",
        "user_agent",
        "request_body_len",
        "response_body_len",
        "status_code",
        "status_msg",
        "info_code",
        "username",
        "password",
        "resp_mime_types",
    ),
    LogType.SSL: (
        "version",
        "cipher",
        "curve",
        "server_name",
        "resumed",
        "established",
        "ssl_history",
        "cert_chain_fps",
        "validation_status",
        "ja3",
        "ja3s",
    ),
    LogType.SSH: (
        "version",
        "auth_success",
        "auth_attempts",
        "direction",
        "client",
        "server",
        "cipher_alg",
        "mac_alg",
        "compression_alg",
        "kex_alg",
        "host_key_alg",
        "host_key",
    ),
    LogType.NOTICE: (
        "note",
        "msg",
        "sub",
        "src",
        "dst",
        "p",
        "n",
        "peer_descr",
        "actions",
        "suppress_for",
    ),
}


def compute_event_id(
    capture_id: str | None,
    log_type: LogType | str,
    uid: str,
    ts: datetime,
    extra: str = "",
) -> str:
    """Compute a deterministic SHA-256 event ID (hex, 32 chars) for deduplication."""
    lt = log_type.value if isinstance(log_type, LogType) else str(log_type)
    ts_ms = int(ts.timestamp() * 1000)
    raw = f"{capture_id or 'live'}|{lt}|{uid}|{ts_ms}|{extra}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _parse_ts(raw_ts: Any) -> datetime:
    if isinstance(raw_ts, (int, float)):
        return datetime.fromtimestamp(float(raw_ts), tz=timezone.utc)
    if isinstance(raw_ts, str):
        cleaned = raw_ts.strip()
        try:
            return datetime.fromtimestamp(float(cleaned), tz=timezone.utc)
        except ValueError:
            if cleaned.endswith("Z"):
                cleaned = cleaned[:-1] + "+00:00"
            dt = datetime.fromisoformat(cleaned)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    raise ValueError(f"Unsupported timestamp value: {raw_ts!r}")


def _clean_ip(value: Any) -> str | None:
    if value is None or value == "-" or value == "":
        return None
    text = str(value).strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _clean_int(value: Any, min_val: int = 0, max_val: int | None = None) -> int | None:
    if value is None or value == "-" or value == "" or isinstance(value, bool):
        return None
    try:
        num = int(value)
    except (ValueError, TypeError):
        return None
    if num < min_val:
        return None
    if max_val is not None and num > max_val:
        return None
    return num


def _clean_float(value: Any, min_val: float = 0.0) -> float | None:
    if value is None or value == "-" or value == "" or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (ValueError, TypeError):
        return None
    if num != num or num < min_val:  # reject NaN and negatives
        return None
    return num


def _clean_str(value: Any) -> str | None:
    if value is None or value == "-" or value == "":
        return None
    return str(value)


def parse_zeek_line(
    line: str | bytes,
    log_type: LogType | str,
    source_type: SourceType | str = SourceType.LIVE,
    capture_id: str | None = None,
) -> ParseResult:
    """Parse one Zeek JSON line into a NormalizedEvent without raising exceptions.

    Skips comment lines (starting with '#') as errors with reason 'comment_line'
    so callers can filter cleanly.
    """
    try:
        raw_str = line.decode("utf-8", errors="replace").strip() if isinstance(line, bytes) else line.strip()
    except Exception as exc:
        return ParseResult(ok=False, error=f"decode_error: {exc}", raw=repr(line)[:512])

    if not raw_str:
        return ParseResult(ok=False, error="empty_line", raw="")
    if raw_str.startswith("#"):
        return ParseResult(ok=False, error="comment_line", raw=raw_str[:512])

    try:
        lt = log_type if isinstance(log_type, LogType) else LogType(str(log_type).lower())
    except ValueError:
        return ParseResult(ok=False, error=f"unsupported_log_type: {log_type}", raw=raw_str[:512])

    try:
        st = source_type if isinstance(source_type, SourceType) else SourceType(str(source_type).lower())
    except ValueError:
        return ParseResult(ok=False, error=f"unsupported_source_type: {source_type}", raw=raw_str[:512])

    try:
        record = json.loads(raw_str)
    except json.JSONDecodeError as exc:
        return ParseResult(ok=False, error=f"invalid_json: {exc.msg}", raw=raw_str[:1024])

    if not isinstance(record, dict):
        return ParseResult(ok=False, error="json_not_object", raw=raw_str[:1024])

    if "ts" not in record:
        return ParseResult(ok=False, error="missing_ts", raw=raw_str[:1024])

    try:
        ts = _parse_ts(record["ts"])
    except (ValueError, OverflowError, OSError) as exc:
        return ParseResult(ok=False, error=f"invalid_ts: {exc}", raw=raw_str[:1024])

    uid = _clean_str(record.get("uid")) or ""
    # notice.log sometimes uses src/dst/p instead of id.orig_h/id.resp_h/id.resp_p
    src_ip = _clean_ip(record.get("id.orig_h") or record.get("src"))
    dst_ip = _clean_ip(record.get("id.resp_h") or record.get("dst"))
    src_port = _clean_int(record.get("id.orig_p"), 0, 65535)
    dst_port = _clean_int(record.get("id.resp_p") or record.get("p"), 0, 65535)
    proto = _clean_str(record.get("proto"))
    if proto:
        proto = proto.lower()

    details: dict[str, Any] = {}
    for field_name in _DETAIL_FIELDS[lt]:
        if field_name in record and record[field_name] != "-":
            details[field_name] = record[field_name]

    # Enrich DNS records with deterministic tunneling metrics inside the shared parser
    # so rules, ML training, and live inference see the exact same values.
    if lt == LogType.DNS:
        query = _clean_str(record.get("query"))
        if query:
            details["query_metrics"] = dns_query_metrics(query)

    # Mark SSH encrypted-inference metadata explicitly.
    if lt == LogType.SSH:
        details["auth_inferred_note"] = (
            "Encrypted SSH: success/failure is inferred by Zeek heuristics, not plaintext credentials."
        )

    # Distinguish multiple DNS/HTTP/SSL records sharing a connection UID
    extra_key = ""
    if lt == LogType.DNS:
        extra_key = f"{record.get('trans_id', '')}:{record.get('query', '')}"
    elif lt == LogType.HTTP:
        extra_key = f"{record.get('trans_depth', '')}:{record.get('uri', '')}"
    elif lt == LogType.NOTICE:
        extra_key = f"{record.get('note', '')}:{record.get('msg', '')}"
    elif lt == LogType.SSH:
        extra_key = f"{record.get('auth_attempts', '')}:{record.get('auth_success', '')}"

    event_id = compute_event_id(capture_id, lt, uid, ts, extra=extra_key)

    try:
        event = NormalizedEvent(
            event_id=event_id,
            source_type=st,
            capture_id=capture_id,
            log_type=lt,
            ts=ts,
            uid=uid,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            proto=proto,
            service=_clean_str(record.get("service")),
            duration=_clean_float(record.get("duration")),
            orig_bytes=_clean_int(record.get("orig_bytes")),
            resp_bytes=_clean_int(record.get("resp_bytes")),
            orig_pkts=_clean_int(record.get("orig_pkts")),
            resp_pkts=_clean_int(record.get("resp_pkts")),
            conn_state=_clean_str(record.get("conn_state")),
            details=details,
        )
    except Exception as exc:
        return ParseResult(ok=False, error=f"schema_validation_error: {exc}", raw=raw_str[:1024])

    return ParseResult(ok=True, event=event)
