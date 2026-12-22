"""Canonical Pydantic v2 schemas shared by ingestion, detection, ML, and API."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class LogType(str, Enum):
    CONN = "conn"
    DNS = "dns"
    HTTP = "http"
    SSL = "ssl"
    SSH = "ssh"
    NOTICE = "notice"


LOG_TYPES: tuple[str, ...] = tuple(lt.value for lt in LogType)


class SourceType(str, Enum):
    LIVE = "live"
    PCAP = "pcap"


class NormalizedEvent(BaseModel):
    """Unified event contract produced from Zeek JSON logs."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., min_length=16, max_length=64)
    source_type: SourceType
    capture_id: str | None = None
    log_type: LogType
    ts: datetime
    uid: str = Field(default="")
    src_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    proto: str | None = None
    service: str | None = None
    duration: float | None = Field(default=None, ge=0.0)
    orig_bytes: int | None = Field(default=None, ge=0)
    resp_bytes: int | None = Field(default=None, ge=0)
    orig_pkts: int | None = Field(default=None, ge=0)
    resp_pkts: int | None = Field(default=None, ge=0)
    conn_state: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)

    def to_stream_dict(self) -> dict[str, str]:
        """Serialize as flat string fields suitable for Redis Streams XADD."""
        return {"payload": self.model_dump_json()}

    @classmethod
    def from_stream_dict(cls, fields: dict[bytes | str, bytes | str]) -> "NormalizedEvent":
        raw = fields.get("payload") or fields.get(b"payload")
        if raw is None:
            raise ValueError("Missing 'payload' field in stream message")
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return cls.model_validate_json(raw)


class ParseResult(BaseModel):
    """Result of parsing a single Zeek JSON record (never throws on malformed input)."""

    model_config = ConfigDict(extra="forbid")

    ok: bool
    event: NormalizedEvent | None = None
    error: str | None = None
    raw: str | None = None
