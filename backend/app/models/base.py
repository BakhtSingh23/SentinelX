"""SQLAlchemy declarative base and shared enum types."""

from __future__ import annotations

import enum

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


class UserRole(str, enum.Enum):
    ADMIN = "admin"
    ANALYST = "analyst"


class PcapJobStatus(str, enum.Enum):
    QUEUED = "queued"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"


class SourceTypeEnum(str, enum.Enum):
    LIVE = "live"
    PCAP = "pcap"


class LogTypeEnum(str, enum.Enum):
    CONN = "conn"
    DNS = "dns"
    HTTP = "http"
    SSL = "ssl"
    SSH = "ssh"
    NOTICE = "notice"


class AlertEngine(str, enum.Enum):
    RULE = "rule"
    ML_IF = "ml_if"
    ML_CLF = "ml_clf"


class Severity(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(str, enum.Enum):
    NEW = "new"
    TRIAGED = "triaged"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class ArtifactType(str, enum.Enum):
    PCAP_SLICE = "pcap_slice"
    ZEEK_JSON = "zeek_json"
    PDF_REPORT = "pdf_report"


class ResponseActionType(str, enum.Enum):
    BLOCK_IP = "block_ip"
    UNBLOCK_IP = "unblock_ip"


class ResponseActionStatus(str, enum.Enum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"
    FAILED = "failed"


class IndicatorType(str, enum.Enum):
    IP = "ip"
    DOMAIN = "domain"
