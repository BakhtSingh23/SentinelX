"""SentinelX shared parsing, schemas, IP safety guards, and feature extraction."""

from sentinelx_shared.entropy import dns_query_metrics, shannon_entropy
from sentinelx_shared.features import (
    FLOW_FEATURE_NAMES,
    extract_flow_features,
    extract_window_features,
)
from sentinelx_shared.ip_guards import (
    LabTargetViolation,
    assert_in_lab_subnets,
    is_in_allowed_cidrs,
    is_public_routable_ip,
    parse_allowed_cidrs,
)
from sentinelx_shared.schemas import (
    LOG_TYPES,
    LogType,
    NormalizedEvent,
    ParseResult,
    SourceType,
)
from sentinelx_shared.zeek_parser import compute_event_id, parse_zeek_line

__all__ = [
    "FLOW_FEATURE_NAMES",
    "LOG_TYPES",
    "LabTargetViolation",
    "LogType",
    "NormalizedEvent",
    "ParseResult",
    "SourceType",
    "assert_in_lab_subnets",
    "compute_event_id",
    "dns_query_metrics",
    "extract_flow_features",
    "extract_window_features",
    "is_in_allowed_cidrs",
    "is_public_routable_ip",
    "parse_allowed_cidrs",
    "parse_zeek_line",
    "shannon_entropy",
]
