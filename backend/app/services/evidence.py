"""Evidence collection: PCAP slices and Zeek record exports, with hashes.

A SOC report is only worth something if the evidence behind it can be handed over
and verified. Every artifact written here gets a SHA-256 recorded in the database,
so a reviewer can recompute it and confirm the file has not changed since
collection.

The PCAP slicer is a small, dependency-free reader for classic pcap. It is
deliberately narrow: Ethernet link type, IPv4, and only the host pairs the
incident actually names. Anything else is left out rather than silently included,
because an evidence file carrying unrelated traffic is a privacy problem, not a
thoroughness feature.
"""

from __future__ import annotations

import hashlib
import json
import logging
import struct
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.base import ArtifactType
from app.models.tables import Alert, EvidenceArtifact, Incident, IncidentAlert, ZeekEvent

logger = logging.getLogger("sentinelx.evidence")

PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
LINKTYPE_ETHERNET = 1
ETHERTYPE_IPV4 = 0x0800
MAX_EVENT_EXPORT = 5000


class EvidenceError(RuntimeError):
    """Raised when evidence cannot be produced for an incident."""


@dataclass(frozen=True)
class SliceResult:
    path: Path
    sha256: str
    size_bytes: int
    packet_count: int


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_ipv4_endpoints(packet: bytes) -> tuple[str, str] | None:
    """Return (src, dst) IPv4 addresses from an Ethernet frame, or None."""
    if len(packet) < 34:
        return None
    if struct.unpack("!H", packet[12:14])[0] != ETHERTYPE_IPV4:
        return None
    ihl = (packet[14] & 0x0F) * 4
    if ihl < 20 or len(packet) < 14 + ihl:
        return None
    src = ".".join(str(b) for b in packet[26:30])
    dst = ".".join(str(b) for b in packet[30:34])
    return src, dst


def slice_pcap(
    source: Path,
    pairs: Iterable[tuple[str | None, str | None]],
    out_path: Path,
    start_ts: float | None = None,
    end_ts: float | None = None,
) -> SliceResult:
    """Write a new pcap containing only packets between the given host pairs.

    Both directions of each pair are kept, because a connection is not evidence if
    only one half of it is present.
    """
    wanted: set[frozenset[str]] = set()
    for src, dst in pairs:
        if src and dst:
            wanted.add(frozenset((src, dst)))
    if not wanted:
        raise EvidenceError("no host pairs to slice on")

    raw = source.read_bytes()
    if len(raw) < 24:
        raise EvidenceError(f"{source.name} is too short to be a pcap")
    if raw[:4] == PCAPNG_MAGIC:
        raise EvidenceError("pcapng input is unsupported; convert with tshark -F pcap")

    magic = struct.unpack("<I", raw[:4])[0]
    if magic == PCAP_MAGIC_LE:
        endian = "<"
    elif magic == PCAP_MAGIC_BE:
        endian = ">"
    else:
        raise EvidenceError(f"{source.name} is not a pcap file")

    linktype = struct.unpack(f"{endian}I", raw[20:24])[0]
    if linktype != LINKTYPE_ETHERNET:
        raise EvidenceError(f"unsupported link type {linktype}; only Ethernet is handled")

    out_chunks: list[bytes] = [raw[:24]]
    kept = 0
    offset = 24
    total = len(raw)
    while offset + 16 <= total:
        ts_sec, ts_usec, incl_len, _orig_len = struct.unpack(
            f"{endian}IIII", raw[offset : offset + 16]
        )
        record_end = offset + 16 + incl_len
        if record_end > total:
            break
        frame = raw[offset + 16 : record_end]
        record = raw[offset:record_end]
        offset = record_end

        packet_ts = ts_sec + ts_usec / 1_000_000
        if start_ts is not None and packet_ts < start_ts:
            continue
        if end_ts is not None and packet_ts > end_ts:
            continue

        endpoints = _parse_ipv4_endpoints(frame)
        if endpoints is None:
            continue
        if frozenset(endpoints) not in wanted:
            continue

        out_chunks.append(record)
        kept += 1

    if kept == 0:
        # An evidence file with a header and no packets is worse than none: it looks
        # like a collected artifact and proves nothing.
        raise EvidenceError(
            "no packets in the capture matched this incident's host pairs and time window"
        )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(b"".join(out_chunks))
    return SliceResult(
        path=out_path,
        sha256=sha256_file(out_path),
        size_bytes=out_path.stat().st_size,
        packet_count=kept,
    )


def _incident_pairs(db: Session, incident: Incident) -> list[tuple[str | None, str | None]]:
    rows = db.execute(
        select(Alert.src_ip, Alert.dst_ip)
        .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
        .where(IncidentAlert.incident_id == incident.id)
    ).all()
    pairs = [(str(src) if src else None, str(dst) if dst else None) for src, dst in rows]
    if not pairs and incident.primary_src_ip and incident.primary_dst_ip:
        pairs = [(str(incident.primary_src_ip), str(incident.primary_dst_ip))]
    return pairs


def _incident_events(db: Session, incident: Incident, limit: int = MAX_EVENT_EXPORT) -> list[ZeekEvent]:
    hosts = {
        str(value)
        for value in (incident.primary_src_ip, incident.primary_dst_ip)
        if value is not None
    }
    stmt = (
        select(ZeekEvent)
        .where(ZeekEvent.ts >= incident.first_seen)
        .where(ZeekEvent.ts <= incident.last_seen)
        .order_by(ZeekEvent.ts.asc())
        .limit(limit)
    )
    if hosts:
        stmt = stmt.where(
            (ZeekEvent.src_ip.in_(hosts)) | (ZeekEvent.dst_ip.in_(hosts))
        )
    return list(db.scalars(stmt).all())


def _register(
    db: Session,
    incident: Incident,
    artifact_type: ArtifactType,
    path: Path,
    sha256: str,
    size: int,
    metadata: dict,
    actor_id: uuid.UUID | None,
) -> EvidenceArtifact:
    existing = db.scalar(
        select(EvidenceArtifact).where(
            EvidenceArtifact.incident_id == incident.id,
            EvidenceArtifact.sha256 == sha256,
        )
    )
    if existing is not None:
        return existing
    artifact = EvidenceArtifact(
        incident_id=incident.id,
        artifact_type=artifact_type,
        file_path=str(path),
        sha256=sha256,
        size_bytes=size,
        metadata_json=metadata,
        created_by=actor_id,
    )
    db.add(artifact)
    db.commit()
    db.refresh(artifact)
    return artifact


def collect_incident_evidence(
    db: Session,
    incident: Incident,
    settings: Settings,
    actor_id: uuid.UUID | None = None,
) -> dict[str, object]:
    """Produce the incident's evidence bundle and register it.

    Returns a summary rather than a bare list so the caller can report what was
    actually collected, including what could not be collected and why.
    """
    evidence_dir = Path(settings.evidence_dir) / str(incident.id)
    evidence_dir.mkdir(parents=True, exist_ok=True)

    result: dict[str, object] = {
        "incident_id": str(incident.id),
        "artifacts": [],
        "warnings": [],
    }
    artifacts: list[dict[str, object]] = []

    # --- Zeek record export ---------------------------------------------------
    events = _incident_events(db, incident)
    export_path = evidence_dir / "zeek_events.json"
    payload = [
        {
            "event_id": event.event_id,
            "log_type": event.log_type.value,
            "ts": event.ts.isoformat(),
            "uid": event.uid,
            "src_ip": str(event.src_ip) if event.src_ip else None,
            "src_port": event.src_port,
            "dst_ip": str(event.dst_ip) if event.dst_ip else None,
            "dst_port": event.dst_port,
            "proto": event.proto,
            "conn_state": event.conn_state,
            "orig_bytes": event.orig_bytes,
            "resp_bytes": event.resp_bytes,
            "details": event.details,
        }
        for event in events
    ]
    export_path.write_text(json.dumps(payload, indent=2, default=str))
    export_hash = sha256_file(export_path)
    artifact = _register(
        db,
        incident,
        ArtifactType.ZEEK_JSON,
        export_path,
        export_hash,
        export_path.stat().st_size,
        {"event_count": len(events), "window": [incident.first_seen.isoformat(), incident.last_seen.isoformat()]},
        actor_id,
    )
    artifacts.append(
        {
            "id": str(artifact.id),
            "type": "zeek_json",
            "filename": export_path.name,
            "sha256": export_hash,
            "size_bytes": export_path.stat().st_size,
            "metadata": {"event_count": len(events)},
        }
    )

    # --- PCAP slice ----------------------------------------------------------
    source = None
    for candidate in sorted(Path(settings.pcap_ring_dir).glob("*.pcap")):
        source = candidate
        break
    if source is None:
        result["warnings"] = list(result["warnings"]) + [  # type: ignore[arg-type]
            f"no capture available in {settings.pcap_ring_dir}; PCAP slice not produced"
        ]
    else:
        slice_path = evidence_dir / f"slice_{incident.id}.pcap"
        try:
            sliced = slice_pcap(
                source,
                _incident_pairs(db, incident),
                slice_path,
                start_ts=incident.first_seen.timestamp(),
                end_ts=incident.last_seen.timestamp(),
            )
        except EvidenceError as exc:
            result["warnings"] = list(result["warnings"]) + [str(exc)]  # type: ignore[arg-type]
        else:
            artifact = _register(
                db,
                incident,
                ArtifactType.PCAP_SLICE,
                sliced.path,
                sliced.sha256,
                sliced.size_bytes,
                {
                    "source": source.name,
                    "packet_count": sliced.packet_count,
                    "window": [incident.first_seen.isoformat(), incident.last_seen.isoformat()],
                },
                actor_id,
            )
            artifacts.append(
                {
                    "id": str(artifact.id),
                    "type": "pcap_slice",
                    "filename": sliced.path.name,
                    "sha256": sliced.sha256,
                    "size_bytes": sliced.size_bytes,
                    "metadata": {"packet_count": sliced.packet_count, "source": source.name},
                }
            )

    result["artifacts"] = artifacts
    return result


def verify_artifact(path: Path, expected_sha256: str) -> bool:
    """Recompute an artifact's hash. Used by the download endpoint and by tests."""
    if not path.exists():
        return False
    return sha256_file(path) == expected_sha256
