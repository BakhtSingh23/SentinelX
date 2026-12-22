"""Evidence collection, downloads and the PDF incident report."""

from __future__ import annotations

import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AnalystUser
from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.models.base import ArtifactType
from app.models.tables import EvidenceArtifact, Incident
from app.services import evidence as evidence_service
from app.services import incident_service as svc
from app.services.report import build_report

router = APIRouter(prefix="/incidents", tags=["evidence"])


class ArtifactOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    artifact_type: ArtifactType
    file_path: str
    sha256: str
    size_bytes: int
    metadata_json: dict[str, Any]
    created_at: datetime
    created_by: uuid.UUID | None = None


class EvidenceResult(BaseModel):
    incident_id: str
    artifacts: list[dict[str, Any]]
    warnings: list[str]


class ReportOut(BaseModel):
    incident_id: str
    filename: str
    sha256: str
    size_bytes: int
    download_path: str


def _get_incident(db: Session, incident_id: uuid.UUID) -> Incident:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


def _safe_path(path_str: str, settings: Settings) -> Path:
    """Resolve an artifact path and refuse anything outside the evidence root."""
    root = Path(settings.evidence_dir).resolve()
    path = Path(path_str).resolve()
    if root not in path.parents and path != root:
        raise HTTPException(status_code=403, detail="Artifact is outside the evidence store")
    return path


@router.post("/{incident_id}/evidence", response_model=EvidenceResult)
def collect_evidence(
    incident_id: uuid.UUID,
    user: AnalystUser,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Any:
    """Collect a PCAP slice and a Zeek record export for this case.

    Idempotent by content: re-running against unchanged data returns the existing
    artifacts rather than writing duplicates with new hashes.
    """
    incident = _get_incident(db, incident_id)
    result = evidence_service.collect_incident_evidence(db, incident, settings, actor_id=user.id)
    svc.record_audit(
        db,
        action="incident.evidence_collected",
        target_type="incident",
        target_id=str(incident.id),
        actor=user,
        details={
            "artifacts": [artifact["sha256"] for artifact in result["artifacts"]],  # type: ignore[index]
            "warnings": result["warnings"],
        },
    )
    return EvidenceResult(
        incident_id=str(incident.id),
        artifacts=result["artifacts"],  # type: ignore[arg-type]
        warnings=result["warnings"],  # type: ignore[arg-type]
    )


@router.get("/{incident_id}/evidence", response_model=list[ArtifactOut])
def list_evidence(
    incident_id: uuid.UUID,
    user: AnalystUser,
    db: Session = Depends(get_db),
) -> Any:
    incident = _get_incident(db, incident_id)
    return list(
        db.scalars(
            select(EvidenceArtifact)
            .where(EvidenceArtifact.incident_id == incident.id)
            .order_by(EvidenceArtifact.created_at.desc())
        ).all()
    )


@router.get("/{incident_id}/evidence/{artifact_id}/download")
def download_evidence(
    incident_id: uuid.UUID,
    artifact_id: uuid.UUID,
    user: AnalystUser,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    verify: bool = Query(default=True, description="Recompute the hash before serving"),
) -> Any:
    incident = _get_incident(db, incident_id)
    artifact = db.get(EvidenceArtifact, artifact_id)
    if artifact is None or artifact.incident_id != incident.id:
        raise HTTPException(status_code=404, detail="Artifact not found")

    path = _safe_path(artifact.file_path, settings)
    if not path.exists():
        raise HTTPException(status_code=410, detail="Artifact file is no longer on disk")

    if verify and not evidence_service.verify_artifact(path, artifact.sha256):
        # Serving evidence whose hash no longer matches would defeat the point of
        # collecting the hash at all.
        raise HTTPException(
            status_code=409,
            detail="Artifact hash does not match the recorded value; the file has changed since collection",
        )

    svc.record_audit(
        db,
        action="incident.evidence_downloaded",
        target_type="incident",
        target_id=str(incident.id),
        actor=user,
        details={"artifact_id": str(artifact.id), "sha256": artifact.sha256},
    )
    return FileResponse(
        path,
        filename=path.name,
        media_type="application/octet-stream",
        headers={"X-Content-SHA256": artifact.sha256},
    )


@router.post("/{incident_id}/report", response_model=ReportOut)
def generate_report(
    incident_id: uuid.UUID,
    user: AnalystUser,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Any:
    """Render the incident PDF from stored rows and register it as evidence."""
    incident = _get_incident(db, incident_id)
    path, digest = build_report(db, incident, settings, analyst=user.username)

    existing = db.scalar(
        select(EvidenceArtifact).where(
            EvidenceArtifact.incident_id == incident.id,
            EvidenceArtifact.sha256 == digest,
        )
    )
    if existing is None:
        db.add(
            EvidenceArtifact(
                incident_id=incident.id,
                artifact_type=ArtifactType.PDF_REPORT,
                file_path=str(path),
                sha256=digest,
                size_bytes=path.stat().st_size,
                metadata_json={"generated_by": user.username},
                created_by=user.id,
            )
        )
        db.commit()

    svc.record_audit(
        db,
        action="incident.report_generated",
        target_type="incident",
        target_id=str(incident.id),
        actor=user,
        details={"sha256": digest, "size_bytes": path.stat().st_size},
    )
    return ReportOut(
        incident_id=str(incident.id),
        filename=path.name,
        sha256=digest,
        size_bytes=path.stat().st_size,
        download_path=f"/api/v1/incidents/{incident.id}/report/download",
    )


@router.get("/{incident_id}/report/download")
def download_report(
    incident_id: uuid.UUID,
    user: AnalystUser,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Any:
    incident = _get_incident(db, incident_id)
    artifact = db.scalar(
        select(EvidenceArtifact)
        .where(
            EvidenceArtifact.incident_id == incident.id,
            EvidenceArtifact.artifact_type == ArtifactType.PDF_REPORT,
        )
        .order_by(EvidenceArtifact.created_at.desc())
        .limit(1)
    )
    if artifact is None:
        raise HTTPException(status_code=404, detail="No report has been generated for this incident")

    path = _safe_path(artifact.file_path, settings)
    if not path.exists():
        raise HTTPException(status_code=410, detail="Report file is no longer on disk")
    return FileResponse(
        path,
        filename=f"sentinelx-incident-{incident.id}.pdf",
        media_type="application/pdf",
        headers={"X-Content-SHA256": artifact.sha256},
    )
