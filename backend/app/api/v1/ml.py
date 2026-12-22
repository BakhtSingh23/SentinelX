"""Read-only access to the registered model versions and their measured metrics.

The console renders model performance from these rows only. If no model has been
registered, this returns an empty list and the UI says so, rather than plotting a
placeholder curve.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AnalystUser
from app.core.db import get_db
from app.models.tables import MLModel

router = APIRouter(prefix="/ml", tags=["ml"])


@router.get("/models")
def list_models(user: AnalystUser, db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = list(db.scalars(select(MLModel).order_by(MLModel.trained_at.desc())).all())
    return [
        {
            "id": str(row.id),
            "name": row.name,
            "version": row.version,
            "dataset_name": row.dataset_name,
            "split_strategy": row.split_strategy,
            "artifact_sha256": row.artifact_sha256,
            "feature_count": len(row.feature_names or []),
            "is_active": row.is_active,
            "trained_at": row.trained_at.isoformat() if row.trained_at else None,
            "metrics": row.metrics or {},
        }
        for row in rows
    ]


@router.get("/models/{model_id}")
def get_model(model_id: uuid.UUID, user: AnalystUser, db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.get(MLModel, model_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Model version not found")
    return {
        "id": str(row.id),
        "name": row.name,
        "version": row.version,
        "dataset_name": row.dataset_name,
        "split_strategy": row.split_strategy,
        "artifact_sha256": row.artifact_sha256,
        "feature_names": row.feature_names,
        "metrics": row.metrics or {},
        "lab_eval_metrics": row.lab_eval_metrics or {},
        "trained_at": row.trained_at.isoformat() if row.trained_at else None,
    }
