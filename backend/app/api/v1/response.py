"""Response API: propose a block, approve or reject it, and read the queue.

Requesting is an analyst action; approving is admin-only, and the service refuses an
approval by the same user who requested it. Both facts are enforced here and in
services/responder.py, so neither path alone can skip the second person.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AdminUser, AnalystUser
from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.models.base import ResponseActionStatus, ResponseActionType
from app.models.tables import Incident, ResponseAction, User
from app.services import responder

router = APIRouter(tags=["response"])

DbSession = Annotated[Session, Depends(get_db)]
Config = Annotated[Settings, Depends(get_settings)]


class ProposeRequest(BaseModel):
    target_ip: str = Field(min_length=1, max_length=64)
    reason: str = Field(default="", max_length=2000)
    action_type: ResponseActionType = ResponseActionType.BLOCK_IP


class DecisionRequest(BaseModel):
    note: str = Field(default="", max_length=2000)


class ResponseActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    action_type: ResponseActionType
    target_ip: str
    status: ResponseActionStatus
    reason: str
    requested_by: uuid.UUID | None
    approved_by: uuid.UUID | None
    execution_result: dict[str, Any] = {}
    created_at: datetime
    updated_at: datetime

    @field_validator("target_ip", mode="before")
    @classmethod
    def _inet(cls, v: Any) -> str:
        return str(v)


def _get_incident(db: Session, incident_id: uuid.UUID) -> Incident:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return incident


def _get_action(db: Session, action_id: uuid.UUID) -> ResponseAction:
    action = db.get(ResponseAction, action_id)
    if action is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Response action not found")
    return action


@router.post(
    "/incidents/{incident_id}/response",
    response_model=ResponseActionOut,
    status_code=status.HTTP_201_CREATED,
)
def propose_action(
    incident_id: uuid.UUID,
    payload: ProposeRequest,
    user: AnalystUser,
    db: DbSession,
    settings: Config,
) -> ResponseAction:
    incident = _get_incident(db, incident_id)
    try:
        return responder.propose(
            db,
            incident=incident,
            ip=payload.target_ip,
            reason=payload.reason,
            actor=user,
            action_type=payload.action_type,
            settings=settings,
        )
    except responder.ResponseError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc


@router.get("/incidents/{incident_id}/response", response_model=list[ResponseActionOut])
def list_incident_actions(incident_id: uuid.UUID, user: AnalystUser, db: DbSession) -> list[ResponseAction]:
    _get_incident(db, incident_id)
    return list(
        db.execute(
            select(ResponseAction)
            .where(ResponseAction.incident_id == incident_id)
            .order_by(ResponseAction.created_at.desc())
        ).scalars()
    )


@router.get("/response/pending", response_model=list[ResponseActionOut])
def list_pending(user: AnalystUser, db: DbSession) -> list[ResponseAction]:
    """The approval queue. Visible to analysts so they can see why a block has not applied."""
    return list(
        db.execute(
            select(ResponseAction)
            .where(ResponseAction.status == ResponseActionStatus.PENDING_APPROVAL)
            .order_by(ResponseAction.created_at.asc())
        ).scalars()
    )


@router.post("/response/{action_id}/approve", response_model=ResponseActionOut)
def approve_action(
    action_id: uuid.UUID,
    payload: DecisionRequest,
    admin: AdminUser,
    db: DbSession,
    settings: Config,
) -> ResponseAction:
    action = _get_action(db, action_id)
    try:
        return responder.approve_and_execute(db, action, admin, settings=settings)
    except responder.ResponseError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post("/response/{action_id}/reject", response_model=ResponseActionOut)
def reject_action(
    action_id: uuid.UUID,
    payload: DecisionRequest,
    admin: AdminUser,
    db: DbSession,
) -> ResponseAction:
    action = _get_action(db, action_id)
    try:
        return responder.reject(db, action, admin, payload.note)
    except responder.ResponseError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
