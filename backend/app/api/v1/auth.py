"""Authentication endpoints: login, refresh, and identity."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import (
    CurrentUser,
    check_login_rate_limit,
    clear_login_failures,
    record_login_failure,
)
from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.security import (
    TokenError,
    create_access_token,
    create_refresh_token,
    decode_token,
    verify_password,
)
from app.models.tables import User

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    username: str
    email: str
    role: str

    @classmethod
    def from_user(cls, user: User) -> "UserOut":
        return cls(id=str(user.id), username=user.username, email=user.email, role=user.role.value)


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=1)


class AccessTokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


@router.post("/login", response_model=TokenPair)
def login(
    payload: LoginRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> Any:
    check_login_rate_limit(payload.username, request, settings)

    user = db.scalar(select(User).where(func.lower(User.username) == payload.username.lower()))
    # One message for both unknown user and wrong password, so the endpoint does
    # not confirm which usernames exist.
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        if user is not None:
            record_login_failure(payload.username, request, settings)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    clear_login_failures(payload.username, request, settings)

    access, _ = create_access_token(
        user.id,
        user.username,
        user.role.value,
        settings.jwt_secret_key,
        settings.jwt_algorithm,
        timedelta(minutes=settings.access_token_expire_minutes),
    )
    refresh, _ = create_refresh_token(
        user.id,
        user.username,
        user.role.value,
        settings.jwt_secret_key,
        settings.jwt_algorithm,
        timedelta(days=settings.refresh_token_expire_days),
    )
    return TokenPair(
        access_token=access,
        refresh_token=refresh,
        expires_in=settings.access_token_expire_minutes * 60,
        user=UserOut.from_user(user),
    )


@router.post("/refresh", response_model=AccessTokenOut)
def refresh(
    payload: RefreshRequest,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> Any:
    try:
        claims = decode_token(
            payload.refresh_token,
            settings.jwt_secret_key,
            settings.jwt_algorithm,
            expected_type="refresh",
        )
    except TokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    import uuid as _uuid

    try:
        user = db.get(User, _uuid.UUID(claims.subject))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid subject") from exc

    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="user no longer active")

    access, _ = create_access_token(
        user.id,
        user.username,
        user.role.value,
        settings.jwt_secret_key,
        settings.jwt_algorithm,
        timedelta(minutes=settings.access_token_expire_minutes),
    )
    return AccessTokenOut(access_token=access, expires_in=settings.access_token_expire_minutes * 60)


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser) -> Any:
    return UserOut.from_user(user)


@router.get("/users", response_model=list[UserOut])
def list_users(
    user: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
) -> Any:
    """Active accounts, for the incident assignment picker."""
    users = db.scalars(select(User).where(User.is_active.is_(True)).order_by(User.username)).all()
    return [UserOut.from_user(u) for u in users]
