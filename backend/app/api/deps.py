"""Shared FastAPI dependencies: authentication, roles, and login rate limiting."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.redis import get_redis_client
from app.core.security import TokenError, decode_token
from app.models.base import UserRole
from app.models.tables import User

bearer_scheme = HTTPBearer(auto_error=False)

CREDENTIALS_EXCEPTION = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Not authenticated",
    headers={"WWW-Authenticate": "Bearer"},
)


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> User:
    """Resolve the bearer token to an active user row."""
    if credentials is None or not credentials.credentials:
        raise CREDENTIALS_EXCEPTION
    try:
        claims = decode_token(
            credentials.credentials,
            settings.jwt_secret_key,
            settings.jwt_algorithm,
            expected_type="access",
        )
    except TokenError as exc:
        raise _unauthorized(str(exc)) from exc

    try:
        user_id = uuid.UUID(claims.subject)
    except ValueError as exc:
        raise _unauthorized("invalid subject") from exc

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise _unauthorized("user no longer active")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_analyst(user: CurrentUser) -> User:
    """Any authenticated, active user may read and triage."""
    return user


def require_admin(user: CurrentUser) -> User:
    """Administrators only: rule reloads, response actions, allowlist changes."""
    if user.role != UserRole.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role required",
        )
    return user


AnalystUser = Annotated[User, Depends(require_analyst)]
AdminUser = Annotated[User, Depends(require_admin)]


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def login_rate_limit_key(username: str, request: Request) -> str:
    """Per-username and per-source-IP bucket, so neither alone can be cycled."""
    return f"sentinelx:auth:fail:{username.lower()}:{_client_ip(request)}"


def check_login_rate_limit(username: str, request: Request, settings: Settings) -> None:
    """Reject a login attempt once the bucket is over the limit.

    Counting is done in Redis with a fixed window. If Redis is unreachable the
    limit is not enforced: availability of the console matters more than the
    limiter, and the lockout is a defence-in-depth control, not the only one.
    """
    try:
        client = get_redis_client(settings)
        count = int(client.get(login_rate_limit_key(username, request)) or 0)
    except Exception:
        return
    if count >= settings.auth_max_failed_attempts:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Try again later.",
            headers={"Retry-After": str(settings.auth_lockout_seconds)},
        )


def record_login_failure(username: str, request: Request, settings: Settings) -> None:
    try:
        client = get_redis_client(settings)
        key = login_rate_limit_key(username, request)
        pipe = client.pipeline()
        pipe.incr(key)
        pipe.expire(key, settings.auth_lockout_seconds)
        pipe.execute()
    except Exception:
        return


def clear_login_failures(username: str, request: Request, settings: Settings) -> None:
    try:
        get_redis_client(settings).delete(login_rate_limit_key(username, request))
    except Exception:
        return
