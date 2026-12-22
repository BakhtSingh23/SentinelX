"""Password hashing and JWT issuing/verification.

Kept free of FastAPI and SQLAlchemy so the whole token contract is unit-testable
without a database or an HTTP client.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import bcrypt
import jwt

TokenType = Literal["access", "refresh"]


class TokenError(Exception):
    """Raised when a token is malformed, expired, tampered with, or the wrong type."""


@dataclass(frozen=True)
class TokenClaims:
    subject: str
    username: str
    role: str
    token_type: TokenType
    issued_at: datetime
    expires_at: datetime
    jti: str


def hash_password(password: str, rounds: int = 12) -> str:
    """Hash a password with bcrypt. Never store or log the plaintext."""
    if not password:
        raise ValueError("password must not be empty")
    if len(password.encode("utf-8")) > 72:
        # bcrypt silently truncates at 72 bytes; refuse instead of accepting a
        # password whose tail does not matter.
        raise ValueError("password must be at most 72 bytes")
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=rounds)).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Constant-time-ish verification that never raises on a malformed hash."""
    if not password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def _encode(
    user_id: uuid.UUID | str,
    username: str,
    role: str,
    token_type: TokenType,
    secret: str,
    algorithm: str,
    lifetime: timedelta,
) -> tuple[str, datetime]:
    now = datetime.now(timezone.utc)
    # JWT exp is whole seconds; truncate here so the value we return to callers is
    # exactly what the token carries.
    expires = (now + lifetime).replace(microsecond=0)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "type": token_type,
        "iat": int(now.timestamp()),
        "exp": int(expires.timestamp()),
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(payload, secret, algorithm=algorithm), expires


def create_access_token(
    user_id: uuid.UUID | str,
    username: str,
    role: str,
    secret: str,
    algorithm: str = "HS256",
    lifetime: timedelta = timedelta(minutes=30),
) -> tuple[str, datetime]:
    return _encode(user_id, username, role, "access", secret, algorithm, lifetime)


def create_refresh_token(
    user_id: uuid.UUID | str,
    username: str,
    role: str,
    secret: str,
    algorithm: str = "HS256",
    lifetime: timedelta = timedelta(days=7),
) -> tuple[str, datetime]:
    return _encode(user_id, username, role, "refresh", secret, algorithm, lifetime)


def decode_token(
    token: str,
    secret: str,
    algorithm: str = "HS256",
    expected_type: TokenType | None = None,
) -> TokenClaims:
    """Verify a token and return its claims.

    A refresh token is never accepted where an access token is expected, so a
    stolen long-lived refresh token cannot be replayed against the API directly.
    """
    if not token:
        raise TokenError("missing token")
    try:
        payload = jwt.decode(token, secret, algorithms=[algorithm], options={"require": ["exp", "sub", "type"]})
    except jwt.ExpiredSignatureError as exc:
        raise TokenError("token expired") from exc
    except jwt.InvalidTokenError as exc:
        raise TokenError("invalid token") from exc

    token_type = payload.get("type")
    if token_type not in ("access", "refresh"):
        raise TokenError("invalid token type")
    if expected_type is not None and token_type != expected_type:
        raise TokenError(f"expected a {expected_type} token")

    return TokenClaims(
        subject=str(payload["sub"]),
        username=str(payload.get("username", "")),
        role=str(payload.get("role", "")),
        token_type=token_type,  # type: ignore[arg-type]
        issued_at=datetime.fromtimestamp(int(payload["iat"]), tz=timezone.utc),
        expires_at=datetime.fromtimestamp(int(payload["exp"]), tz=timezone.utc),
        jti=str(payload.get("jti", "")),
    )
