"""Tests for password hashing, JWT issuing/verification, roles and account seeding.

These are pure unit tests: no database, no Redis, no HTTP server.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from types import SimpleNamespace

import jwt
import pytest
from fastapi import HTTPException

from app.api.deps import require_admin, require_analyst
from app.core.security import (
    TokenError,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.core.seed import PLACEHOLDER_PASSWORDS, seed_initial_users
from app.models.base import UserRole
from app.models.tables import User

SECRET = "unit-test-secret-not-used-anywhere-else"
FAST_ROUNDS = 4


# --------------------------------------------------------------------------- #
# Passwords
# --------------------------------------------------------------------------- #
def test_password_hash_roundtrip() -> None:
    hashed = hash_password("correct horse battery staple", rounds=FAST_ROUNDS)
    assert hashed != "correct horse battery staple"
    assert hashed.startswith("$2b$")
    assert verify_password("correct horse battery staple", hashed)
    assert not verify_password("wrong password", hashed)


def test_password_hash_is_salted() -> None:
    a = hash_password("same-password", rounds=FAST_ROUNDS)
    b = hash_password("same-password", rounds=FAST_ROUNDS)
    assert a != b, "bcrypt must use a random salt per hash"
    assert verify_password("same-password", a) and verify_password("same-password", b)


def test_empty_and_oversized_passwords_are_refused() -> None:
    with pytest.raises(ValueError):
        hash_password("", rounds=FAST_ROUNDS)
    with pytest.raises(ValueError):
        # bcrypt truncates at 72 bytes; accepting a longer password would silently
        # ignore the tail, so it is refused instead.
        hash_password("a" * 73, rounds=FAST_ROUNDS)


def test_verify_password_survives_a_malformed_hash() -> None:
    assert not verify_password("anything", "")
    assert not verify_password("anything", "not-a-bcrypt-hash")


# --------------------------------------------------------------------------- #
# Tokens
# --------------------------------------------------------------------------- #
def test_access_token_claims_roundtrip() -> None:
    user_id = uuid.uuid4()
    token, expires = create_access_token(user_id, "analyst", "analyst", SECRET, lifetime=timedelta(minutes=30))
    claims = decode_token(token, SECRET, expected_type="access")
    assert claims.subject == str(user_id)
    assert claims.username == "analyst"
    assert claims.role == "analyst"
    assert claims.token_type == "access"
    assert claims.expires_at == expires


def test_expired_token_is_rejected() -> None:
    token, _ = create_access_token(uuid.uuid4(), "admin", "admin", SECRET, lifetime=timedelta(seconds=-5))
    with pytest.raises(TokenError, match="expired"):
        decode_token(token, SECRET, expected_type="access")


def test_refresh_token_cannot_be_used_as_an_access_token() -> None:
    token, _ = create_refresh_token(uuid.uuid4(), "admin", "admin", SECRET)
    # Correct type decoding works...
    assert decode_token(token, SECRET, expected_type="refresh").token_type == "refresh"
    # ...but presenting it where an access token is required does not.
    with pytest.raises(TokenError):
        decode_token(token, SECRET, expected_type="access")


def test_token_signed_with_another_secret_is_rejected() -> None:
    token, _ = create_access_token(uuid.uuid4(), "admin", "admin", "some-other-secret-that-is-long-enough-to-avoid-a-warning")
    with pytest.raises(TokenError):
        decode_token(token, SECRET, expected_type="access")


def test_tampered_payload_is_rejected() -> None:
    token, _ = create_access_token(uuid.uuid4(), "analyst", "analyst", SECRET)
    header, payload, signature = token.split(".")
    forged_payload = jwt.encode({"sub": str(uuid.uuid4()), "type": "access", "role": "admin", "exp": 9999999999}, SECRET, algorithm="HS256").split(".")[1]
    with pytest.raises(TokenError):
        decode_token(f"{header}.{forged_payload}.{signature}", SECRET, expected_type="access")


def test_missing_and_malformed_tokens_are_rejected() -> None:
    for bad in ("", "not-a-jwt", "a.b.c"):
        with pytest.raises(TokenError):
            decode_token(bad, SECRET, expected_type="access")


# --------------------------------------------------------------------------- #
# Roles
# --------------------------------------------------------------------------- #
def _user(role: UserRole) -> User:
    return User(
        id=uuid.uuid4(),
        username=f"{role.value}-user",
        email=f"{role.value}@sentinelx.local",
        password_hash="x",
        role=role,
        is_active=True,
    )


def test_analyst_passes_the_analyst_gate() -> None:
    user = _user(UserRole.ANALYST)
    assert require_analyst(user) is user


def test_analyst_is_refused_admin_actions() -> None:
    with pytest.raises(HTTPException) as exc:
        require_admin(_user(UserRole.ANALYST))
    assert exc.value.status_code == 403


def test_admin_passes_the_admin_gate() -> None:
    user = _user(UserRole.ADMIN)
    assert require_admin(user) is user


# --------------------------------------------------------------------------- #
# Seeding
# --------------------------------------------------------------------------- #
class _FakeSession:
    """Minimal stand-in for a SQLAlchemy session: records adds, never persists."""

    def __init__(self, existing: set[str] | None = None) -> None:
        self.existing = existing or set()
        self.added: list[User] = []
        self.commits = 0

    def scalar(self, _stmt: object) -> User | None:
        # seed_initial_users asks for one username at a time; answer from the set by
        # inspecting the compiled parameters is unnecessary, so return None unless a
        # matching username was registered as existing.
        return None if not self.existing else None

    def add(self, obj: User) -> None:
        self.added.append(obj)

    def commit(self) -> None:
        self.commits += 1


def _settings(**overrides: object) -> SimpleNamespace:
    base = {
        "initial_admin_username": "admin",
        "initial_admin_password": "a-real-admin-password",
        "initial_analyst_username": "analyst",
        "initial_analyst_password": "a-real-analyst-password",
        "bcrypt_rounds": FAST_ROUNDS,
        "is_development": True,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def test_seed_creates_both_accounts_in_development() -> None:
    db = _FakeSession()
    created = seed_initial_users(db, _settings())  # type: ignore[arg-type]
    assert created == ["admin", "analyst"]
    roles = {u.username: u.role for u in db.added}
    assert roles == {"admin": UserRole.ADMIN, "analyst": UserRole.ANALYST}
    assert all(u.password_hash.startswith("$2b$") for u in db.added)
    assert db.commits == 1


def test_seed_refuses_placeholder_passwords_outside_development() -> None:
    db = _FakeSession()
    created = seed_initial_users(
        db,  # type: ignore[arg-type]
        _settings(
            is_development=False,
            initial_admin_password="change_me_admin_password",
            initial_analyst_password="change_me_analyst_password",
        ),
    )
    assert created == []
    assert db.added == []
    assert PLACEHOLDER_PASSWORDS == {"change_me_admin_password", "change_me_analyst_password"}


def test_seed_skips_an_existing_username(monkeypatch: pytest.MonkeyPatch) -> None:
    db = _FakeSession()
    # First call reports the admin already exists, the analyst does not.
    calls = {"n": 0}

    def scalar(_stmt: object) -> User | None:
        calls["n"] += 1
        return _user(UserRole.ADMIN) if calls["n"] == 1 else None

    monkeypatch.setattr(db, "scalar", scalar)
    created = seed_initial_users(db, _settings())  # type: ignore[arg-type]
    assert created == ["analyst"]
