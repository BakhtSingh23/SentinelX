"""Handshake tests for the alert WebSocket.

The token gate is the security-relevant part: an unauthenticated or wrongly-typed
token must be refused before any stream data is sent. A valid token must get the
``ready`` frame, which is what the console waits for before showing "live".
"""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.core.config import get_settings
from app.core.security import create_access_token, create_refresh_token
from app.main import create_app

SECRET = "ws-test-secret-that-is-long-enough-for-hs256"


@pytest.fixture(scope="module")
def client() -> TestClient:
    settings = get_settings()
    settings.jwt_secret_key = SECRET
    return TestClient(create_app())


def _token(kind: str = "access") -> str:
    if kind == "refresh":
        token, _ = create_refresh_token(uuid.uuid4(), "analyst", "analyst", SECRET)
        return token
    token, _ = create_access_token(
        uuid.uuid4(), "analyst", "analyst", SECRET, lifetime=timedelta(minutes=5)
    )
    return token


def test_missing_token_is_refused(client: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/alerts") as ws:
            ws.receive_json()


def test_garbage_token_is_refused(client: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/alerts?token=not-a-jwt") as ws:
            ws.receive_json()


def test_refresh_token_is_refused_on_the_stream(client: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/ws/alerts?token={_token('refresh')}") as ws:
            ws.receive_json()


def test_valid_token_gets_a_ready_frame(client: TestClient) -> None:
    with client.websocket_connect(f"/ws/alerts?token={_token()}") as ws:
        first = ws.receive_json()
        assert first["type"] == "ready"
        assert first["user"] == "analyst"
        assert first["role"] == "analyst"
        assert first["stream"] == "stream:alerts"
