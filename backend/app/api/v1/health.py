"""Health and readiness endpoints."""

from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy import text

from app.core.db import SessionLocal
from app.core.redis import get_redis_client

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict[str, object]:
    db_ok = False
    redis_ok = False
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
            db_ok = True
    except Exception:
        db_ok = False

    try:
        client = get_redis_client()
        redis_ok = bool(client.ping())
    except Exception:
        redis_ok = False

    status = "ok" if (db_ok and redis_ok) else "degraded"
    return {
        "status": status,
        "checks": {
            "postgres": "ok" if db_ok else "unreachable",
            "redis": "ok" if redis_ok else "unreachable",
        },
    }
