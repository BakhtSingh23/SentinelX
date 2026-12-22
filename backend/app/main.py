"""FastAPI application entrypoint for SentinelX."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from collections.abc import AsyncIterator

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.deps import require_analyst
from app.api.v1 import (
    alerts,
    auth,
    events,
    evidence,
    health,
    incidents,
    intel,
    ml,
    overview,
    pcaps,
    response,
    rules,
    ws,
)
from app.core.config import get_settings
from app.core.db import SessionLocal
from app.core.seed import seed_initial_users, seed_lab_assets

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [api] %(message)s")
logger = logging.getLogger("sentinelx.api")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    if settings.uses_default_secrets:
        level = logging.WARNING if settings.is_development else logging.ERROR
        logger.log(
            level,
            "Placeholder secrets are in use. Set JWT_SECRET_KEY and the INITIAL_* "
            "passwords in .env before exposing this instance.",
        )
    try:
        with SessionLocal() as db:
            seed_initial_users(db, settings)
            seed_lab_assets(db, settings)
    except Exception as exc:
        # The API still starts: /health reports the database as unreachable, which is
        # more useful to an operator than a container that refuses to boot.
        logger.warning("Could not seed initial accounts: %s", exc)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="SentinelX API",
        version="0.3.0",
        description="Intelligent network intrusion detection and incident response platform.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(health.router)
    app.include_router(auth.router, prefix="/api/v1")
    # The alert stream authenticates inside the handler (browsers cannot send an
    # Authorization header on a WebSocket handshake), so it is not wrapped here.
    app.include_router(ws.router)

    # Everything that reads pipeline data requires an authenticated user.
    app.include_router(pcaps.router, prefix="/api/v1", dependencies=[Depends(require_analyst)])
    app.include_router(events.router, prefix="/api/v1", dependencies=[Depends(require_analyst)])
    app.include_router(alerts.router, prefix="/api/v1", dependencies=[Depends(require_analyst)])
    app.include_router(rules.router, prefix="/api/v1", dependencies=[Depends(require_analyst)])
    app.include_router(incidents.router, prefix="/api/v1", dependencies=[Depends(require_analyst)])
    app.include_router(overview.router, prefix="/api/v1", dependencies=[Depends(require_analyst)])
    app.include_router(ml.router, prefix="/api/v1", dependencies=[Depends(require_analyst)])
    app.include_router(intel.router, prefix="/api/v1", dependencies=[Depends(require_analyst)])
    app.include_router(response.router, prefix="/api/v1", dependencies=[Depends(require_analyst)])
    app.include_router(evidence.router, prefix="/api/v1", dependencies=[Depends(require_analyst)])
    return app


app = create_app()
