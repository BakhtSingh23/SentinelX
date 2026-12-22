"""FastAPI application entrypoint for SentinelX."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import events, health, pcaps
from app.core.config import get_settings


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="SentinelX API",
        version="0.1.0",
        description="Intelligent network intrusion detection and incident response platform.",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(health.router)
    app.include_router(pcaps.router, prefix="/api/v1")
    app.include_router(events.router, prefix="/api/v1")
    return app


app = create_app()
