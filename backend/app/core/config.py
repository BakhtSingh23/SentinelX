"""Application configuration loaded from environment variables / .env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    environment: str = "development"
    log_level: str = "INFO"

    # Database
    database_url: str = "postgresql+psycopg://sentinelx:sentinelx_dev_pw@postgres:5432/sentinelx"

    # Redis Streams
    redis_url: str = "redis://redis:6379/0"
    redis_stream_events: str = "stream:events"
    redis_stream_alerts: str = "stream:alerts"
    redis_stream_incidents: str = "stream:incidents"
    redis_stream_dlq: str = "stream:dlq"
    redis_events_maxlen: int = 200_000
    redis_alerts_maxlen: int = 50_000
    redis_incidents_maxlen: int = 10_000
    redis_dlq_maxlen: int = 20_000

    # Security / CORS
    allowed_origins: str = "http://localhost:5173,http://localhost:8080"

    # PCAP Uploads & Storage
    max_pcap_upload_mb: int = Field(default=100, ge=1, le=1024)
    upload_dir: Path = Path("/var/lib/sentinelx/uploads")
    pcap_ring_dir: Path = Path("/var/lib/sentinelx/pcap-ring")
    evidence_dir: Path = Path("/var/lib/sentinelx/evidence")
    zeek_log_dir: Path = Path("/var/lib/sentinelx/zeek-logs")

    # Lab safety CIDRs
    lab_allowed_cidrs: str = "172.28.10.0/24,172.28.20.0/24"

    # Replay integration
    zeek_replay_queue: str = "stream:pcap_jobs"

    @property
    def max_pcap_upload_bytes(self) -> int:
        return self.max_pcap_upload_mb * 1024 * 1024

    @property
    def allowed_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
