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

    # Authentication
    jwt_secret_key: str = "change_me_generate_a_64_char_random_hex_secret"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = Field(default=30, ge=1, le=1440)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=90)
    bcrypt_rounds: int = Field(default=12, ge=4, le=16)
    initial_admin_username: str = "admin"
    initial_admin_password: str = "change_me_admin_password"
    initial_analyst_username: str = "analyst"
    initial_analyst_password: str = "change_me_analyst_password"
    auth_max_failed_attempts: int = Field(default=5, ge=1, le=100)
    auth_lockout_seconds: int = Field(default=300, ge=30, le=86400)

    # PCAP Uploads & Storage
    max_pcap_upload_mb: int = Field(default=100, ge=1, le=1024)
    upload_dir: Path = Path("/var/lib/sentinelx/uploads")
    pcap_ring_dir: Path = Path("/var/lib/sentinelx/pcap-ring")
    evidence_dir: Path = Path("/var/lib/sentinelx/evidence")
    zeek_log_dir: Path = Path("/var/lib/sentinelx/zeek-logs")

    # Lab safety CIDRs
    lab_allowed_cidrs: str = "172.28.10.0/24,172.28.20.0/24"
    lab_victim_ip: str = "172.28.20.10"
    lab_attacker_ip: str = "172.28.10.10"

    # Threat intelligence
    intel_remote_enabled: bool = True
    intel_cache_ttl_hours: int = Field(default=24, ge=1, le=720)
    intel_request_timeout_seconds: float = Field(default=8.0, gt=0, le=60)
    intel_local_feed_path: Path = Path("/app/rules/intel/local_feed.csv")
    abuseipdb_api_key: str = ""
    otx_api_key: str = ""

    # Response actions
    firewall_driver: str = "file"
    firewall_blocklist_path: Path = Path("/var/lib/sentinelx/firewall/blocked.json")

    # Replay integration
    zeek_replay_queue: str = "stream:pcap_jobs"

    # Correlation and playbooks
    correlation_window_seconds: int = Field(default=900, ge=60, le=86400)
    playbooks_dir: Path = Path("/app/rules/playbooks")

    @property
    def max_pcap_upload_bytes(self) -> int:
        return self.max_pcap_upload_mb * 1024 * 1024

    @property
    def allowed_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]

    @property
    def is_development(self) -> bool:
        return self.environment.lower() in {"development", "dev", "local", "test"}

    @property
    def uses_default_secrets(self) -> bool:
        """True while the shipped placeholder secrets are still in place."""
        placeholders = {
            "change_me_generate_a_64_char_random_hex_secret",
            "change_me_admin_password",
            "change_me_analyst_password",
        }
        return (
            self.jwt_secret_key in placeholders
            or self.initial_admin_password in placeholders
            or self.initial_analyst_password in placeholders
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
