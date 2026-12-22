"""Threat-intel lookups over an offline feed plus optional remote providers.

The rule this module exists to enforce: an indicator leaves this host only when it is
a public, globally routable address and a remote provider is configured. An internal
address handed to a third-party API is a disclosure, not an enrichment, so RFC1918
targets are answered by the local feed alone -- a file that never leaves the box.

Remote results are cached in Postgres rather than in process memory, so a restart does
not re-spend a provider's rate limit, and two API workers share one view of a lookup.
"""

from __future__ import annotations

import asyncio
import csv
import ipaddress
import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol

import httpx
from sentinelx_shared.ip_guards import is_public_routable_ip
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.models.base import IndicatorType
from app.models.tables import ThreatIntelCache

logger = logging.getLogger(__name__)

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
OTX_URL = "https://otx.alienvault.com/api/v1/indicators/{kind}/{indicator}/general"


class IndicatorError(ValueError):
    """Raised for an indicator that is neither a usable IP nor a domain name."""


@dataclass(frozen=True)
class ProviderVerdict:
    """One provider's answer about one indicator."""

    provider: str
    is_malicious: bool = False
    score: float = 0.0
    summary: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


@dataclass(frozen=True)
class IntelResult:
    indicator: str
    indicator_type: IndicatorType
    is_malicious: bool
    score: float
    verdicts: list[ProviderVerdict]
    cached: bool = False
    skipped: list[str] = field(default_factory=list)
    checked_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def providers(self) -> list[str]:
        return [v.provider for v in self.verdicts if v.error is None]

    @property
    def errors(self) -> dict[str, str]:
        return {v.provider: v.error for v in self.verdicts if v.error}

    def to_dict(self) -> dict[str, Any]:
        return {
            "indicator": self.indicator,
            "indicator_type": self.indicator_type.value,
            "is_malicious": self.is_malicious,
            "score": round(self.score, 2),
            "cached": self.cached,
            "providers": self.providers,
            "skipped": self.skipped,
            "errors": self.errors,
            "checked_at": self.checked_at.isoformat(),
            "verdicts": [
                {
                    "provider": v.provider,
                    "is_malicious": v.is_malicious,
                    "score": round(v.score, 2),
                    "summary": v.summary,
                    "error": v.error,
                }
                for v in self.verdicts
            ],
        }


def normalise_indicator(value: str) -> tuple[str, IndicatorType]:
    """Return the canonical indicator string and its type, or raise IndicatorError."""
    cleaned = (value or "").strip().strip("[]").lower()
    if not cleaned:
        raise IndicatorError("Empty indicator")
    try:
        return str(ipaddress.ip_address(cleaned)), IndicatorType.IP
    except ValueError:
        pass
    if len(cleaned) > 253 or "." not in cleaned:
        raise IndicatorError(f"'{value}' is not an IP address or a domain name")
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789.-_")
    if not set(cleaned) <= allowed or cleaned.startswith((".", "-")) or ".." in cleaned:
        raise IndicatorError(f"'{value}' is not an IP address or a domain name")
    # A numeric last label is a truncated IP ("1.2.3"), not a domain.
    if not any(ch.isalpha() for ch in cleaned.rsplit(".", 1)[-1]):
        raise IndicatorError(f"'{value}' is not an IP address or a domain name")
    return cleaned, IndicatorType.DOMAIN


# --------------------------------------------------------------------------- #
# Providers
# --------------------------------------------------------------------------- #
class IntelProvider(Protocol):
    name: str

    async def lookup(self, indicator: str, indicator_type: IndicatorType) -> ProviderVerdict | None:
        """Return a verdict, or None when the provider does not cover this indicator."""


class LocalFeedProvider:
    """Operator-maintained CSV of known indicators. No network, so it is always usable."""

    name = "local_feed"

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._entries: dict[str, dict[str, str]] = {}
        self._loaded_mtime: float | None = None

    def _reload_if_changed(self) -> None:
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            self._entries = {}
            self._loaded_mtime = None
            return
        if mtime == self._loaded_mtime:
            return
        entries: dict[str, dict[str, str]] = {}
        try:
            with self.path.open(newline="", encoding="utf-8") as handle:
                rows = [line for line in handle if line.strip() and not line.lstrip().startswith("#")]
            for row in csv.DictReader(rows):
                indicator = (row.get("indicator") or "").strip().lower()
                if indicator:
                    entries[indicator] = row
        except (OSError, csv.Error) as exc:  # a broken feed must not break a lookup
            logger.warning("intel feed %s unreadable: %s", self.path, exc)
            entries = {}
        self._entries = entries
        self._loaded_mtime = mtime

    @property
    def size(self) -> int:
        self._reload_if_changed()
        return len(self._entries)

    async def lookup(self, indicator: str, indicator_type: IndicatorType) -> ProviderVerdict | None:
        self._reload_if_changed()
        row = self._entries.get(indicator.lower())
        if row is None:
            return ProviderVerdict(provider=self.name, summary={"listed": False})
        row_type = (row.get("type") or "any").strip().lower()
        if row_type not in ("any", indicator_type.value):
            return ProviderVerdict(provider=self.name, summary={"listed": False})
        try:
            score = max(0.0, min(100.0, float(row.get("score") or 0)))
        except ValueError:
            score = 50.0
        return ProviderVerdict(
            provider=self.name,
            is_malicious=True,
            score=score,
            summary={
                "listed": True,
                "category": row.get("category", ""),
                "description": row.get("description", ""),
                "source": row.get("source", ""),
            },
        )


class AbuseIPDBProvider:
    name = "abuseipdb"

    def __init__(self, api_key: str, client: httpx.AsyncClient) -> None:
        self.api_key = api_key
        self.client = client

    async def lookup(self, indicator: str, indicator_type: IndicatorType) -> ProviderVerdict | None:
        if indicator_type is not IndicatorType.IP:
            return None
        try:
            response = await self.client.get(
                ABUSEIPDB_URL,
                params={"ipAddress": indicator, "maxAgeInDays": 90},
                headers={"Key": self.api_key, "Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            return ProviderVerdict(provider=self.name, error=f"{type(exc).__name__}: {exc}")
        if response.status_code != 200:
            return ProviderVerdict(provider=self.name, error=f"HTTP {response.status_code}")
        payload = response.json().get("data") or {}
        score = float(payload.get("abuseConfidenceScore") or 0)
        return ProviderVerdict(
            provider=self.name,
            is_malicious=score >= 50,
            score=score,
            summary={
                "country": payload.get("countryCode"),
                "isp": payload.get("isp"),
                "usage_type": payload.get("usageType"),
                "total_reports": payload.get("totalReports"),
                "last_reported": payload.get("lastReportedAt"),
            },
        )


class AlienVaultOTXProvider:
    name = "otx"

    def __init__(self, api_key: str, client: httpx.AsyncClient) -> None:
        self.api_key = api_key
        self.client = client

    async def lookup(self, indicator: str, indicator_type: IndicatorType) -> ProviderVerdict | None:
        kind = "IPv4" if indicator_type is IndicatorType.IP else "domain"
        try:
            response = await self.client.get(
                OTX_URL.format(kind=kind, indicator=indicator),
                headers={"X-OTX-API-KEY": self.api_key},
            )
        except httpx.HTTPError as exc:
            return ProviderVerdict(provider=self.name, error=f"{type(exc).__name__}: {exc}")
        if response.status_code != 200:
            return ProviderVerdict(provider=self.name, error=f"HTTP {response.status_code}")
        payload = response.json() or {}
        pulses = payload.get("pulse_info") or {}
        count = int(pulses.get("count") or 0)
        score = min(100.0, count * 20.0)
        names = [p.get("name", "") for p in (pulses.get("pulses") or [])[:3]]
        return ProviderVerdict(
            provider=self.name,
            is_malicious=count > 0,
            score=score,
            summary={"pulse_count": count, "pulses": names, "country": payload.get("country_name")},
        )


def build_providers(
    settings: Settings,
    client: httpx.AsyncClient | None = None,
) -> list[IntelProvider]:
    """Providers that can actually answer in this configuration.

    The local feed is always present. Remote providers are added only when they have a
    key and remote lookups are enabled, so an unconfigured deployment reports honestly
    instead of looking up nothing and calling it clean.
    """
    providers: list[IntelProvider] = [LocalFeedProvider(settings.intel_local_feed_path)]
    if not settings.intel_remote_enabled:
        return providers
    if client is None:
        client = httpx.AsyncClient(timeout=settings.intel_request_timeout_seconds)
    if settings.abuseipdb_api_key:
        providers.append(AbuseIPDBProvider(settings.abuseipdb_api_key, client))
    if settings.otx_api_key:
        providers.append(AlienVaultOTXProvider(settings.otx_api_key, client))
    return providers


# --------------------------------------------------------------------------- #
# Service
# --------------------------------------------------------------------------- #
class ThreatIntelService:
    def __init__(
        self,
        db: Session,
        settings: Settings | None = None,
        providers: Sequence[IntelProvider] | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.db = db
        self.settings = settings or get_settings()
        self.providers = list(providers) if providers is not None else build_providers(self.settings, client)
        self._remote_names = {p.name for p in self.providers if p.name != "local_feed"}

    # -- cache ------------------------------------------------------------- #
    def _cached(self, indicator: str, indicator_type: IndicatorType) -> list[ThreatIntelCache] | None:
        now = datetime.now(timezone.utc)
        rows = self.db.execute(
            select(ThreatIntelCache).where(
                ThreatIntelCache.indicator == indicator,
                ThreatIntelCache.indicator_type == indicator_type,
                ThreatIntelCache.expires_at > now,
            )
        ).scalars().all()
        if not rows:
            return None
        if any(row.provider in self._remote_names for row in rows):
            return list(rows)
        if self._remote_names:
            # Only the local feed answered last time; a remote provider may now be configured.
            return None
        return list(rows)

    def _store(self, indicator: str, indicator_type: IndicatorType, verdicts: Iterable[ProviderVerdict]) -> None:
        ttl = timedelta(hours=self.settings.intel_cache_ttl_hours)
        now = datetime.now(timezone.utc)
        expires = now + ttl
        existing = {
            row.provider: row
            for row in self.db.execute(
                select(ThreatIntelCache).where(
                    ThreatIntelCache.indicator == indicator,
                    ThreatIntelCache.indicator_type == indicator_type,
                )
            ).scalars().all()
        }
        for verdict in verdicts:
            if verdict.error:
                continue
            row = existing.get(verdict.provider)
            if row is None:
                self.db.add(
                    ThreatIntelCache(
                        indicator_type=indicator_type,
                        indicator=indicator,
                        provider=verdict.provider,
                        is_malicious=verdict.is_malicious,
                        score=verdict.score,
                        raw_summary=verdict.summary,
                        fetched_at=now,
                        expires_at=expires,
                    )
                )
            else:
                row.is_malicious = verdict.is_malicious
                row.score = verdict.score
                row.raw_summary = verdict.summary
                row.fetched_at = now
                row.expires_at = expires
        self.db.commit()

    # -- lookup ------------------------------------------------------------ #
    async def lookup(self, value: str, *, use_cache: bool = True) -> IntelResult:
        indicator, indicator_type = normalise_indicator(value)
        skipped: list[str] = []

        providers: list[IntelProvider] = list(self.providers)
        if indicator_type is IndicatorType.IP and not is_public_routable_ip(indicator):
            internal = [p for p in providers if p.name == "local_feed"]
            skipped = sorted(p.name for p in providers if p.name != "local_feed")
            providers = internal
            if skipped:
                logger.info(
                    "intel: %s is not public; skipping %s to avoid disclosing an internal address",
                    indicator,
                    ", ".join(skipped),
                )

        if use_cache:
            cached = self._cached(indicator, indicator_type)
            if cached is not None:
                verdicts = [
                    ProviderVerdict(
                        provider=row.provider,
                        is_malicious=row.is_malicious,
                        score=row.score,
                        summary=dict(row.raw_summary or {}),
                    )
                    for row in cached
                ]
                return self._aggregate(indicator, indicator_type, verdicts, cached=True, skipped=skipped)

        results = await asyncio.gather(
            *(p.lookup(indicator, indicator_type) for p in providers),
            return_exceptions=True,
        )
        verdicts: list[ProviderVerdict] = []
        for provider, outcome in zip(providers, results, strict=False):
            if isinstance(outcome, BaseException):
                verdicts.append(
                    ProviderVerdict(provider=provider.name, error=f"{type(outcome).__name__}: {outcome}")
                )
            elif outcome is not None:
                verdicts.append(outcome)

        self._store(indicator, indicator_type, verdicts)
        return self._aggregate(indicator, indicator_type, verdicts, cached=False, skipped=skipped)

    @staticmethod
    def _aggregate(
        indicator: str,
        indicator_type: IndicatorType,
        verdicts: list[ProviderVerdict],
        *,
        cached: bool,
        skipped: list[str],
    ) -> IntelResult:
        usable = [v for v in verdicts if v.error is None]
        malicious = [v for v in usable if v.is_malicious]
        score = max((v.score for v in usable), default=0.0)
        return IntelResult(
            indicator=indicator,
            indicator_type=indicator_type,
            is_malicious=bool(malicious),
            score=score,
            verdicts=verdicts,
            cached=cached,
            skipped=skipped,
        )

    async def lookup_many(self, values: Iterable[str]) -> list[IntelResult]:
        unique: list[str] = []
        for value in values:
            if value and value not in unique:
                unique.append(str(value))
        return [await self.lookup(value) for value in unique]
