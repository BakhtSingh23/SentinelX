"""Threat-intel tests: indicator parsing, the offline feed, provider parsing, and the guard.

The database stand-in here does not evaluate SQL. Tests seed exactly the rows they expect
the service to see, so the cache assertions cover the service's decisions (is a cached row
fresh, is it remote, should it be reused) rather than Postgres's WHERE clause.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from app.core.config import Settings
from app.models.base import IndicatorType
from app.models.tables import ThreatIntelCache
from app.services import threat_intel as ti


class _Rows:
    def __init__(self, rows):
        self._rows = list(rows)

    def scalars(self):
        return self

    def all(self):
        return list(self._rows)

    def first(self):
        return self._rows[0] if self._rows else None

    def scalar_one_or_none(self):
        return self._rows[0] if self._rows else None


class FakeSession:
    """Minimal Session stand-in.

    It cannot evaluate SQL, so a test that needs a filtered read supplies `match`; without
    it every stored row is returned, which is only useful when the test seeds one indicator.
    """

    def __init__(self, rows=None, match=None):
        self.rows = list(rows or [])
        self.match = match
        self.added = []
        self.commits = 0

    def execute(self, _stmt):
        if self.match is None:
            return _Rows(self.rows)
        return _Rows([row for row in self.rows if self.match(row)])

    def add(self, obj):
        self.added.append(obj)
        self.rows.append(obj)

    def commit(self):
        self.commits += 1

    def get(self, _model, _ident):
        return None


def _settings(tmp_path: Path, **overrides) -> Settings:
    feed = tmp_path / "feed.csv"
    if not feed.exists():
        feed.write_text(
            "indicator,type,category,score,description,source\n"
            "172.28.10.10,ip,lab-red-team,85,Lab attacker host,lab-fixture\n"
            "evil.example,domain,c2,95,Known C2 domain,operator\n",
            encoding="utf-8",
        )
    values = {
        "intel_local_feed_path": feed,
        "intel_remote_enabled": False,
        "intel_cache_ttl_hours": 12,
        **overrides,
    }
    return Settings(**values)


class StubProvider:
    def __init__(self, name: str, verdict=None, raises: Exception | None = None):
        self.name = name
        self._verdict = verdict
        self._raises = raises
        self.calls = 0

    async def lookup(self, indicator, indicator_type):
        self.calls += 1
        if self._raises:
            raise self._raises
        return self._verdict


# --------------------------------------------------------------------------- #
# Indicator parsing
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "raw,expected,kind",
    [
        ("8.8.8.8", "8.8.8.8", IndicatorType.IP),
        (" 172.28.10.10 ", "172.28.10.10", IndicatorType.IP),
        ("2001:DB8::1", "2001:db8::1", IndicatorType.IP),
        ("EVIL.example", "evil.example", IndicatorType.DOMAIN),
    ],
)
def test_normalise_indicator_accepts_ip_and_domain(raw, expected, kind):
    indicator, indicator_type = ti.normalise_indicator(raw)
    assert (indicator, indicator_type) == (expected, kind)


@pytest.mark.parametrize("raw", ["", "   ", "1.2.3", "http://evil.example", "not an ip", "..", "a..b"])
def test_normalise_indicator_rejects_junk(raw):
    with pytest.raises(ti.IndicatorError):
        ti.normalise_indicator(raw)


# --------------------------------------------------------------------------- #
# Local feed
# --------------------------------------------------------------------------- #
def test_local_feed_answers_listed_indicator(tmp_path):
    provider = ti.LocalFeedProvider(_settings(tmp_path).intel_local_feed_path)
    verdict = asyncio.run(provider.lookup("172.28.10.10", IndicatorType.IP))
    assert verdict is not None
    assert verdict.is_malicious is True
    assert verdict.score == 85.0
    assert verdict.summary["source"] == "lab-fixture"


def test_local_feed_reports_unlisted_indicator_without_calling_it_clean(tmp_path):
    provider = ti.LocalFeedProvider(_settings(tmp_path).intel_local_feed_path)
    verdict = asyncio.run(provider.lookup("10.9.9.9", IndicatorType.IP))
    assert verdict is not None
    assert verdict.is_malicious is False
    assert verdict.summary == {"listed": False}


def test_local_feed_respects_indicator_type(tmp_path):
    provider = ti.LocalFeedProvider(_settings(tmp_path).intel_local_feed_path)
    verdict = asyncio.run(provider.lookup("evil.example", IndicatorType.IP))
    assert verdict is not None and verdict.is_malicious is False


def test_local_feed_reloads_when_the_file_changes(tmp_path):
    settings = _settings(tmp_path)
    provider = ti.LocalFeedProvider(settings.intel_local_feed_path)
    assert provider.size == 2
    settings.intel_local_feed_path.write_text(
        "indicator,type,category,score,description,source\n"
        "203.0.113.9,ip,scanner,40,Newly added,operator\n",
        encoding="utf-8",
    )
    assert provider.size == 1
    verdict = asyncio.run(provider.lookup("203.0.113.9", IndicatorType.IP))
    assert verdict is not None and verdict.is_malicious is True


def test_local_feed_missing_file_is_empty_not_fatal(tmp_path):
    provider = ti.LocalFeedProvider(tmp_path / "absent.csv")
    verdict = asyncio.run(provider.lookup("8.8.8.8", IndicatorType.IP))
    assert verdict is not None and verdict.is_malicious is False
    assert provider.size == 0


# --------------------------------------------------------------------------- #
# Remote providers (parsing against a mock transport)
# --------------------------------------------------------------------------- #
def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_abuseipdb_maps_confidence_score_to_verdict():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["ipAddress"] == "8.8.8.8"
        assert request.headers["Key"] == "test-key"
        return httpx.Response(
            200,
            json={"data": {"abuseConfidenceScore": 88, "countryCode": "US", "totalReports": 42}},
        )

    provider = ti.AbuseIPDBProvider("test-key", _client(handler))
    verdict = asyncio.run(provider.lookup("8.8.8.8", IndicatorType.IP))
    assert verdict is not None
    assert verdict.is_malicious is True
    assert verdict.score == 88.0
    assert verdict.summary["total_reports"] == 42


def test_abuseipdb_error_status_becomes_an_error_not_a_clean_verdict():
    provider = ti.AbuseIPDBProvider("k", _client(lambda r: httpx.Response(429)))
    verdict = asyncio.run(provider.lookup("8.8.8.8", IndicatorType.IP))
    assert verdict is not None
    assert verdict.error == "HTTP 429"
    assert verdict.is_malicious is False


def test_abuseipdb_skips_domains():
    provider = ti.AbuseIPDBProvider("k", _client(lambda r: httpx.Response(200, json={"data": {}})))
    assert asyncio.run(provider.lookup("evil.example", IndicatorType.DOMAIN)) is None


def test_otx_counts_pulses():
    def handler(request: httpx.Request) -> httpx.Response:
        assert "/IPv4/8.8.8.8/general" in str(request.url)
        return httpx.Response(200, json={"pulse_info": {"count": 3, "pulses": [{"name": "p1"}]}})

    provider = ti.AlienVaultOTXProvider("k", _client(handler))
    verdict = asyncio.run(provider.lookup("8.8.8.8", IndicatorType.IP))
    assert verdict is not None
    assert verdict.is_malicious is True
    assert verdict.score == 60.0
    assert verdict.summary["pulse_count"] == 3


# --------------------------------------------------------------------------- #
# Service behaviour: the guard, aggregation and the cache
# --------------------------------------------------------------------------- #
def test_internal_address_is_never_sent_to_a_remote_provider(tmp_path):
    remote = StubProvider("abuseipdb", ti.ProviderVerdict(provider="abuseipdb", is_malicious=True, score=100))
    service = ti.ThreatIntelService(
        FakeSession(), _settings(tmp_path), providers=[ti.LocalFeedProvider(_settings(tmp_path).intel_local_feed_path), remote]
    )
    result = asyncio.run(service.lookup("172.28.10.10"))
    assert remote.calls == 0
    assert result.skipped == ["abuseipdb"]
    assert result.is_malicious is True
    assert result.providers == ["local_feed"]


def test_public_address_consults_remote_providers(tmp_path):
    remote = StubProvider("abuseipdb", ti.ProviderVerdict(provider="abuseipdb", is_malicious=True, score=70))
    service = ti.ThreatIntelService(
        FakeSession(), _settings(tmp_path), providers=[ti.LocalFeedProvider(_settings(tmp_path).intel_local_feed_path), remote]
    )
    result = asyncio.run(service.lookup("8.8.8.8"))
    assert remote.calls == 1
    assert result.skipped == []
    assert result.is_malicious is True
    assert result.score == 70.0


def test_a_failing_provider_does_not_sink_the_lookup(tmp_path):
    boom = StubProvider("otx", raises=RuntimeError("boom"))
    good = StubProvider("abuseipdb", ti.ProviderVerdict(provider="abuseipdb", is_malicious=False, score=0))
    service = ti.ThreatIntelService(FakeSession(), _settings(tmp_path), providers=[boom, good])
    result = asyncio.run(service.lookup("8.8.8.8"))
    assert result.errors == {"otx": "RuntimeError: boom"}
    assert result.providers == ["abuseipdb"]
    assert result.is_malicious is False


def test_result_is_cached_and_reused(tmp_path):
    db = FakeSession(match=lambda row: row.indicator == "8.8.8.8")
    remote = StubProvider("abuseipdb", ti.ProviderVerdict(provider="abuseipdb", is_malicious=True, score=90))
    service = ti.ThreatIntelService(
        db, _settings(tmp_path), providers=[ti.LocalFeedProvider(_settings(tmp_path).intel_local_feed_path), remote]
    )
    first = asyncio.run(service.lookup("8.8.8.8"))
    assert first.cached is False
    second = asyncio.run(service.lookup("8.8.8.8"))
    assert second.cached is True
    assert remote.calls == 1
    assert second.is_malicious is True


def test_written_cache_row_expires_after_the_configured_ttl(tmp_path):
    db = FakeSession()
    remote = StubProvider("abuseipdb", ti.ProviderVerdict(provider="abuseipdb", is_malicious=False, score=5))
    service = ti.ThreatIntelService(db, _settings(tmp_path), providers=[remote])
    asyncio.run(service.lookup("8.8.8.8"))
    rows = [row for row in db.added if isinstance(row, ThreatIntelCache)]
    assert rows, "the lookup should have written a cache row"
    ttl = rows[0].expires_at - rows[0].fetched_at
    assert timedelta(hours=11, minutes=59) < ttl <= timedelta(hours=12)


def test_local_only_cache_is_reused_when_no_remote_is_configured(tmp_path):
    row = ThreatIntelCache(
        indicator_type=IndicatorType.IP,
        indicator="172.28.10.10",
        provider="local_feed",
        is_malicious=True,
        score=85.0,
        raw_summary={"listed": True},
        fetched_at=datetime.now(timezone.utc),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    db = FakeSession([row])
    service = ti.ThreatIntelService(db, _settings(tmp_path), providers=[ti.LocalFeedProvider(_settings(tmp_path).intel_local_feed_path)])
    result = asyncio.run(service.lookup("172.28.10.10"))
    assert result.cached is True
    assert result.providers == ["local_feed"]


def test_lookup_many_deduplicates_and_preserves_order(tmp_path):
    service = ti.ThreatIntelService(
        FakeSession(match=lambda row: False), _settings(tmp_path), providers=[ti.LocalFeedProvider(_settings(tmp_path).intel_local_feed_path)]
    )
    results = asyncio.run(service.lookup_many(["8.8.8.8", "8.8.8.8", "172.28.10.10"]))
    assert [r.indicator for r in results] == ["8.8.8.8", "172.28.10.10"]
    assert results[1].is_malicious is True


def test_to_dict_is_serialisable_and_names_the_skipped_providers(tmp_path):
    remote = StubProvider("abuseipdb", ti.ProviderVerdict(provider="abuseipdb", is_malicious=False))
    service = ti.ThreatIntelService(
        FakeSession(), _settings(tmp_path), providers=[ti.LocalFeedProvider(_settings(tmp_path).intel_local_feed_path), remote]
    )
    payload = asyncio.run(service.lookup("172.28.10.10")).to_dict()
    assert payload["indicator"] == "172.28.10.10"
    assert payload["indicator_type"] == "ip"
    assert payload["skipped"] == ["abuseipdb"]
    assert payload["verdicts"][0]["provider"] == "local_feed"
    assert isinstance(payload["checked_at"], str)


def test_build_providers_adds_remote_only_when_a_key_exists(tmp_path):
    settings = _settings(tmp_path, intel_remote_enabled=True, abuseipdb_api_key="", otx_api_key="")
    assert [p.name for p in ti.build_providers(settings)] == ["local_feed"]
    settings = settings.model_copy(update={"abuseipdb_api_key": "k"})
    assert [p.name for p in ti.build_providers(settings)] == ["local_feed", "abuseipdb"]
