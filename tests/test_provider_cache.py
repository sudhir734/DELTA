from datetime import UTC, datetime, timedelta

import pytest

from core.models import ProviderResult, ProviderStatus
from database.cache_repository import (
    ProviderCacheRepository,
    normalize_cache_target,
)
from database.connection import Database


@pytest.fixture
def cache_repo(tmp_path):
    repo = ProviderCacheRepository(Database(tmp_path / "cache.sqlite3"))
    repo.initialize()
    return repo


def test_cache_hit_miss_and_key_normalization(cache_repo):
    now = datetime(2026, 12, 17, 10, 0, tzinfo=UTC)
    result = ProviderResult(
        provider_name="VirusTotal",
        target="Example.COM",
        target_type="domain",
        provider_status=ProviderStatus.SUCCESS,
        malicious=2,
        suspicious=1,
        harmless=50,
        undetected=3,
    )

    assert cache_repo.get("VirusTotal", "domain", "example.com", now=now) is None
    assert (
        cache_repo.set(
            "VirusTotal",
            "domain",
            "Example.COM.",
            result,
            ttl_seconds=300,
            now=now,
        )
        is True
    )

    hit = cache_repo.get(
        "virustotal",
        "domain",
        "example.com",
        now=now + timedelta(seconds=100),
    )
    assert hit is not None
    assert hit.provider_status == ProviderStatus.SUCCESS
    assert hit.malicious == 2
    assert hit.target == "example.com"
    assert cache_repo.get("OtherProvider", "domain", "example.com", now=now) is None
    assert cache_repo.get("VirusTotal", "url", "example.com", now=now) is None


def test_cache_expires_old_records_and_purges(cache_repo):
    now = datetime(2026, 12, 17, 10, 0, tzinfo=UTC)
    result = ProviderResult(
        provider_name="VirusTotal",
        target="8.8.8.8",
        target_type="ip",
        provider_status=ProviderStatus.SUCCESS,
        malicious=0,
        suspicious=0,
    )
    cache_repo.set(
        "VirusTotal", "ip", "8.8.8.8", result, ttl_seconds=60, now=now
    )

    assert (
        cache_repo.get(
            "VirusTotal", "ip", "8.8.8.8", now=now + timedelta(seconds=59)
        )
        is not None
    )
    assert (
        cache_repo.get(
            "VirusTotal", "ip", "8.8.8.8", now=now + timedelta(seconds=60)
        )
        is None
    )

    cache_repo.set(
        "VirusTotal", "ip", "1.1.1.1", result, ttl_seconds=30, now=now
    )
    purged = cache_repo.purge_expired(now=now + timedelta(seconds=31))
    assert purged == 1


@pytest.mark.parametrize(
    "status",
    [
        ProviderStatus.UNAUTHORIZED,
        ProviderStatus.FORBIDDEN,
        ProviderStatus.TIMEOUT,
        ProviderStatus.RATE_LIMITED,
        ProviderStatus.ERROR,
        ProviderStatus.NOT_CONFIGURED,
    ],
)
def test_errors_timeouts_and_auth_failures_are_never_cached(cache_repo, status):
    now = datetime(2026, 12, 17, 10, 0, tzinfo=UTC)
    result = ProviderResult(
        provider_name="VirusTotal",
        target="example.com",
        target_type="domain",
        provider_status=status,
        error_message="failed",
    )

    stored = cache_repo.set(
        "VirusTotal", "domain", "example.com", result, ttl_seconds=300, now=now
    )

    assert stored is False
    assert cache_repo.get("VirusTotal", "domain", "example.com", now=now) is None


def test_missing_provider_data_is_never_treated_as_clean(cache_repo):
    now = datetime(2026, 12, 17, 10, 0, tzinfo=UTC)
    not_found = ProviderResult(
        provider_name="VirusTotal",
        target="missing.example",
        target_type="domain",
        provider_status=ProviderStatus.NOT_FOUND,
        error_message="No report found.",
    )
    cache_repo.set(
        "VirusTotal",
        "domain",
        "missing.example",
        not_found,
        ttl_seconds=120,
        now=now,
    )

    cached = cache_repo.get("VirusTotal", "domain", "missing.example", now=now)
    assert cached is not None
    assert cached.provider_status == ProviderStatus.NOT_FOUND
    assert cached.malicious is None
    assert cached.suspicious is None


def test_normalize_cache_target_preserves_url_path_and_normalizes_host():
    assert (
        normalize_cache_target("url", "HTTPS://Example.COM/Path?A=1")
        == "https://example.com/Path?A=1"
    )
    assert normalize_cache_target("ip", " 2001:0db8::0001 ") == "2001:db8::1"
