from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from core.monitoring.models import (
    AlertSeverity,
    MonitoringModule,
    MonitoringProfile,
    ProfileTier,
    SensitivityLevel,
)

BUILTIN_BASIC_ID = "builtin:basic"
BUILTIN_STANDARD_ID = "builtin:standard"
BUILTIN_ADVANCED_ID = "builtin:advanced"

ALL_MONITORING_MODULES: tuple[MonitoringModule, ...] = (
    "m8_domain_ip",
    "m9_discovery",
    "m10_vulnerabilities",
    "m11_repo",
    "m12_dependencies",
    "m12_secrets",
    "m13_correlation",
)


def default_builtin_profiles(*, now: datetime | None = None) -> list[MonitoringProfile]:
    """Return built-in Basic (24h), Standard (12h), and Advanced (6h) monitoring profiles."""
    ts = (now or datetime.now(UTC)).astimezone(UTC)
    return [
        MonitoringProfile(
            profile_id=BUILTIN_BASIC_ID,
            tenant_scope="global",
            name="Basic",
            tier="BASIC",
            modules=["m8_domain_ip"],
            interval_hours=24,
            max_duration_seconds=180,
            max_provider_requests=10,
            sensitivity="medium",
            alert_threshold="MEDIUM",
            max_retries=2,
            is_builtin=True,
            created_at=ts,
            updated_at=ts,
        ),
        MonitoringProfile(
            profile_id=BUILTIN_STANDARD_ID,
            tenant_scope="global",
            name="Standard",
            tier="STANDARD",
            modules=["m8_domain_ip", "m9_discovery", "m10_vulnerabilities", "m11_repo"],
            interval_hours=12,
            max_duration_seconds=300,
            max_provider_requests=20,
            sensitivity="medium",
            alert_threshold="LOW",
            max_retries=3,
            is_builtin=True,
            created_at=ts,
            updated_at=ts,
        ),
        MonitoringProfile(
            profile_id=BUILTIN_ADVANCED_ID,
            tenant_scope="global",
            name="Advanced",
            tier="ADVANCED",
            modules=list(ALL_MONITORING_MODULES),
            interval_hours=6,
            max_duration_seconds=300,
            max_provider_requests=25,
            sensitivity="high",
            alert_threshold="LOW",
            max_retries=3,
            is_builtin=True,
            created_at=ts,
            updated_at=ts,
        ),
    ]


def resolve_profile_id_alias(raw_profile: str) -> str:
    lowered = raw_profile.strip().lower()
    if lowered in {"basic", BUILTIN_BASIC_ID}:
        return BUILTIN_BASIC_ID
    if lowered in {"standard", BUILTIN_STANDARD_ID}:
        return BUILTIN_STANDARD_ID
    if lowered in {"advanced", BUILTIN_ADVANCED_ID}:
        return BUILTIN_ADVANCED_ID
    return raw_profile.strip()


def build_custom_profile(
    *,
    tenant_scope: str,
    name: str,
    modules: list[MonitoringModule],
    interval_hours: int,
    max_duration_seconds: int,
    max_provider_requests: int,
    sensitivity: SensitivityLevel,
    alert_threshold: AlertSeverity,
    max_retries: int,
    hard_max_execution_seconds: int = 300,
    hard_max_provider_requests: int = 25,
    hard_max_retries: int = 3,
    tier: ProfileTier = "CUSTOM",
    now: datetime | None = None,
) -> MonitoringProfile:
    """Create a validated custom monitoring profile clamped within platform safety bounds."""
    if not modules:
        raise ValueError("Monitoring profile must enable at least one module.")
    dedup_modules: list[MonitoringModule] = []
    for mod in modules:
        if mod not in dedup_modules:
            dedup_modules.append(mod)

    ts = (now or datetime.now(UTC)).astimezone(UTC)
    safe_interval = max(1, min(interval_hours, 720))
    safe_duration = max(10, min(max_duration_seconds, max(10, hard_max_execution_seconds)))
    safe_requests = max(1, min(max_provider_requests, max(1, hard_max_provider_requests)))
    safe_retries = max(0, min(max_retries, max(0, hard_max_retries)))
    return MonitoringProfile(
        profile_id=f"custom:{uuid4().hex[:16]}",
        tenant_scope=tenant_scope,
        name=name.strip()[:128],
        tier=tier,
        modules=dedup_modules,
        interval_hours=safe_interval,
        max_duration_seconds=safe_duration,
        max_provider_requests=safe_requests,
        sensitivity=sensitivity,
        alert_threshold=alert_threshold,
        max_retries=safe_retries,
        is_builtin=False,
        created_at=ts,
        updated_at=ts,
    )
