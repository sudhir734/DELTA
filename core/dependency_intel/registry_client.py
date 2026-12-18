from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from core.dependency_intel.models import Ecosystem, PackageMetadataResult
from core.dependency_intel.parsers import normalize_package_name
from core.domain_intel.network import safe_http_get_json
from core.quota import ProviderQuotaManager
from database.connection import DatabaseError
from database.dependency_repository import DependencyRepository

logger = logging.getLogger(__name__)

ALLOWED_REGISTRY_HOSTS: frozenset[str] = frozenset(
    {
        "pypi.org",
        "registry.npmjs.org",
        "search.maven.org",
        "proxy.golang.org",
        "crates.io",
        "repo.packagist.org",
        "api.nuget.org",
    }
)

_PACKAGE_ID_RE = re.compile(r"^[@A-Za-z0-9._:/+-]{1,256}$")


def _sanitized(value: Any, max_len: int = 300) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = "".join(ch if ch.isprintable() else " " for ch in value).strip()
    return cleaned[:max_len] or None


def _parse_iso_dt(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    txt = raw.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(txt)
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    except ValueError:
        return None


def _escape_go_module(module_name: str) -> str:
    out: list[str] = []
    for ch in module_name:
        if "A" <= ch <= "Z":
            out.append("!" + ch.lower())
        else:
            out.append(ch)
    return "".join(out)


class PackageRegistryClient:
    """SSRF-safe, quota-aware, cached registry metadata client for M12."""

    def __init__(
        self,
        *,
        quota_manager: ProviderQuotaManager | None = None,
        dependency_repo: DependencyRepository | None = None,
        timeout: float = 8.0,
        max_response_bytes: int = 524288,
        max_concurrency: int = 4,
        cache_ttl_seconds: float = 21600.0,
        transport: httpx.AsyncBaseTransport | None = None,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._quota = quota_manager
        self._repo = dependency_repo
        self._timeout = timeout
        self._max_bytes = max_response_bytes
        self._sem = asyncio.Semaphore(max(1, min(max_concurrency, 10)))
        self._cache_ttl = cache_ttl_seconds
        self._transport = transport
        self._wall_clock = wall_clock

    @staticmethod
    def build_registry_endpoint(
        ecosystem: Ecosystem, package_name: str
    ) -> tuple[str, str]:
        cleaned = package_name.strip()
        if not cleaned or not _PACKAGE_ID_RE.fullmatch(cleaned) or ".." in cleaned:
            raise ValueError("Invalid package identifier for registry lookup.")

        if ecosystem == "python":
            slug = quote(normalize_package_name("python", cleaned), safe="-._")
            return f"https://pypi.org/pypi/{slug}/json", "pypi.org"
        if ecosystem == "npm":
            slug = quote(cleaned, safe="@/")
            return f"https://registry.npmjs.org/{slug}", "registry.npmjs.org"
        if ecosystem == "java":
            if ":" not in cleaned:
                raise ValueError("Java package identifier requires groupId:artifactId.")
            grp, art = cleaned.split(":", 1)
            q_val = quote(f'g:"{grp}" AND a:"{art}"', safe="")
            return (
                f"https://search.maven.org/solrsearch/select?q={q_val}&rows=1&wt=json",
                "search.maven.org",
            )
        if ecosystem == "go":
            esc = quote(_escape_go_module(cleaned), safe="/!.-_~")
            return f"https://proxy.golang.org/{esc}/@latest", "proxy.golang.org"
        if ecosystem == "rust":
            slug = quote(cleaned, safe="-_")
            return f"https://crates.io/api/v1/crates/{slug}", "crates.io"
        if ecosystem == "php":
            if "/" not in cleaned:
                raise ValueError("Packagist package identifier requires vendor/package.")
            vendor, pkg = cleaned.split("/", 1)
            return (
                f"https://repo.packagist.org/p2/{quote(vendor, safe='-_.')}/{quote(pkg, safe='-_.')}.json",
                "repo.packagist.org",
            )
        if ecosystem == "dotnet":
            slug = quote(cleaned.lower(), safe="-.")
            return (
                f"https://api.nuget.org/v3/registration5-semver1/{slug}/index.json",
                "api.nuget.org",
            )
        raise ValueError(f"Unsupported ecosystem: {ecosystem}")

    @staticmethod
    def validate_registry_url(url: str) -> None:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme.lower() != "https" or host not in ALLOWED_REGISTRY_HOSTS:
            raise ValueError("Registry URL is outside the strict official registry allowlist.")

    def _read_cache(
        self, ecosystem: Ecosystem, normalized_name: str, now: datetime
    ) -> PackageMetadataResult | None:
        if self._repo is None or self._cache_ttl <= 0:
            return None
        try:
            cached = self._repo.get_cached_registry_metadata(
                ecosystem, normalized_name, now=now
            )
        except DatabaseError:
            return None
        if not isinstance(cached, dict):
            return None
        try:
            obj = PackageMetadataResult(**cached)
            return obj.model_copy(update={"cached": True})
        except Exception:  # noqa: BLE001
            return None

    def _write_cache(
        self,
        ecosystem: Ecosystem,
        normalized_name: str,
        result: PackageMetadataResult,
        now: datetime,
    ) -> None:
        if self._repo is None or self._cache_ttl <= 0:
            return
        try:
            self._repo.set_cached_registry_metadata(
                ecosystem,
                normalized_name,
                result.model_dump(mode="json"),
                cached_at=now,
                expires_at=now + timedelta(seconds=self._cache_ttl),
            )
        except DatabaseError as exc:
            logger.warning("Registry cache write skipped (%s).", type(exc).__name__)

    async def lookup_package(
        self,
        ecosystem: Ecosystem,
        package_name: str,
    ) -> PackageMetadataResult:
        now = self._wall_clock()
        norm_name = normalize_package_name(ecosystem, package_name)
        cached = self._read_cache(ecosystem, norm_name, now)
        if cached is not None:
            return cached

        try:
            url, registry_host = self.build_registry_endpoint(ecosystem, package_name)
            self.validate_registry_url(url)
        except ValueError as exc:
            return PackageMetadataResult(
                ecosystem=ecosystem,
                package_name=package_name[:256],
                normalized_name=norm_name[:256],
                exists=None,
                source_registry=_sanitized(ecosystem, 64) or ecosystem,
                status="INVALID_REQUEST",
                error_message=_sanitized(str(exc), 300),
                retrieved_at=now,
            )

        provider_key = f"registry_{registry_host}"
        if self._quota is not None:
            acq = await self._quota.acquire(
                provider_key, correlation_id=f"reg:{ecosystem}:{norm_name[:60]}"
            )
            if not acq.allowed:
                return PackageMetadataResult(
                    ecosystem=ecosystem,
                    package_name=package_name[:256],
                    normalized_name=norm_name[:256],
                    exists=None,
                    source_registry=registry_host,
                    status="RATE_LIMITED",
                    error_message=acq.reason or "Registry quota exhausted.",
                    retrieved_at=now,
                )

        headers = {
            "Accept": "application/json",
            "User-Agent": "DELTA-Dependency-Intel/1.0",
        }
        async with self._sem:
            res = await safe_http_get_json(
                url,
                headers=headers,
                timeout=self._timeout,
                max_bytes=self._max_bytes,
                transport=self._transport,
            )

        if self._quota is not None and res.status_code is not None:
            await self._quota.record_upstream_response(
                provider_key,
                status_code=res.status_code,
                headers=res.rate_limit_headers,
                correlation_id=f"reg:{ecosystem}:{norm_name[:60]}",
            )

        if res.blocked_ssrf:
            return PackageMetadataResult(
                ecosystem=ecosystem,
                package_name=package_name[:256],
                normalized_name=norm_name[:256],
                exists=None,
                source_registry=registry_host,
                status="BLOCKED_SSRF",
                error_message="Registry request blocked by SSRF security controls.",
                retrieved_at=now,
            )
        if res.status_code == 404:
            not_found = PackageMetadataResult(
                ecosystem=ecosystem,
                package_name=package_name[:256],
                normalized_name=norm_name[:256],
                exists=False,
                anomalies=["Package not found in official public registry (possible private/internal package or removal)."],
                source_registry=registry_host,
                status="NOT_FOUND",
                error_message="Package returned HTTP 404 from registry.",
                retrieved_at=now,
            )
            self._write_cache(ecosystem, norm_name, not_found, now)
            return not_found
        if res.rate_limited or res.status_code == 429:
            return PackageMetadataResult(
                ecosystem=ecosystem,
                package_name=package_name[:256],
                normalized_name=norm_name[:256],
                exists=None,
                source_registry=registry_host,
                status="RATE_LIMITED",
                error_message="Registry rate limit reached.",
                retrieved_at=now,
            )
        if res.timed_out:
            return PackageMetadataResult(
                ecosystem=ecosystem,
                package_name=package_name[:256],
                normalized_name=norm_name[:256],
                exists=None,
                source_registry=registry_host,
                status="TIMEOUT",
                error_message="Registry lookup timed out.",
                retrieved_at=now,
            )
        if not res.ok or not isinstance(res.payload, dict):
            return PackageMetadataResult(
                ecosystem=ecosystem,
                package_name=package_name[:256],
                normalized_name=norm_name[:256],
                exists=None,
                source_registry=registry_host,
                status="ERROR",
                error_message=_sanitized(res.error_message, 300) or "Registry response invalid or unavailable.",
                retrieved_at=now,
            )

        parsed = self._parse_registry_payload(
            ecosystem=ecosystem,
            package_name=package_name,
            norm_name=norm_name,
            registry_host=registry_host,
            payload=res.payload,
            now=now,
        )
        self._write_cache(ecosystem, norm_name, parsed, now)
        return parsed

    @classmethod
    def _parse_registry_payload(
        cls,
        *,
        ecosystem: Ecosystem,
        package_name: str,
        norm_name: str,
        registry_host: str,
        payload: dict[str, Any],
        now: datetime,
    ) -> PackageMetadataResult:
        latest_version: str | None = None
        versions_count: int | None = None
        latest_pub: datetime | None = None
        deprecated = False
        deprecation_reason: str | None = None
        repo_url: str | None = None
        homepage_url: str | None = None
        maintainers: list[str] = []
        integrity_summary: str | None = None
        anomalies: list[str] = []

        if ecosystem == "python":
            info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
            latest_version = _sanitized(info.get("version"), 128)
            homepage_url = _sanitized(info.get("home_page"), 512)
            proj_urls = info.get("project_urls") if isinstance(info.get("project_urls"), dict) else {}
            for k in ("Source", "Repository", "GitHub", "Homepage", "Code"):
                cand = _sanitized(proj_urls.get(k), 512)
                if cand and cand.startswith(("https://", "http://")):
                    repo_url = repo_url or cand
            if not repo_url and homepage_url and homepage_url.startswith(("https://", "http://")):
                repo_url = homepage_url
            auth = _sanitized(info.get("author") or info.get("maintainer"), 128)
            if auth:
                maintainers.append(auth)
            if info.get("yanked"):
                deprecated = True
                deprecation_reason = _sanitized(info.get("yanked_reason"), 300) or "Latest release marked yanked."
            releases = payload.get("releases")
            if isinstance(releases, dict):
                versions_count = len(releases)
                if latest_version and isinstance(releases.get(latest_version), list) and releases[latest_version]:
                    f0 = releases[latest_version][0]
                    if isinstance(f0, dict):
                        latest_pub = _parse_iso_dt(f0.get("upload_time_iso_8601") or f0.get("upload_time"))
                        dig = f0.get("digests")
                        if isinstance(dig, dict) and isinstance(dig.get("sha256"), str):
                            integrity_summary = f"sha256:{dig['sha256'][:64]}"

        elif ecosystem == "npm":
            dist_tags = payload.get("dist-tags") if isinstance(payload.get("dist-tags"), dict) else {}
            latest_version = _sanitized(dist_tags.get("latest"), 128)
            versions = payload.get("versions") if isinstance(payload.get("versions"), dict) else {}
            if versions:
                versions_count = len(versions)
            ver_obj = versions.get(latest_version) if latest_version and isinstance(versions.get(latest_version), dict) else {}
            if isinstance(ver_obj, dict):
                dep_txt = ver_obj.get("deprecated")
                if isinstance(dep_txt, str) and dep_txt.strip():
                    deprecated = True
                    deprecation_reason = _sanitized(dep_txt, 300)
                dist = ver_obj.get("dist")
                if isinstance(dist, dict):
                    integrity_summary = _sanitized(dist.get("integrity") or dist.get("shasum"), 256)
            repo = payload.get("repository")
            if isinstance(repo, dict):
                repo_url = _sanitized(repo.get("url"), 512)
            elif isinstance(repo, str):
                repo_url = _sanitized(repo, 512)
            homepage_url = _sanitized(payload.get("homepage"), 512)
            for m in payload.get("maintainers") or []:
                if isinstance(m, dict) and _sanitized(m.get("name"), 100):
                    maintainers.append(_sanitized(m.get("name"), 100) or "")
            time_map = payload.get("time")
            if isinstance(time_map, dict) and latest_version:
                latest_pub = _parse_iso_dt(time_map.get(latest_version))

        elif ecosystem == "go":
            latest_version = _sanitized(payload.get("Version"), 128)
            latest_pub = _parse_iso_dt(payload.get("Time"))
            if "://" not in package_name and "/" in package_name:
                repo_url = f"https://{package_name[:300]}"

        elif ecosystem == "rust":
            crate = payload.get("crate") if isinstance(payload.get("crate"), dict) else {}
            latest_version = _sanitized(crate.get("max_stable_version") or crate.get("max_version"), 128)
            repo_url = _sanitized(crate.get("repository"), 512)
            homepage_url = _sanitized(crate.get("homepage"), 512)
            latest_pub = _parse_iso_dt(crate.get("updated_at"))
            versions_list = payload.get("versions")
            if isinstance(versions_list, list):
                versions_count = len(versions_list)
                if versions_list and isinstance(versions_list[0], dict):
                    if versions_list[0].get("yanked"):
                        deprecated = True
                        deprecation_reason = "Latest crate version is yanked."
                    ck = _sanitized(versions_list[0].get("checksum"), 128)
                    if ck:
                        integrity_summary = f"sha256:{ck}"

        elif ecosystem == "java":
            resp = payload.get("response") if isinstance(payload.get("response"), dict) else {}
            docs = resp.get("docs") if isinstance(resp.get("docs"), list) else []
            if docs and isinstance(docs[0], dict):
                latest_version = _sanitized(docs[0].get("latestVersion") or docs[0].get("v"), 128)
                v_cnt = docs[0].get("versionCount")
                if isinstance(v_cnt, int) and v_cnt >= 0:
                    versions_count = v_cnt

        elif ecosystem == "php":
            packages = payload.get("packages") if isinstance(payload.get("packages"), dict) else {}
            entries = packages.get(package_name) or packages.get(norm_name) or []
            if isinstance(entries, list) and entries:
                versions_count = len(entries)
                first = entries[0] if isinstance(entries[0], dict) else {}
                latest_version = _sanitized(first.get("version"), 128)
                latest_pub = _parse_iso_dt(first.get("time"))
                src = first.get("source") if isinstance(first.get("source"), dict) else {}
                repo_url = _sanitized(src.get("url"), 512)
                if first.get("abandoned"):
                    deprecated = True
                    deprecation_reason = "Package is marked abandoned on Packagist."

        elif ecosystem == "dotnet":
            items = payload.get("items") if isinstance(payload.get("items"), list) else []
            if items and isinstance(items[-1], dict):
                latest_version = _sanitized(items[-1].get("upper"), 128)
                versions_count = len(items)

        if deprecated:
            anomalies.append(deprecation_reason or "Package flagged deprecated/yanked by registry.")
        if not repo_url and not homepage_url and ecosystem in {"python", "npm", "rust", "php"}:
            anomalies.append("No source repository or homepage metadata listed in registry.")

        return PackageMetadataResult(
            ecosystem=ecosystem,
            package_name=package_name[:256],
            normalized_name=norm_name[:256],
            exists=True,
            latest_version=latest_version,
            published_versions_count=versions_count,
            latest_published_at=latest_pub,
            deprecated=deprecated,
            deprecation_reason=deprecation_reason,
            repository_url=repo_url,
            homepage_url=homepage_url,
            maintainers=maintainers[:10],
            integrity_summary=integrity_summary,
            anomalies=anomalies,
            source_registry=registry_host,
            status="SUCCESS",
            cached=False,
            retrieved_at=now,
        )
