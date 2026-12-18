import asyncio
import gzip
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from bot.config import Settings
from bot.discovery import discover_command
from core.discovery.js_extractor import extract_js_endpoints
from core.discovery.service import DiscoveryService
from core.discovery.subdomain_collector import (
    PassiveSubdomainCollector,
    is_subdomain_of,
    normalize_discovered_hostname,
    normalize_root_domain,
    parse_crt_sh_records,
)
from core.discovery.url_collector import (
    HiddenUrlCollector,
    parse_robots_txt,
    parse_sitemap_xml,
)
from core.domain_intel.dns_client import DnsIntelligenceClient
from core.domain_intel.network import SsrfBlockedError, safe_http_get_text
from core.rate_limiter import SlidingWindowRateLimiter
from core.runtime import build_runtime
from database.connection import Database
from database.discovery_repository import DiscoveryRepository


def _mock_discovery_transport(
    request: httpx.Request,
    *,
    ct_status: int = 200,
    pdns_status: int = 200,
    page_counter: list[int] | None = None,
) -> httpx.Response:
    url = str(request.url)
    host = request.url.host
    path = request.url.path

    # Certificate Transparency (crt.sh)
    if host == "crt.sh":
        if ct_status != 200:
            return httpx.Response(ct_status, request=request)
        return httpx.Response(
            200,
            json=[
                {
                    "name_value": "*.api.example.com\nadmin.example.com\nevil.otherdomain.com",
                    "common_name": "Example.COM",
                    "entry_timestamp": "2026-12-01T10:00:00Z",
                },
                {
                    "name_value": "portal.example.com",
                    "common_name": "portal.example.com",
                    "entry_timestamp": "2026-12-10T12:00:00Z",
                },
            ],
            request=request,
        )

    # Passive DNS configured endpoint
    if host == "pdns.example.test":
        if pdns_status != 200:
            return httpx.Response(pdns_status, request=request)
        return httpx.Response(
            200,
            json={
                "subdomains": [
                    {
                        "hostname": "api.example.com",
                        "first_seen": "2025-01-01T00:00:00Z",
                        "last_seen": "2026-12-15T00:00:00Z",
                    },
                    {"hostname": "dev.example.com"},
                    {"hostname": "127.0.0.1"},
                ]
            },
            request=request,
        )

    # DoH JSON DNS resolution
    if "dns-query" in url:
        rtype = request.url.params.get("type", "A")
        name = request.url.params.get("name", "example.com")
        answers = {
            "A": [{"name": name, "type": 1, "TTL": 300, "data": "93.184.216.34"}],
            "AAAA": [
                {
                    "name": name,
                    "type": 28,
                    "TTL": 300,
                    "data": "2606:2800:220:1:248:1893:25c8:1946",
                }
            ],
            "MX": [{"name": name, "type": 15, "TTL": 600, "data": "10 mail.example.com."}],
            "NS": [{"name": name, "type": 2, "TTL": 3600, "data": "ns1.example.com."}],
            "TXT": [{"name": name, "type": 16, "TTL": 300, "data": '"v=spf1 -all"'}],
            "CNAME": [],
            "SOA": [],
            "PTR": [],
        }
        return httpx.Response(
            200,
            json={"Status": 0, "Answer": answers.get(rtype, [])},
            request=request,
        )

    # Robots / Sitemap / HTML / JS for authorized in-scope domains
    if host in {"example.com", "api.example.com"}:
        if path == "/robots.txt":
            return httpx.Response(
                200,
                text=(
                    "User-agent: *\n"
                    "Disallow: /private-backup/\n"
                    "Disallow: /admin-console\n"
                    "Allow: /\n"
                    "Sitemap: https://example.com/sitemap-index.xml\n"
                ),
                request=request,
            )
        if path == "/sitemap-index.xml":
            return httpx.Response(
                200,
                text=(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    "<sitemap><loc>https://example.com/sitemap-pages.xml</loc></sitemap>"
                    "<sitemap><loc>https://external.attacker.invalid/sm.xml</loc></sitemap>"
                    "</sitemapindex>"
                ),
                request=request,
            )
        if path == "/sitemap-pages.xml":
            return httpx.Response(
                200,
                text=(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    "<url><loc>https://example.com/docs/swagger</loc></url>"
                    "<url><loc>https://example.com/archive.zip</loc></url>"
                    "</urlset>"
                ),
                request=request,
            )
        if path == "/":
            if page_counter is not None:
                page_counter[0] += 1
            return httpx.Response(
                200,
                text=(
                    "<html><body>"
                    '<a href="/about?ref=home&tab=overview">About</a>'
                    '<a href="/private-backup/">Blocked Disallow Path</a>'
                    '<a href="https://external-site.invalid/out">External</a>'
                    '<a href="https://example.com/bundle.zip">Binary Archive</a>'
                    '<script src="/static/app.js"></script>'
                    '<form action="/auth/login" method="post"></form>'
                    "</body></html>"
                ),
                headers={"content-type": "text/html; charset=utf-8"},
                request=request,
            )
        if path == "/docs/swagger":
            if page_counter is not None:
                page_counter[0] += 1
            return httpx.Response(
                200,
                text="<html><body>Swagger Docs</body></html>",
                headers={"content-type": "text/html"},
                request=request,
            )
        if path == "/about":
            if page_counter is not None:
                page_counter[0] += 1
            return httpx.Response(
                200,
                text="<html><body>About Page</body></html>",
                headers={"content-type": "text/html"},
                request=request,
            )
        if path == "/private-backup/":
            raise AssertionError("Disallow rule in robots.txt must never be crawled!")
        if path == "/static/app.js":
            return httpx.Response(
                200,
                text=(
                    'const API = "/api/v1/scans";\n'
                    'fetch("/v2/reports/summary?period=weekly");\n'
                    'const gql = "/graphql";\n'
                    'const ws = "wss://ws.example.com/live";\n'
                    'const ext = "https://cdn.outside.invalid/lib";\n'
                    "const cfg = import.meta.env.VITE_API_ENDPOINT;\n"
                ),
                headers={"content-type": "application/javascript"},
                request=request,
            )

    return httpx.Response(404, request=request)


def test_subdomain_normalization_root_scope_validation_and_crtsh_parsing():
    assert normalize_root_domain("https://Example.COM/login?next=/") == "example.com"
    with pytest.raises(ValueError):
        normalize_root_domain("8.8.8.8")
    with pytest.raises(SsrfBlockedError):
        normalize_root_domain("127.0.0.1")
    with pytest.raises(SsrfBlockedError):
        normalize_root_domain("internal.localhost")

    assert normalize_discovered_hostname("*.API.Example.COM.") == "api.example.com"
    assert normalize_discovered_hostname("notexample.com") == "notexample.com"
    assert is_subdomain_of("sub.example.com", "example.com") is True
    assert is_subdomain_of("notexample.com", "example.com") is False

    parsed = parse_crt_sh_records(
        [
            {
                "name_value": "*.api.example.com\nevil.notexample.com",
                "common_name": "api.example.com",
                "entry_timestamp": "2026-12-01T10:00:00Z",
            },
            {
                "name_value": "api.example.com",
                "entry_timestamp": "2026-12-10T10:00:00Z",
            },
        ],
        "example.com",
    )
    assert list(parsed.keys()) == ["api.example.com"]
    assert parsed["api.example.com"]["first_seen"] == datetime(
        2026, 12, 1, 10, 0, tzinfo=UTC
    )
    assert parsed["api.example.com"]["last_seen"] == datetime(
        2026, 12, 10, 10, 0, tzinfo=UTC
    )


def test_subdomain_collector_deduplicates_resolves_caches_and_handles_provider_failure(tmp_path):
    clock = [datetime(2026, 12, 17, 12, 0, tzinfo=UTC)]
    ct_calls = 0

    def counting_transport(request: httpx.Request) -> httpx.Response:
        nonlocal ct_calls
        if request.url.host == "crt.sh":
            ct_calls += 1
        return _mock_discovery_transport(request)

    db = Database(tmp_path / "sub_cache.sqlite3")
    repo = DiscoveryRepository(db)
    repo.initialize()

    collector = PassiveSubdomainCollector(
        dns_client=DnsIntelligenceClient(
            transport=httpx.MockTransport(counting_transport)
        ),
        passive_dns_url="https://pdns.example.test/v1/domains",
        passive_dns_api_key="pdns-secret",
        discovery_repo=repo,
        cache_ttl_seconds=300.0,
        transport=httpx.MockTransport(counting_transport),
        wall_clock=lambda: clock[0],
    )

    subs, _statuses, cache_flags = asyncio.run(collector.collect("example.com"))
    by_host = {s.hostname: s for s in subs}
    assert "api.example.com" in by_host
    assert set(by_host["api.example.com"].sources) == {"crt.sh", "passive_dns"}
    assert by_host["api.example.com"].confidence == "HIGH"
    assert by_host["api.example.com"].resolved_ipv4 == ["93.184.216.34"]
    assert by_host["api.example.com"].resolved_ipv6 == [
        "2606:2800:220:1:248:1893:25c8:1946"
    ]
    assert "otherdomain.com" not in by_host
    assert cache_flags["crt.sh"] is False
    assert ct_calls == 1

    # Second run inside TTL uses discovery_cache
    _, _, cache_flags_2 = asyncio.run(collector.collect("example.com"))
    assert cache_flags_2["crt.sh"] is True
    assert cache_flags_2["passive_dns"] is True
    assert ct_calls == 1

    # Advance past TTL -> re-queries and handles CT failure gracefully alongside passive DNS
    clock[0] += timedelta(seconds=310)
    failing_ct_collector = PassiveSubdomainCollector(
        dns_client=DnsIntelligenceClient(
            transport=httpx.MockTransport(
                lambda r: _mock_discovery_transport(r, ct_status=503)
            )
        ),
        passive_dns_url="https://pdns.example.test/v1/domains",
        discovery_repo=repo,
        cache_ttl_seconds=0.0,
        transport=httpx.MockTransport(
            lambda r: _mock_discovery_transport(r, ct_status=503)
        ),
    )
    subs_partial, statuses_partial, _ = asyncio.run(
        failing_ct_collector.collect("example.com")
    )
    assert any(s.hostname == "dev.example.com" for s in subs_partial)
    ct_st = next(
        s for s in statuses_partial if s.provider_name == "CertificateTransparency"
    )
    assert ct_st.status == "UNAVAILABLE"


def test_robots_sitemap_xxe_html_js_and_anti_download_protections():
    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    allowed = {"example.com"}

    policy, disallowed = parse_robots_txt(
        "User-agent: *\nDisallow: /secret/\nSitemap: https://example.com/sitemap.xml\n",
        base_url="https://example.com",
        allowed_hosts=allowed,
    )
    assert policy.is_allowed("/") is True
    assert policy.is_allowed("/secret/file") is False
    assert disallowed == [("https://example.com/secret/", "/secret/")]

    with pytest.raises(ValueError, match="DOCTYPE"):
        parse_sitemap_xml(
            '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><urlset/>',
            base_url="https://example.com/sitemap.xml",
            allowed_hosts=allowed,
        )

    # JS extractor captures API, WS, and env keys statically without executing JS
    api_eps, js_eps = extract_js_endpoints(
        'fetch("/api/v2/users?filter=active"); const ws = "wss://ws.example.com/s"; const VITE_API_URL = "";',
        js_url="https://example.com/static/app.js",
        js_hostname="example.com",
        root_domain="example.com",
        discovered_at=now,
    )
    assert any(a.value == "https://example.com/api/v2/users" and a.query_params == ["filter"] for a in api_eps)
    assert any(j.value == "wss://ws.example.com/s" for j in js_eps)
    assert any(j.value == "config:VITE_API_URL" for j in js_eps)

    # Response size limit and binary archive blocking
    def oversized_or_zip(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/huge":
            return httpx.Response(200, text="x" * 2000, request=request)
        if request.url.path == "/bin":
            return httpx.Response(
                200,
                content=b"PK\x03\x04...",
                headers={"content-type": "application/zip"},
                request=request,
            )
        return httpx.Response(404, request=request)

    huge_res = asyncio.run(
        safe_http_get_text(
            "https://example.com/huge",
            timeout=2.0,
            max_bytes=500,
            transport=httpx.MockTransport(oversized_or_zip),
        )
    )
    assert huge_res.ok is False
    assert "size limit" in (huge_res.error_message or "").lower()

    zip_url_blocked = asyncio.run(
        safe_http_get_text(
            "https://example.com/download/backup.zip",
            timeout=2.0,
            transport=httpx.MockTransport(oversized_or_zip),
        )
    )
    assert zip_url_blocked.ok is False
    assert zip_url_blocked.blocked_download is True

    zip_mime_blocked = asyncio.run(
        safe_http_get_text(
            "https://example.com/bin",
            timeout=2.0,
            transport=httpx.MockTransport(oversized_or_zip),
        )
    )
    assert zip_mime_blocked.ok is False
    assert zip_mime_blocked.blocked_download is True

    # Full collector enforces robots Disallow, rejects external links, and limits page crawl
    page_counter = [0]
    collector = HiddenUrlCollector(
        max_pages=2,
        max_depth=1,
        max_js_files=5,
        crawl_delay_seconds=0.0,
        transport=httpx.MockTransport(
            lambda r: _mock_discovery_transport(r, page_counter=page_counter)
        ),
        wall_clock=lambda: now,
    )
    assets, _statuses, stats = asyncio.run(
        collector.collect("example.com", ip_by_host={"example.com": "93.184.216.34"})
    )
    values = {a.value for a in assets}
    assert "https://example.com/private-backup/" in values  # recorded from robots.txt, not crawled
    assert "https://example.com/docs/swagger" in values
    assert "https://example.com/api/v1/scans" in values
    assert "https://external-site.invalid/out" not in values
    assert stats["external_links_ignored"] >= 1
    assert page_counter[0] <= 2


def test_discovery_rest_api_persistence_ownership_and_rate_limit(tmp_path):
    def transport_fn(request: httpx.Request) -> httpx.Response:
        return _mock_discovery_transport(request)

    settings = Settings(
        telegram_bot_token=None,
        max_requests_per_minute=2,
        virustotal_api_key=None,
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "m9_api.sqlite3",
        n8n_webhook_url=None,
        n8n_webhook_secret=None,
        delta_api_keys=("alpha-m9-key", "beta-m9-key"),
        discovery_passive_dns_url="https://pdns.example.test/v1/domains",
        discovery_cache_ttl=600.0,
        discovery_crawl_delay_seconds=0.0,
    )
    runtime = build_runtime(
        settings,
        discovery_transport=httpx.MockTransport(transport_fn),
    )
    app = create_app(settings, runtime=runtime)
    client = TestClient(app)

    # Unauthenticated rejected
    assert (
        client.post("/discovery/scan", json={"target": "example.com"}).status_code
        == 401
    )

    # SSRF rejected with 400
    ssrf = client.post(
        "/discovery/scan",
        json={"target": "http://169.254.169.254/latest/meta-data/"},
        headers={"X-API-Key": "alpha-m9-key"},
    )
    assert ssrf.status_code == 400

    # Valid scan runs, persists, and returns populated assets
    res = client.post(
        "/discovery/scan",
        json={"target": "example.com", "include_crawl": True},
        headers={"X-API-Key": "alpha-m9-key"},
    )
    assert res.status_code == 200
    body = res.json()
    did = body["discovery_id"]
    assert body["root_domain"] == "example.com"
    assert body["discovery_status"] == "completed"
    assert body["subdomain_count"] >= 3
    assert body["url_count"] >= 2
    assert body["endpoint_count"] >= 2

    # Endpoints for status, subdomains, urls, endpoints, list, and full report
    assert client.get("/discovery/scans", headers={"X-API-Key": "alpha-m9-key"}).json()["total"] == 1
    assert client.get(f"/discovery/{did}/status", headers={"X-API-Key": "alpha-m9-key"}).status_code == 200
    subs_res = client.get(
        f"/discovery/{did}/subdomains?search=api",
        headers={"X-API-Key": "alpha-m9-key"},
    )
    assert subs_res.status_code == 200
    assert any(s["hostname"] == "api.example.com" for s in subs_res.json()["items"])

    urls_res = client.get(
        f"/discovery/{did}/urls",
        headers={"X-API-Key": "alpha-m9-key"},
    )
    assert urls_res.status_code == 200
    assert urls_res.json()["total"] >= 2

    eps_res = client.get(
        f"/discovery/{did}/endpoints?asset_type=api_endpoint",
        headers={"X-API-Key": "alpha-m9-key"},
    )
    assert eps_res.status_code == 200
    assert eps_res.json()["total"] >= 1

    # Strict ownership isolation between API keys
    assert (
        client.get(
            f"/discovery/{did}", headers={"X-API-Key": "beta-m9-key"}
        ).status_code
        == 404
    )

    # Rate limit triggers after configured threshold
    client.post(
        "/discovery/scan",
        json={"target": "example.com"},
        headers={"X-API-Key": "alpha-m9-key"},
    )
    limited = client.post(
        "/discovery/scan",
        json={"target": "example.com"},
        headers={"X-API-Key": "alpha-m9-key"},
    )
    assert limited.status_code == 429


def test_telegram_discover_command_rate_limit_and_history_lookup(tmp_path):
    n8n_requests = []

    def n8n_handler(request: httpx.Request) -> httpx.Response:
        n8n_requests.append(request)
        return httpx.Response(202, json={"accepted": True}, request=request)

    settings = Settings(
        telegram_bot_token="123:tg-token",
        max_requests_per_minute=1,
        virustotal_api_key=None,
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "m9_tg.sqlite3",
        n8n_webhook_url="https://n8n.example.test/webhook/delta/scan-event",
        n8n_webhook_secret="m9-secret",
        discovery_crawl_delay_seconds=0.0,
    )
    runtime = build_runtime(
        settings,
        n8n_transport=httpx.MockTransport(n8n_handler),
        discovery_transport=httpx.MockTransport(_mock_discovery_transport),
    )

    progress = SimpleNamespace(edit_text=AsyncMock())
    message = SimpleNamespace(reply_text=AsyncMock(return_value=progress))
    update = SimpleNamespace(
        effective_message=message,
        effective_user=SimpleNamespace(id=555),
    )
    context = SimpleNamespace(
        args=["example.com"],
        application=SimpleNamespace(
            bot_data={
                "discovery_service": runtime.discovery_service,
                "discovery_repository": runtime.discovery_repository,
                "user_rate_limiter": SlidingWindowRateLimiter(1, 60.0),
            }
        ),
    )

    asyncio.run(discover_command(update, context))
    output = progress.edit_text.await_args.args[0]
    assert "DELTA — SUBDOMAIN & URL DISCOVERY REPORT" in output
    assert "Subdomains:" in output
    assert "API/JS Endpoints:" in output

    # n8n webhook dispatched with x-delta-secret
    assert len(n8n_requests) == 1
    assert n8n_requests[0].url.path.endswith("/delta/discovery-event")
    assert n8n_requests[0].headers["x-delta-secret"] == "m9-secret"

    # Second call within minute hits rate limit
    asyncio.run(discover_command(update, context))
    assert any(
        "Rate limit exceeded" in call.args[0]
        for call in message.reply_text.await_args_list
    )


def test_discovery_service_partial_failure_isolation(tmp_path):
    async def bad_ct(request: httpx.Request) -> httpx.Response:
        raise RuntimeError("ct_api_key=secret-value")

    class FailingCtCollector(PassiveSubdomainCollector):
        async def collect(self, root_domain: str, *, seed_hostnames=None):
            subs, statuses, flags = await super().collect(
                root_domain, seed_hostnames=seed_hostnames
            )
            return subs, statuses, flags

    db = Database(tmp_path / "partial_m9.sqlite3")
    repo = DiscoveryRepository(db)
    repo.initialize()

    collector = FailingCtCollector(
        dns_client=DnsIntelligenceClient(
            transport=httpx.MockTransport(_mock_discovery_transport)
        ),
        transport=httpx.MockTransport(
            lambda req: _mock_discovery_transport(req, ct_status=503)
        ),
    )
    url_collector = HiddenUrlCollector(
        crawl_delay_seconds=0.0,
        transport=httpx.MockTransport(_mock_discovery_transport),
    )
    service = DiscoveryService(
        subdomain_collector=collector,
        url_collector=url_collector,
        discovery_repository=repo,
    )
    report = asyncio.run(
        service.discover("example.com", api_identity="api_partial_m9")
    )
    assert report.discovery_status == "partial"
    assert report.url_count >= 2
    assert report.endpoint_count >= 2
    _ = bad_ct

    # Verify purge_expired_cache removes stale discovery_cache rows safely
    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    repo.set_cached(
        "crt.sh",
        "example.com",
        "example.com",
        {"items": {}},
        ttl_seconds=10.0,
        now=now,
    )
    assert repo.purge_expired_cache(now=now + timedelta(seconds=20)) == 1


def test_m9_n8n_workflow_json_is_valid_inactive_and_has_placeholders():
    workflow_path = (
        Path(__file__).resolve().parents[1]
        / "n8n"
        / "workflows"
        / "DELTA_MASTER_WORKFLOW.json"
    )
    workflow = json.loads(workflow_path.read_text(encoding="utf-8"))

    assert (
        workflow["name"]
        == "DELTA — Master Security, Intelligence, Monitoring & Telegram Platform"
    )
    assert workflow["active"] is False
    nodes = {node["name"]: node for node in workflow["nodes"]}
    assert {
        "Webhook Trigger (M9 Discovery)",
        "Validate & Normalize Inbound Event",
        "Is Inbound Event Valid?",
        "Reject Invalid Event Webhook",
        "Evaluate Central Alert Policy",
        "Notify DELTA Admin",
        "Respond Event Accepted",
    } <= set(nodes)
    assert (
        nodes["Webhook Trigger (M9 Discovery)"]["parameters"]["path"] == "delta/discovery-event"
    )
    assert (
        nodes["Webhook Trigger (M9 Discovery)"]["credentials"]["httpHeaderAuth"]["id"]
        == "REPLACE_AFTER_IMPORT"
    )
    assert (
        nodes["Notify DELTA Admin"]["credentials"]["telegramApi"]["id"]
        == "REPLACE_AFTER_IMPORT"
    )
    assert (
        "REPLACE_WITH_ADMIN_TELEGRAM_CHAT_ID"
        in nodes["Notify DELTA Admin"]["parameters"]["chatId"]
    )
    for source, mapping in workflow["connections"].items():
        assert source in nodes
        for branch in mapping["main"]:
            for link in branch:
                assert link["node"] in nodes


def test_m9_ssrf_lookalikes_configurable_urls_and_rebinding(monkeypatch):
    # Lookalike and IDN homograph scope isolation
    assert is_subdomain_of("example.com.attacker.com", "example.com") is False
    assert is_subdomain_of("attacker-example.com", "example.com") is False
    assert is_subdomain_of("sub.xn--r8jz45g.xn--zckzah", "例え.テスト") is False
    assert is_subdomain_of("sub.xn--r8jz45g.xn--zckzah", "xn--r8jz45g.xn--zckzah") is True

    # Configurable CT and passive DNS URLs pointing to restricted endpoints are blocked
    collector = PassiveSubdomainCollector(
        dns_client=DnsIntelligenceClient(
            transport=httpx.MockTransport(
                lambda r: httpx.Response(200, json={"Status": 0, "Answer": []}, request=r)
            )
        ),
        ct_url="http://127.0.0.1:8080",
        passive_dns_url="https://169.254.169.254/latest/meta-data",
    )
    subs, statuses, _flags = asyncio.run(collector.collect("example.com"))
    status_by_name = {s.provider_name: s.status for s in statuses}
    assert status_by_name["CertificateTransparency"] == "BLOCKED_SSRF"
    assert status_by_name["PassiveDNS"] == "BLOCKED_SSRF"
    assert [s.hostname for s in subs] == ["example.com"]

    # Production collectors default to OS resolve_host_ips_safely (DNS rebinding guard)
    default_sub = PassiveSubdomainCollector(dns_client=DnsIntelligenceClient())
    default_url = HiddenUrlCollector()
    assert default_sub._hostname_validator is not None
    assert default_url._hostname_validator is not None

    # DNS rebinding blocked on HTTPS CT/passive DNS requests + proxy env ignored
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setattr(
        "core.domain_intel.network.socket.getaddrinfo",
        lambda host, port, type=None: [(2, 1, 6, "", ("127.0.0.1", 0))],
    )
    rebind_res = asyncio.run(
        safe_http_get_text("https://crt.sh/?q=%.example.com", timeout=1.0, max_retries=0)
    )
    assert rebind_res.ok is False
    assert rebind_res.blocked_ssrf is True


def test_m9_resource_exhaustion_decompression_sitemaps_html_and_js():
    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)

    # 1. Compressed gzip bomb (small compressed body -> huge uncompressed payload) aborted at C-level cap
    bomb = gzip.compress(b"A" * 50_000)

    def gzip_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/unsupported":
            return httpx.Response(
                200,
                content=b"br-data",
                headers={"content-encoding": "br"},
                request=request,
            )
        return httpx.Response(
            200,
            content=bomb,
            headers={"content-encoding": "gzip", "content-type": "text/plain"},
            request=request,
        )

    bomb_res = asyncio.run(
        safe_http_get_text(
            "https://example.com/bomb",
            timeout=2.0,
            max_bytes=2048,
            max_retries=0,
            transport=httpx.MockTransport(gzip_handler),
        )
    )
    assert bomb_res.ok is False
    assert "size limit" in (bomb_res.error_message or "").lower()

    unsupported_res = asyncio.run(
        safe_http_get_text(
            "https://example.com/unsupported",
            timeout=2.0,
            max_retries=0,
            transport=httpx.MockTransport(gzip_handler),
        )
    )
    assert unsupported_res.ok is False

    # 2. Whitespace-padded XXE past byte 2048 is rejected; huge sitemap bounded
    padded_xxe = (" " * 3000) + '<!DOCTYPE foo [<!ENTITY xxe "bad">]><urlset/>'
    with pytest.raises(ValueError, match="DOCTYPE"):
        parse_sitemap_xml(
            padded_xxe,
            base_url="https://example.com/sitemap.xml",
            allowed_hosts={"example.com"},
        )

    many_locs = "".join(
        f"<url><loc>https://example.com/page-{i}</loc></url>" for i in range(400)
    )
    children, pages = parse_sitemap_xml(
        f'<?xml version="1.0"?><urlset>{many_locs}</urlset>',
        base_url="https://example.com/sitemap.xml",
        allowed_hosts={"example.com"},
    )
    assert children == []
    assert len(pages) == 200  # capped at _MAX_SITEMAP_URLS

    # 3. Excessive sitemap nesting (depth 4 stops at depth 2) and malformed XML/HTML handled cleanly
    def nested_and_huge_html(request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p == "/robots.txt":
            return httpx.Response(200, text="Sitemap: https://example.com/sm0.xml\n", request=request)
        if p in {"/sm0.xml", "/sm1.xml", "/sm2.xml", "/sm3.xml", "/sm4.xml"}:
            idx = int(p[3])
            if idx >= 3:
                raise AssertionError("Sitemap recursion exceeded depth limit!")
            return httpx.Response(
                200,
                text=f'<sitemapindex><sitemap><loc>https://example.com/sm{idx + 1}.xml</loc></sitemap></sitemapindex>',
                request=request,
            )
        if p == "/":
            links = "".join(f'<a href="/p/{i}">P{i}</a>' for i in range(400))
            return httpx.Response(
                200,
                text=f"<html><body><<<<malformed{links}<script src='/big.js'></script>",
                request=request,
            )
        if p == "/big.js":
            js_routes = "\n".join(f'const r{i} = "/api/v1/r{i}";' for i in range(250))
            return httpx.Response(200, text=js_routes, request=request)
        return httpx.Response(200, text="<html>ok</html>", request=request)

    collector = HiddenUrlCollector(
        max_pages=2,
        max_depth=1,
        max_js_files=1,
        crawl_delay_seconds=0.0,
        transport=httpx.MockTransport(nested_and_huge_html),
        wall_clock=lambda: now,
    )
    assets, _st, _stats = asyncio.run(collector.collect("example.com"))
    api_items = [a for a in assets if a.asset_type == "api_endpoint"]
    assert len(api_items) == 80  # capped at _MAX_EXTRACT_PER_JS
    assert len(assets) <= 300  # capped at _MAX_TOTAL_ASSETS


def test_m9_access_control_isolation_and_secret_hygiene(tmp_path):
    captured_n8n: list[httpx.Request] = []

    def n8n_sink(request: httpx.Request) -> httpx.Response:
        captured_n8n.append(request)
        return httpx.Response(202, json={"accepted": True}, request=request)

    settings = Settings(
        telegram_bot_token="tg-bot-secret-token",
        max_requests_per_minute=10,
        virustotal_api_key=None,
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "acl_m9.sqlite3",
        n8n_webhook_url="https://n8n.example.test/webhook/delta/scan-event",
        n8n_webhook_secret="webhook-secret-xyz",
        delta_api_keys=("api-owner-alpha-1", "api-owner-beta-2"),
        discovery_passive_dns_url="https://pdns.example.test/v1/domains",
        discovery_passive_dns_api_key="pdns-secret-key-999",
        discovery_crawl_delay_seconds=0.0,
    )
    runtime = build_runtime(
        settings,
        n8n_transport=httpx.MockTransport(n8n_sink),
        discovery_transport=httpx.MockTransport(_mock_discovery_transport),
    )
    app = create_app(settings, runtime=runtime)
    client = TestClient(app)

    # All discovery endpoints require authentication
    fake_id = "11111111-1111-4111-8111-111111111111"
    for method, path in [
        ("POST", "/discovery/scan"),
        ("GET", "/discovery/scans"),
        ("GET", f"/discovery/{fake_id}/status"),
        ("GET", f"/discovery/{fake_id}/subdomains"),
        ("GET", f"/discovery/{fake_id}/urls"),
        ("GET", f"/discovery/{fake_id}/endpoints"),
        ("GET", f"/discovery/{fake_id}"),
    ]:
        resp = client.post(path, json={"target": "example.com"}) if method == "POST" else client.get(path)
        assert resp.status_code == 401

    # Invalid UUID returns safe 400
    for suffix in ("status", "subdomains", "urls", "endpoints", ""):
        path = f"/discovery/not-a-uuid/{suffix}".rstrip("/")
        assert (
            client.get(path, headers={"X-API-Key": "api-owner-alpha-1"}).status_code
            == 400
        )

    # Owner Alpha runs scan; Owner Beta cannot guess ID on ANY endpoint
    scan = client.post(
        "/discovery/scan",
        json={"target": "example.com"},
        headers={"X-API-Key": "api-owner-alpha-1"},
    )
    assert scan.status_code == 200
    did = scan.json()["discovery_id"]

    for path in (
        f"/discovery/{did}",
        f"/discovery/{did}/status",
        f"/discovery/{did}/subdomains",
        f"/discovery/{did}/urls",
        f"/discovery/{did}/endpoints",
    ):
        assert (
            client.get(path, headers={"X-API-Key": "api-owner-beta-2"}).status_code
            == 404
        )

    # Verify n8n DiscoveryEvent (and 401 security events) contain zero secrets in payloads
    discovery_events = [
        req
        for req in captured_n8n
        if req.url.path.endswith("/delta/discovery-event")
    ]
    assert len(discovery_events) == 1
    assert len(captured_n8n) == 8  # 7 unauthenticated 401 security events + 1 discovery event
    for req in captured_n8n:
        body_text = req.content.decode("utf-8")
        for secret in (
            "tg-bot-secret-token",
            "webhook-secret-xyz",
            "api-owner-alpha-1",
            "pdns-secret-key-999",
        ):
            assert secret not in body_text

    # Verify Telegram cross-user discovery history isolation
    assert runtime.discovery_repository is not None
    tg_report = asyncio.run(
        runtime.discovery_service.discover("example.com", telegram_user_id=101)
    )
    assert (
        runtime.discovery_repository.get_user_discovery_report(
            tg_report.discovery_id, 101
        )
        is not None
    )
    assert (
        runtime.discovery_repository.get_user_discovery_report(
            tg_report.discovery_id, 202
        )
        is None
    )
    progress = SimpleNamespace(edit_text=AsyncMock())
    message = SimpleNamespace(reply_text=AsyncMock(return_value=progress))
    update_other = SimpleNamespace(
        effective_message=message,
        effective_user=SimpleNamespace(id=202),
    )
    ctx_lookup = SimpleNamespace(
        args=[tg_report.discovery_id],
        application=SimpleNamespace(
            bot_data={"discovery_repository": runtime.discovery_repository}
        ),
    )
    asyncio.run(discover_command(update_other, ctx_lookup))
    assert "No discovery report with that ID is available" in message.reply_text.await_args.args[0]

