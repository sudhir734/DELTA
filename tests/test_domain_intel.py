import asyncio
import json
import socket
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from bot.config import Settings
from bot.intel import intel_command
from bot.virustotal import VirusTotalClient
from core.analyzer import AnalysisService
from core.domain_intel.dns_client import DnsIntelligenceClient
from core.domain_intel.ip_client import IpIntelligenceClient
from core.domain_intel.models import (
    CategorizedFindings,
    DnsIntelligence,
    DomainIntelReport,
    IntelLookupStatus,
    IpIntelligence,
    RdapIntelligence,
    TlsIntelligence,
)
from core.domain_intel.network import (
    SsrfBlockedError,
    _PinnedSsrfTransport,
    _SsrfSafeNetworkBackend,
    is_restricted_ip,
    resolve_host_ips_safely,
    safe_http_get_json,
    validate_intel_target,
    validate_outbound_https_url,
)
from core.domain_intel.rdap_client import RdapIntelligenceClient
from core.domain_intel.service import (
    DomainIntelService,
    _compute_m8_scan_status,
)
from core.domain_intel.tls_client import TlsCertificateClient, TlsProbeRaw
from core.models import ConfidenceLevel, ProviderResult, ProviderStatus, RiskCategory
from core.rate_limiter import SlidingWindowRateLimiter
from core.runtime import build_runtime
from database.connection import Database
from database.intel_repository import IntelRepository
from database.models import ScanStatus
from database.repository import ScanRepository
from integrations.n8n_client import N8nClient


def _doh_response(request: httpx.Request) -> httpx.Response:
    rtype = request.url.params.get("type", "A")
    name = request.url.params.get("name", "example.com")
    answers_map = {
        "A": [
            {"name": name, "type": 1, "TTL": 300, "data": "93.184.216.34"},
            {"name": name, "type": 1, "TTL": 300, "data": "93.184.216.35"},
        ],
        "AAAA": [
            {
                "name": name,
                "type": 28,
                "TTL": 300,
                "data": "2606:2800:220:1:248:1893:25c8:1946",
            }
        ],
        "MX": [{"name": name, "type": 15, "TTL": 600, "data": "10 mail.example.com."}],
        "NS": [
            {"name": name, "type": 2, "TTL": 3600, "data": "ns1.example.com."},
            {"name": name, "type": 2, "TTL": 3600, "data": "ns2.example.com."},
        ],
        "TXT": [{"name": name, "type": 16, "TTL": 300, "data": '"v=spf1 -all"'}],
        "CNAME": [],
        "SOA": [
            {
                "name": name,
                "type": 6,
                "TTL": 3600,
                "data": "ns1.example.com. admin.example.com. 1 3600 600 86400 300",
            }
        ],
        "PTR": [{"name": name, "type": 12, "TTL": 300, "data": "edge.example.com."}],
    }
    return httpx.Response(
        200,
        json={"Status": 0, "Answer": answers_map.get(rtype, [])},
        request=request,
    )


def _rdap_domain_payload(domain: str = "example.com") -> dict:
    return {
        "ldhName": domain,
        "status": ["client transfer prohibited"],
        "nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}, {"ldhName": "ns2.example.com"}],
        "events": [
            {"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2028-01-01T00:00:00Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar LLC"]]],
            },
            {
                "roles": ["registrant"],
                "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"]]],
            },
        ],
    }


def _ip_payload(ip: str) -> dict:
    return {
        "handle": f"NET-{ip}",
        "country": "US",
        "region": "California",
        "arin_originas0_originautnums": [15133],
        "cidr0_cidrs": [{"v4prefix": "93.184.216.0", "length": 24}],
        "entities": [
            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Edgecast Inc."]]]}
        ],
    }


def _vt_payload(malicious: int = 0) -> dict:
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": 0,
                    "harmless": 50,
                    "undetected": 2,
                    "timeout": 0,
                },
                "reputation": 0,
                "last_analysis_date": 1_765_000_000,
            }
        }
    }


@pytest.mark.parametrize(
    ("raw", "expected_type", "expected_norm"),
    [
        ("Example.COM", "domain", "example.com"),
        ("https://Example.COM/login?next=/app&id=1", "url", "example.com"),
        ("8.8.8.8", "ip", "8.8.8.8"),
        ("2001:4860:4860::8888", "ip", "2001:4860:4860::8888"),
        ("例え.テスト", "domain", "xn--r8jz45g.xn--zckzah"),
    ],
)
def test_target_identification_and_normalization(raw, expected_type, expected_norm):
    detected = validate_intel_target(raw)
    assert detected["valid"] is True
    assert detected["type"] == expected_type
    assert detected.get("domain", detected["value"]) == expected_norm


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "not a domain",
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "::1",
        "http://localhost:8080/admin",
        "https://metadata.internal/token",
    ],
)
def test_invalid_and_ssrf_targets_are_rejected(bad_target):
    with pytest.raises(ValueError):
        validate_intel_target(bad_target)


def test_dns_rebinding_and_redirect_ssrf_protections(monkeypatch):
    def fake_getaddrinfo(host, port, type=None):
        return [(2, 1, 6, "", ("127.0.0.1", 0))]

    monkeypatch.setattr("core.domain_intel.network.socket.getaddrinfo", fake_getaddrinfo)
    with pytest.raises(SsrfBlockedError, match="non-public"):
        asyncio.run(resolve_host_ips_safely("rebind.example"))

    def redirect_to_private(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"Location": "https://127.0.0.1/secret"},
            request=request,
        )

    res = asyncio.run(
        safe_http_get_json(
            "https://rdap.org/domain/example.com",
            timeout=2.0,
            transport=httpx.MockTransport(redirect_to_private),
        )
    )
    assert res.ok is False
    assert res.blocked_ssrf is True


def test_dns_multiple_records_missing_records_and_timeouts():
    client = DnsIntelligenceClient(transport=httpx.MockTransport(_doh_response))
    res = asyncio.run(client.lookup("domain", "example.com"))

    assert res.status == IntelLookupStatus.SUCCESS
    assert res.resolved_ipv4 == ["93.184.216.34", "93.184.216.35"]
    assert res.resolved_ipv6 == ["2606:2800:220:1:248:1893:25c8:1946"]
    assert res.record_statuses["CNAME"] == IntelLookupStatus.NO_RECORD
    assert res.record_statuses["MX"] == IntelLookupStatus.SUCCESS
    assert any(r.record_type == "SOA" and r.ttl == 3600 for r in res.records)

    async def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("dns timeout", request=request)

    timeout_client = DnsIntelligenceClient(
        timeout=0.5,
        transport=httpx.MockTransport(timeout_handler),
    )
    timed_out = asyncio.run(timeout_client.lookup("domain", "example.com"))
    assert timed_out.status == IntelLookupStatus.TIMEOUT


def test_rdap_unavailable_and_privacy_redacted_handling():
    async def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_rdap_domain_payload(), request=request)

    rdap = asyncio.run(
        RdapIntelligenceClient(
            transport=httpx.MockTransport(ok_handler)
        ).lookup_domain("example.com")
    )
    assert rdap.status == IntelLookupStatus.SUCCESS
    assert rdap.registrar == "Example Registrar LLC"
    assert rdap.privacy_protected is True
    assert rdap.registrant is None

    async def err_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, request=request)

    unavailable = asyncio.run(
        RdapIntelligenceClient(
            transport=httpx.MockTransport(err_handler)
        ).lookup_domain("example.com")
    )
    assert unavailable.status == IntelLookupStatus.UNAVAILABLE


def test_tls_expired_mismatch_and_authorization_enforcement():
    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)

    async def expired_probe(host, ip, port, timeout):
        return TlsProbeRaw(
            verified=False,
            connected_ip=ip,
            expired_flag=True,
            mismatch_flag=False,
            chain_valid_flag=False,
            error_reason="TLS verification failed: certificate has expired",
        )

    tls_client = TlsCertificateClient(
        probe_fn=expired_probe,
        wall_clock=lambda: now,
    )

    skipped = asyncio.run(
        tls_client.inspect("example.com", ["93.184.216.34"], authorized=False)
    )
    assert skipped.status == IntelLookupStatus.NOT_AUTHORIZED
    assert skipped.authorized is False

    expired = asyncio.run(
        tls_client.inspect("example.com", ["93.184.216.34"], authorized=True)
    )
    assert expired.verified is False
    assert expired.expired is True

    async def mismatch_probe(host, ip, port, timeout):
        return TlsProbeRaw(
            verified=False,
            connected_ip=ip,
            expired_flag=False,
            mismatch_flag=True,
            chain_valid_flag=False,
            error_reason="TLS verification failed: hostname mismatch",
        )

    mismatch = asyncio.run(
        TlsCertificateClient(probe_fn=mismatch_probe).inspect(
            "example.com", ["93.184.216.34"], authorized=True
        )
    )
    assert mismatch.hostname_mismatch is True


def test_retry_handling_on_transient_errors():
    attempts = 0
    sleeps = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    async def flaky_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(503, request=request)
        return httpx.Response(200, json=_rdap_domain_payload(), request=request)

    res = asyncio.run(
        safe_http_get_json(
            "https://rdap.org/domain/example.com",
            timeout=2.0,
            transport=httpx.MockTransport(flaky_handler),
            max_retries=2,
            sleep=fake_sleep,
            jitter=lambda _l, h: h,
        )
    )
    assert res.ok is True
    assert attempts == 2
    assert len(sleeps) == 1


def test_domain_intel_service_cache_hits_expiration_and_n8n_delivery(tmp_path):
    clock_now = [datetime(2026, 12, 17, 12, 0, tzinfo=UTC)]
    dns_calls = 0
    n8n_requests = []

    def intel_transport(request: httpx.Request) -> httpx.Response:
        nonlocal dns_calls
        if "dns-query" in str(request.url):
            dns_calls += 1
            return _doh_response(request)
        if "/domain/" in request.url.path:
            return httpx.Response(200, json=_rdap_domain_payload(), request=request)
        if "/ip/" in request.url.path:
            ip = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, json=_ip_payload(ip), request=request)
        return httpx.Response(404, request=request)

    async def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_vt_payload(malicious=2), request=request)

    def n8n_handler(request: httpx.Request) -> httpx.Response:
        n8n_requests.append(request)
        return httpx.Response(202, json={"accepted": True}, request=request)

    db = Database(tmp_path / "intel.sqlite3")
    scan_repo = ScanRepository(db)
    intel_repo = IntelRepository(db)
    intel_repo.initialize()

    async def valid_probe(host, ip, port, timeout):
        return TlsProbeRaw(
            verified=True,
            connected_ip=ip,
            tls_version="TLSv1.3",
            peercert={
                "subject": ((("commonName", host),),),
                "issuer": ((("commonName", "Test CA"),),),
                "subjectAltName": (("DNS", host),),
                "notBefore": "Dec  1 00:00:00 2026 GMT",
                "notAfter": "Dec  1 00:00:00 2027 GMT",
            },
            der_bytes=b"mock-cert",
        )

    n8n_client = N8nClient(
        "https://n8n.example.test/webhook/delta/scan-event",
        "secret-value",
        transport=httpx.MockTransport(n8n_handler),
    )
    service = DomainIntelService(
        dns_client=DnsIntelligenceClient(
            transport=httpx.MockTransport(intel_transport),
            wall_clock=lambda: clock_now[0],
        ),
        ip_client=IpIntelligenceClient(
            transport=httpx.MockTransport(intel_transport),
            wall_clock=lambda: clock_now[0],
        ),
        rdap_client=RdapIntelligenceClient(
            transport=httpx.MockTransport(intel_transport),
            wall_clock=lambda: clock_now[0],
        ),
        tls_client=TlsCertificateClient(
            probe_fn=valid_probe,
            wall_clock=lambda: clock_now[0],
        ),
        analysis_service=AnalysisService(
            [VirusTotalClient("vt-key", transport=httpx.MockTransport(vt_handler))]
        ),
        intel_repository=intel_repo,
        scan_repository=scan_repo,
        n8n_client=n8n_client,
        cache_ttl_seconds=120.0,
        wall_clock=lambda: clock_now[0],
    )

    first = asyncio.run(
        service.analyze(
            "https://example.com/path?q=1",
            authorize_active_tls=True,
            api_identity="api_1234",
        )
    )
    assert first.normalized_target == "example.com"
    assert len(first.ip_intelligence) == 3
    assert first.risk_category == RiskCategory.HIGH
    assert first.tls.verified is True
    assert first.from_cache["dns"] is False
    assert dns_calls == 10  # 7 domain record types + 3 PTR lookups

    # Second run inside TTL uses SQLite intel_cache
    second = asyncio.run(
        service.analyze(
            "example.com",
            authorize_active_tls=True,
            api_identity="api_1234",
        )
    )
    assert second.from_cache["dns"] is True
    assert second.from_cache["rdap"] is True
    assert dns_calls == 10

    # Advance past TTL -> cache expires
    clock_now[0] += timedelta(seconds=125)
    third = asyncio.run(
        service.analyze(
            "example.com",
            authorize_active_tls=True,
            api_identity="api_1234",
        )
    )
    assert third.from_cache["dns"] is False
    assert dns_calls == 20

    m8_events = [
        req
        for req in n8n_requests
        if req.url.path.endswith("/delta/domain-intel-event")
    ]
    assert len(m8_events) == 3
    assert m8_events[0].headers["x-delta-secret"] == "secret-value"


def test_rest_api_intel_endpoints_auth_ownership_and_history(tmp_path):
    def intel_transport(request: httpx.Request) -> httpx.Response:
        if "dns-query" in str(request.url):
            return _doh_response(request)
        if "/domain/" in request.url.path:
            return httpx.Response(200, json=_rdap_domain_payload(), request=request)
        if "/ip/" in request.url.path:
            ip = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, json=_ip_payload(ip), request=request)
        return httpx.Response(404, request=request)

    async def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_vt_payload(malicious=0), request=request)

    settings = Settings(
        telegram_bot_token=None,
        max_requests_per_minute=20,
        virustotal_api_key="vt-secret-key",
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "api_m8.sqlite3",
        n8n_webhook_url=None,
        n8n_webhook_secret=None,
        delta_api_keys=("alpha-key-111", "beta-key-222"),
    )
    runtime = build_runtime(
        settings,
        vt_transport=httpx.MockTransport(vt_handler),
        intel_transport=httpx.MockTransport(intel_transport),
    )
    app = create_app(settings, runtime=runtime)
    client = TestClient(app)

    assert (
        client.post("/intel/analyze", json={"target": "example.com"}).status_code
        == 401
    )

    # SSRF rejected
    ssrf = client.post(
        "/intel/ip",
        json={"target": "127.0.0.1"},
        headers={"X-API-Key": "alpha-key-111"},
    )
    assert ssrf.status_code == 400

    # Type mismatch rejected on /intel/domain
    mismatch = client.post(
        "/intel/domain",
        json={"target": "8.8.8.8"},
        headers={"X-API-Key": "alpha-key-111"},
    )
    assert mismatch.status_code == 400

    # Valid domain and IP intel
    r1 = client.post(
        "/intel/domain",
        json={"target": "example.com"},
        headers={"X-API-Key": "alpha-key-111"},
    )
    assert r1.status_code == 200
    scan_id_1 = r1.json()["scan_id"]

    r2 = client.post(
        "/intel/analyze",
        json={"target": "https://example.com/login"},
        headers={"X-API-Key": "alpha-key-111"},
    )
    assert r2.status_code == 200
    scan_id_2 = r2.json()["scan_id"]

    ip_res = client.post(
        "/intel/ip",
        json={"target": "8.8.8.8"},
        headers={"X-API-Key": "alpha-key-111"},
    )
    assert ip_res.status_code == 200
    assert ip_res.json()["target_type"] == "ip"

    # Historical comparison & ownership isolation
    lookup = client.get(
        f"/intel/{scan_id_2}",
        headers={"X-API-Key": "alpha-key-111"},
    )
    assert lookup.status_code == 200
    assert lookup.json()["historical_scans"][0]["scan_id"] == scan_id_1

    other_key_lookup = client.get(
        f"/intel/{scan_id_2}",
        headers={"X-API-Key": "beta-key-222"},
    )
    assert other_key_lookup.status_code == 404


def test_telegram_intel_command_and_rate_limit(tmp_path):
    def intel_transport(request: httpx.Request) -> httpx.Response:
        if "dns-query" in str(request.url):
            return _doh_response(request)
        if "/domain/" in request.url.path:
            return httpx.Response(200, json=_rdap_domain_payload(), request=request)
        if "/ip/" in request.url.path:
            ip = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, json=_ip_payload(ip), request=request)
        return httpx.Response(404, request=request)

    async def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_vt_payload(malicious=0), request=request)

    settings = Settings(
        telegram_bot_token="123:tg-token",
        max_requests_per_minute=1,
        virustotal_api_key="vt-key",
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "tg_m8.sqlite3",
        n8n_webhook_url=None,
        n8n_webhook_secret=None,
    )
    runtime = build_runtime(
        settings,
        vt_transport=httpx.MockTransport(vt_handler),
        intel_transport=httpx.MockTransport(intel_transport),
    )

    progress = SimpleNamespace(edit_text=AsyncMock())
    message = SimpleNamespace(reply_text=AsyncMock(return_value=progress))
    update = SimpleNamespace(
        effective_message=message,
        effective_user=SimpleNamespace(id=777),
    )
    context = SimpleNamespace(
        args=["example.com"],
        application=SimpleNamespace(
            bot_data={
                "domain_intel_service": runtime.domain_intel_service,
                "user_rate_limiter": SlidingWindowRateLimiter(1, 60.0),
            }
        ),
    )

    asyncio.run(intel_command(update, context))
    report_text = progress.edit_text.await_args.args[0]
    assert "DELTA — DOMAIN & IP INTELLIGENCE REPORT" in report_text
    assert "93.184.216.34" in report_text
    assert "AS15133" in report_text

    # Second call triggers rate limit
    asyncio.run(intel_command(update, context))
    assert any(
        "Rate limit exceeded" in call.args[0]
        for call in message.reply_text.await_args_list
    )


def test_m8_n8n_workflow_json_is_valid_inactive_and_has_placeholders():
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
        "Webhook Trigger (M8 Domain Intel)",
        "Validate & Normalize Inbound Event",
        "Is Inbound Event Valid?",
        "Reject Invalid Event Webhook",
        "Evaluate Central Alert Policy",
        "Route Alert Severity",
        "Notify DELTA Admin",
        "Respond Event Accepted",
    } <= set(nodes)
    assert (
        nodes["Webhook Trigger (M8 Domain Intel)"]["parameters"]["path"]
        == "delta/domain-intel-event"
    )
    assert (
        nodes["Webhook Trigger (M8 Domain Intel)"]["credentials"]["httpHeaderAuth"]["id"]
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


def test_m8_scan_status_persistence_completed_partial_failed(tmp_path):
    db = Database(tmp_path / "status_m8.sqlite3")
    scan_repo = ScanRepository(db)
    intel_repo = IntelRepository(db)
    intel_repo.initialize()

    def healthy_intel(request: httpx.Request) -> httpx.Response:
        if "dns-query" in str(request.url):
            return _doh_response(request)
        if "/domain/" in request.url.path:
            return httpx.Response(200, json=_rdap_domain_payload(), request=request)
        if "/ip/" in request.url.path:
            ip = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, json=_ip_payload(ip), request=request)
        return httpx.Response(404, request=request)

    # 1. VirusTotal NOT_CONFIGURED, M8 services all succeed -> COMPLETED (not FAILED)
    service_ok = DomainIntelService(
        dns_client=DnsIntelligenceClient(transport=httpx.MockTransport(healthy_intel)),
        ip_client=IpIntelligenceClient(transport=httpx.MockTransport(healthy_intel)),
        rdap_client=RdapIntelligenceClient(transport=httpx.MockTransport(healthy_intel)),
        tls_client=TlsCertificateClient(),
        analysis_service=AnalysisService([VirusTotalClient(None)]),
        intel_repository=intel_repo,
        scan_repository=scan_repo,
        cache_ttl_seconds=0.0,
    )
    ok_report = asyncio.run(
        service_ok.analyze("example.com", api_identity="api_m8_status")
    )
    assert ok_report.scan_status == "completed"
    persisted_ok = scan_repo.get_api_scan_by_id(ok_report.scan_id, "api_m8_status")
    assert persisted_ok is not None
    assert persisted_ok.scan_status == ScanStatus.COMPLETED

    # 2. RDAP fails (503) while DNS + IP + VT succeed -> PARTIAL
    def rdap_fail_intel(request: httpx.Request) -> httpx.Response:
        if "/domain/" in request.url.path:
            return httpx.Response(503, request=request)
        return healthy_intel(request)

    async def vt_ok(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_vt_payload(malicious=0), request=request)

    service_partial = DomainIntelService(
        dns_client=DnsIntelligenceClient(transport=httpx.MockTransport(rdap_fail_intel)),
        ip_client=IpIntelligenceClient(transport=httpx.MockTransport(rdap_fail_intel)),
        rdap_client=RdapIntelligenceClient(transport=httpx.MockTransport(rdap_fail_intel)),
        tls_client=TlsCertificateClient(),
        analysis_service=AnalysisService(
            [VirusTotalClient("vt-key", transport=httpx.MockTransport(vt_ok))]
        ),
        intel_repository=intel_repo,
        scan_repository=scan_repo,
        cache_ttl_seconds=0.0,
    )
    partial_report = asyncio.run(
        service_partial.analyze("example.com", api_identity="api_m8_status")
    )
    assert partial_report.scan_status == "partial"
    persisted_partial = scan_repo.get_api_scan_by_id(
        partial_report.scan_id, "api_m8_status"
    )
    assert persisted_partial is not None
    assert persisted_partial.scan_status == ScanStatus.PARTIAL

    # 3. All active services fail -> FAILED
    async def all_fail_intel(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=request)

    async def vt_fail(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, request=request)

    service_failed = DomainIntelService(
        dns_client=DnsIntelligenceClient(
            timeout=0.5, transport=httpx.MockTransport(all_fail_intel)
        ),
        ip_client=IpIntelligenceClient(
            timeout=0.5, transport=httpx.MockTransport(all_fail_intel)
        ),
        rdap_client=RdapIntelligenceClient(
            timeout=0.5, transport=httpx.MockTransport(all_fail_intel)
        ),
        tls_client=TlsCertificateClient(),
        analysis_service=AnalysisService(
            [VirusTotalClient("vt-key", transport=httpx.MockTransport(vt_fail))]
        ),
        intel_repository=intel_repo,
        scan_repository=scan_repo,
        cache_ttl_seconds=0.0,
    )
    failed_report = asyncio.run(
        service_failed.analyze("example.com", api_identity="api_m8_status")
    )
    assert failed_report.scan_status == "failed"
    persisted_failed = scan_repo.get_api_scan_by_id(
        failed_report.scan_id, "api_m8_status"
    )
    assert persisted_failed is not None
    assert persisted_failed.scan_status == ScanStatus.FAILED


def test_ssrf_network_backend_pins_validated_ip_and_blocks_rebind(monkeypatch):
    # First DNS resolution returns a public IP; a hypothetical second lookup would
    # rebind to 127.0.0.1. _SsrfSafeNetworkBackend must resolve ONCE and connect
    # strictly to the validated IP (preventing DNS rebinding TOCTOU).
    lookup_count = 0

    def rebinding_getaddrinfo(host, port, type=None):
        nonlocal lookup_count
        lookup_count += 1
        if lookup_count == 1:
            return [(2, 1, 6, "", ("93.184.216.34", 0))]
        return [(2, 1, 6, "", ("127.0.0.1", 0))]

    monkeypatch.setattr(
        "core.domain_intel.network.socket.getaddrinfo",
        rebinding_getaddrinfo,
    )

    connect_calls: list[tuple[str, int]] = []

    class RecordingDelegate:
        async def connect_tcp(
            self, host, port, timeout=None, local_address=None, socket_options=None
        ):
            connect_calls.append((host, port))
            return object()

        async def connect_unix_socket(self, path, timeout=None, socket_options=None):
            raise AssertionError("Unix socket must never be reached.")

        async def sleep(self, seconds: float) -> None:
            return None

    backend = _SsrfSafeNetworkBackend(
        resolve_host_ips_safely,
        delegate=RecordingDelegate(),
    )
    asyncio.run(backend.connect_tcp("rebind.example", 443))
    assert lookup_count == 1
    assert connect_calls == [("93.184.216.34", 443)]

    with pytest.raises(SsrfBlockedError):
        asyncio.run(backend.connect_unix_socket("/var/run/docker.sock"))

    # Next lookup returns loopback -> blocked before delegate.connect_tcp runs
    with pytest.raises(SsrfBlockedError):
        asyncio.run(backend.connect_tcp("rebind.example", 443))
    assert len(connect_calls) == 1

    # Verify production transport builder wires _SsrfSafeNetworkBackend by default
    pinned_transport = _PinnedSsrfTransport()
    assert isinstance(pinned_transport._pool._network_backend, _SsrfSafeNetworkBackend)
    assert DnsIntelligenceClient()._hostname_validator is resolve_host_ips_safely
    assert IpIntelligenceClient()._hostname_validator is resolve_host_ips_safely
    assert RdapIntelligenceClient()._hostname_validator is resolve_host_ips_safely


def test_clients_validate_redirect_hostnames_with_rebinding_resolver():
    async def rebind_validator(hostname: str) -> list[str]:
        if hostname == "rebind.internal-target.example":
            raise SsrfBlockedError("Blocked rebinding redirect target.")
        return ["93.184.216.34"]

    def redirect_to_rebind(request: httpx.Request) -> httpx.Response:
        if request.url.host == "rdap.org":
            return httpx.Response(
                302,
                headers={"Location": "https://rebind.internal-target.example/domain/example.com"},
                request=request,
            )
        return httpx.Response(200, json={}, request=request)

    rdap = RdapIntelligenceClient(
        transport=httpx.MockTransport(redirect_to_rebind),
        hostname_validator=rebind_validator,
    )
    rdap_res = asyncio.run(rdap.lookup_domain("example.com"))
    assert rdap_res.status == IntelLookupStatus.BLOCKED_SSRF

    dns = DnsIntelligenceClient(
        resolver_url="https://rebind.internal-target.example/dns-query",
        transport=httpx.MockTransport(redirect_to_rebind),
        hostname_validator=rebind_validator,
    )
    dns_res = asyncio.run(dns.lookup("domain", "example.com"))
    assert dns_res.status == IntelLookupStatus.BLOCKED_SSRF

    ip_client = IpIntelligenceClient(
        api_url="https://rebind.internal-target.example/ip",
        transport=httpx.MockTransport(redirect_to_rebind),
        hostname_validator=rebind_validator,
    )
    ip_res = asyncio.run(ip_client.lookup_ip("8.8.8.8"))
    assert ip_res.status == IntelLookupStatus.BLOCKED_SSRF


def test_m8_provider_exception_isolation_and_safe_error_handling(tmp_path):
    def healthy_intel(request: httpx.Request) -> httpx.Response:
        if "dns-query" in str(request.url):
            return _doh_response(request)
        if "/ip/" in request.url.path:
            ip = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, json=_ip_payload(ip), request=request)
        return httpx.Response(404, request=request)

    async def vt_ok(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_vt_payload(malicious=0), request=request)

    class ExplodingRdapClient(RdapIntelligenceClient):
        async def lookup_domain(self, domain: str):
            raise RuntimeError("secret_rdap_token=super-secret-value")

    class BrokenN8nClient(N8nClient):
        async def send_domain_intel_event(self, event):
            raise RuntimeError("n8n_secret_header_leak")

    db = Database(tmp_path / "isolation.sqlite3")
    scan_repo = ScanRepository(db)
    intel_repo = IntelRepository(db)
    intel_repo.initialize()

    service = DomainIntelService(
        dns_client=DnsIntelligenceClient(transport=httpx.MockTransport(healthy_intel)),
        ip_client=IpIntelligenceClient(transport=httpx.MockTransport(healthy_intel)),
        rdap_client=ExplodingRdapClient(transport=httpx.MockTransport(healthy_intel)),
        tls_client=TlsCertificateClient(),
        analysis_service=AnalysisService(
            [VirusTotalClient("vt-key", transport=httpx.MockTransport(vt_ok))]
        ),
        intel_repository=intel_repo,
        scan_repository=scan_repo,
        n8n_client=BrokenN8nClient(
            "https://n8n.example.test/webhook/delta/scan-event",
            "secret-value",
        ),
        cache_ttl_seconds=0.0,
    )

    report = asyncio.run(
        service.analyze("example.com", api_identity="api_isolation")
    )
    # Other providers still succeeded despite RDAP and n8n exploding
    assert report.dns.status == IntelLookupStatus.SUCCESS
    assert len(report.ip_intelligence) == 3
    assert report.rdap.status == IntelLookupStatus.UNAVAILABLE
    assert "super-secret-value" not in (report.rdap.error_message or "")
    assert report.scan_status == "partial"

    # REST API handles RuntimeError when disabled cleanly as HTTP 503
    disabled_settings = Settings(
        telegram_bot_token="123:tg",
        max_requests_per_minute=10,
        virustotal_api_key=None,
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "disabled_api.sqlite3",
        n8n_webhook_url=None,
        n8n_webhook_secret=None,
        delta_api_keys=("valid-api-key-123",),
        domain_intel_enabled=False,
    )
    disabled_app = create_app(disabled_settings)
    disabled_client = TestClient(disabled_app)
    res_503 = disabled_client.post(
        "/intel/analyze",
        json={"target": "example.com"},
        headers={"X-API-Key": "valid-api-key-123"},
    )
    assert res_503.status_code == 503

    # Telegram /intel handles disabled service error cleanly without leaving orphaned progress message
    progress = SimpleNamespace(edit_text=AsyncMock())
    message = SimpleNamespace(reply_text=AsyncMock(return_value=progress))
    update = SimpleNamespace(
        effective_message=message,
        effective_user=SimpleNamespace(id=999),
    )
    disabled_runtime = build_runtime(disabled_settings)
    tg_context = SimpleNamespace(
        args=["example.com"],
        application=SimpleNamespace(
            bot_data={"domain_intel_service": disabled_runtime.domain_intel_service}
        ),
    )
    asyncio.run(intel_command(update, tg_context))
    assert "disabled or unavailable" in progress.edit_text.await_args.args[0].lower()


@pytest.mark.parametrize(
    "restricted_ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.169.254",
        "224.0.0.1",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fe80::1",
        "fe80::1%eth0",
        "ff02::1",
        "::",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.5",
        "::ffff:169.254.169.254",
        "64:ff9b::127.0.0.1",
    ],
)
def test_restricted_ipv4_ipv6_and_mapped_addresses_blocked(restricted_ip):
    assert is_restricted_ip(restricted_ip) is True
    url = (
        f"https://[{restricted_ip}]/meta"
        if ":" in restricted_ip
        else f"https://{restricted_ip}/meta"
    )
    with pytest.raises(SsrfBlockedError):
        validate_outbound_https_url(url)


def test_mixed_public_and_private_dns_and_dns_failures(monkeypatch):
    # Mixed public + private IPv4/IPv6 response must reject the entire resolution
    def mixed_getaddrinfo(host, port, type=None):
        return [
            (2, 1, 6, "", ("93.184.216.34", 0)),
            (23, 1, 6, "", ("::ffff:127.0.0.1", 0)),
        ]

    monkeypatch.setattr(
        "core.domain_intel.network.socket.getaddrinfo", mixed_getaddrinfo
    )
    with pytest.raises(SsrfBlockedError, match="non-public"):
        asyncio.run(resolve_host_ips_safely("dual-home.example"))

    # Empty DNS answer must fail closed with SsrfBlockedError
    monkeypatch.setattr(
        "core.domain_intel.network.socket.getaddrinfo", lambda *a, **kw: []
    )
    with pytest.raises(SsrfBlockedError):
        asyncio.run(resolve_host_ips_safely("empty-dns.example"))

    # DNS lookup failure (gaierror) -> safe_http_get_json degrades cleanly
    def failing_getaddrinfo(host, port, type=None):
        raise socket.gaierror("NXDOMAIN")

    monkeypatch.setattr(
        "core.domain_intel.network.socket.getaddrinfo", failing_getaddrinfo
    )
    dns_fail = asyncio.run(
        safe_http_get_json(
            "https://nonexistent.invalid/domain/example.com",
            timeout=1.0,
            max_retries=0,
        )
    )
    assert dns_fail.ok is False
    assert dns_fail.blocked_ssrf is False
    assert "connection failed" in (dns_fail.error_message or "").lower()


def test_redirect_chains_loops_and_excessive_redirects_blocked():
    # 1. Downgrade to HTTP, protocol-relative loopback, embedded creds, metadata
    for location in (
        "http://rdap.org/domain/example.com",
        "//127.0.0.1/secret",
        "https://user:pass@rdap.org/secret",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::ffff:127.0.0.1]/admin",
    ):
        def bad_redirect(request: httpx.Request, loc=location) -> httpx.Response:
            return httpx.Response(302, headers={"Location": loc}, request=request)

        res = asyncio.run(
            safe_http_get_json(
                "https://rdap.org/domain/example.com",
                timeout=1.0,
                transport=httpx.MockTransport(bad_redirect),
            )
        )
        assert res.ok is False
        assert res.blocked_ssrf is True

    # 2. Multi-hop chain exceeding max_redirects even with 302 JSON body is rejected (not ok=True)
    def multi_hop_302_with_json(request: httpx.Request) -> httpx.Response:
        step = int(request.url.params.get("step", "0"))
        if request.url.path.startswith("/hop"):
            step = int(request.url.path.removeprefix("/hop"))
        return httpx.Response(
            302,
            headers={"Location": f"https://rdap.org/hop{step + 1}"},
            json={"spoofed": True},
            request=request,
        )

    exceeded = asyncio.run(
        safe_http_get_json(
            "https://rdap.org/hop0",
            timeout=1.0,
            max_redirects=2,
            transport=httpx.MockTransport(multi_hop_302_with_json),
        )
    )
    assert exceeded.ok is False
    assert "redirect limit" in (exceeded.error_message or "").lower()

    # 3. Redirect loop fails immediately without retrying
    hits = 0

    def loop_handler(request: httpx.Request) -> httpx.Response:
        nonlocal hits
        hits += 1
        target = "https://rdap.org/b" if request.url.path == "/a" else "https://rdap.org/a"
        return httpx.Response(302, headers={"Location": target}, request=request)

    looped = asyncio.run(
        safe_http_get_json(
            "https://rdap.org/a",
            timeout=1.0,
            max_redirects=5,
            max_retries=2,
            transport=httpx.MockTransport(loop_handler),
        )
    )
    assert looped.ok is False
    assert "loop" in (looped.error_message or "").lower()
    assert hits == 2


def test_proxy_env_ignored_tls_sni_preserved_and_concurrent_pool_isolation(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9999")

    dns_map = {
        "alpha.example": ["93.184.216.10"],
        "beta.example": ["93.184.216.20"],
    }

    async def fake_validator(host: str) -> list[str]:
        return dns_map[host]

    connections: list[tuple[str, int, str | None, bool, int]] = []

    class FakeHttpStream:
        def __init__(self, connect_host: str, port: int, body_host: str) -> None:
            self._connect_host = connect_host
            self._port = port
            self._sni: str | None = None
            self._check_hostname = False
            self._verify_mode = 0
            self._body_host = body_host
            self._read_done = False

        async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            self._sni = server_hostname
            self._check_hostname = ssl_context.check_hostname
            self._verify_mode = int(ssl_context.verify_mode)
            connections.append(
                (
                    self._connect_host,
                    self._port,
                    self._sni,
                    self._check_hostname,
                    self._verify_mode,
                )
            )
            return self

        async def write(self, buffer: bytes, timeout=None) -> None:
            return None

        async def read(self, max_bytes: int, timeout=None) -> bytes:
            if self._read_done:
                return b""
            self._read_done = True
            payload = json.dumps({"host": self._sni, "ip": self._connect_host}).encode()
            return (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(payload)}\r\n\r\n".encode()
                + payload
            )

        async def aclose(self) -> None:
            return None

        def get_extra_info(self, info: str):
            return None

    class FakeBackend:
        async def connect_tcp(
            self, host, port, timeout=None, local_address=None, socket_options=None
        ):
            assert host != "127.0.0.1"  # Never hits proxy env host
            return FakeHttpStream(host, port, host)

        async def connect_unix_socket(self, path, timeout=None, socket_options=None):
            raise AssertionError("Unix socket blocked")

        async def sleep(self, seconds: float) -> None:
            return None

    shared_transport = _PinnedSsrfTransport(
        fake_validator,
        backend_delegate=FakeBackend(),
        max_keepalive_connections=2,
    )

    async def _run_concurrent():
        async with httpx.AsyncClient(
            transport=shared_transport,
            trust_env=False,
            verify=True,
        ) as client:
            r_a, r_b, r_a2 = await asyncio.gather(
                client.get("https://alpha.example/v1"),
                client.get("https://beta.example/v1"),
                client.get("https://alpha.example/v2"),
            )
            return r_a.json(), r_b.json(), r_a2.json()

    body_a, body_b, body_a2 = asyncio.run(_run_concurrent())
    assert body_a == {"host": "alpha.example", "ip": "93.184.216.10"}
    assert body_b == {"host": "beta.example", "ip": "93.184.216.20"}
    assert body_a2["host"] == "alpha.example"
    assert all(
        sni in {"alpha.example", "beta.example"}
        and check_host is True
        and verify_mode == int(ssl.CERT_REQUIRED)
        for _ip, _port, sni, check_host, verify_mode in connections
    )
    assert ("93.184.216.10", 443, "alpha.example", True, int(ssl.CERT_REQUIRED)) in connections
    assert ("93.184.216.20", 443, "beta.example", True, int(ssl.CERT_REQUIRED)) in connections

    # Also verify safe_http_get_json with proxy env ignores proxy and hits validator error cleanly
    monkeypatch.setattr(
        "core.domain_intel.network.socket.getaddrinfo",
        lambda host, port, type=None: [(2, 1, 6, "", ("127.0.0.1", 0))],
    )
    proxy_bypass_check = asyncio.run(
        safe_http_get_json("https://alpha.example/v1", timeout=1.0, max_retries=0)
    )
    assert proxy_bypass_check.ok is False
    assert proxy_bypass_check.blocked_ssrf is True


def _sample_report(
    *,
    target_type: str = "domain",
    dns_status: IntelLookupStatus = IntelLookupStatus.SUCCESS,
    rdap_status: IntelLookupStatus = IntelLookupStatus.SUCCESS,
    ip_statuses: tuple[IntelLookupStatus, ...] = (IntelLookupStatus.SUCCESS,),
    tls_authorized: bool = False,
    tls_status: IntelLookupStatus = IntelLookupStatus.NOT_AUTHORIZED,
    vt_statuses: tuple[ProviderStatus, ...] = (ProviderStatus.NOT_CONFIGURED,),
) -> DomainIntelReport:
    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    return DomainIntelReport(
        scan_id="11111111-1111-4111-8111-111111111111",
        submitted_target="example.com" if target_type != "ip" else "8.8.8.8",
        normalized_target="example.com" if target_type != "ip" else "8.8.8.8",
        target_type=target_type,  # type: ignore[arg-type]
        dns=DnsIntelligence(
            status=dns_status, source="DNS-over-HTTPS", retrieved_at=now
        ),
        ip_intelligence=[
            IpIntelligence(
                ip_address=f"93.184.216.{34 + idx}",
                ip_version=4,
                ip_type="public",
                status=st,
                source="https://rdap.org/ip",
                retrieved_at=now,
            )
            for idx, st in enumerate(ip_statuses)
        ],
        rdap=RdapIntelligence(status=rdap_status, retrieved_at=now),
        tls=TlsIntelligence(
            status=tls_status, authorized=tls_authorized, retrieved_at=now
        ),
        threat_intelligence=[
            ProviderResult(
                provider_name="VirusTotal",
                target="example.com",
                target_type="domain",
                provider_status=vst,
            )
            for vst in vt_statuses
        ],
        risk_score=None,
        risk_category=RiskCategory.UNKNOWN,
        confidence=ConfidenceLevel.LOW,
        findings=CategorizedFindings(),
        risk_explanation="Test",
        scan_timestamp=now,
    )


def test_compute_m8_scan_status_edge_cases():
    # No active checks / all disabled -> FAILED
    assert (
        _compute_m8_scan_status(
            _sample_report(
                dns_status=IntelLookupStatus.DISABLED,
                rdap_status=IntelLookupStatus.DISABLED,
                ip_statuses=(),
                vt_statuses=(ProviderStatus.NOT_CONFIGURED,),
            )
        )
        == ScanStatus.FAILED
    )
    # DNS succeeds while optional RDAP & VT unavailable, TLS not authorized -> PARTIAL (not FAILED)
    assert (
        _compute_m8_scan_status(
            _sample_report(
                dns_status=IntelLookupStatus.SUCCESS,
                rdap_status=IntelLookupStatus.UNAVAILABLE,
                ip_statuses=(),
                tls_authorized=False,
                tls_status=IntelLookupStatus.NOT_AUTHORIZED,
                vt_statuses=(ProviderStatus.ERROR,),
            )
        )
        == ScanStatus.PARTIAL
    )
    # Partial DNS responses -> PARTIAL
    assert (
        _compute_m8_scan_status(
            _sample_report(
                dns_status=IntelLookupStatus.PARTIAL,
                rdap_status=IntelLookupStatus.SUCCESS,
                ip_statuses=(IntelLookupStatus.SUCCESS,),
            )
        )
        == ScanStatus.PARTIAL
    )
    # IP enrichment failure alongside DNS + RDAP success -> PARTIAL
    assert (
        _compute_m8_scan_status(
            _sample_report(
                dns_status=IntelLookupStatus.SUCCESS,
                rdap_status=IntelLookupStatus.SUCCESS,
                ip_statuses=(IntelLookupStatus.TIMEOUT,),
            )
        )
        == ScanStatus.PARTIAL
    )
    # Passive TLS NOT_AUTHORIZED + VT NOT_CONFIGURED with DNS/RDAP/IP OK -> COMPLETED
    assert (
        _compute_m8_scan_status(
            _sample_report(
                dns_status=IntelLookupStatus.SUCCESS,
                rdap_status=IntelLookupStatus.SUCCESS,
                ip_statuses=(IntelLookupStatus.SUCCESS,),
                tls_authorized=False,
                tls_status=IntelLookupStatus.NOT_AUTHORIZED,
                vt_statuses=(ProviderStatus.NOT_CONFIGURED,),
            )
        )
        == ScanStatus.COMPLETED
    )
    # IP target: PTR NO_RECORD + IP SUCCESS + VT TIMEOUT -> PARTIAL
    assert (
        _compute_m8_scan_status(
            _sample_report(
                target_type="ip",
                dns_status=IntelLookupStatus.NO_RECORD,
                rdap_status=IntelLookupStatus.UNSUPPORTED,
                ip_statuses=(IntelLookupStatus.SUCCESS,),
                vt_statuses=(ProviderStatus.TIMEOUT,),
            )
        )
        == ScanStatus.PARTIAL
    )
