import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
from fastapi.testclient import TestClient

from backend.app import create_app
from bot.config import Settings
from bot.vulnerabilities import cve_command, vulnreport_command, vulns_command
from core.rate_limiter import SlidingWindowRateLimiter
from core.runtime import build_runtime
from core.vulnerabilities.matcher import (
    compare_versions,
    evaluate_cve_match,
    extract_software_from_headers,
    extract_software_from_m8_m9,
    version_matches_range,
)
from core.vulnerabilities.models import (
    AffectedRange,
    CveRecord,
    CvssMetrics,
    EpssMetrics,
    KevEntry,
    SoftwareObservation,
)
from core.vulnerabilities.prioritizer import compute_priority
from core.vulnerabilities.providers import (
    CisaKevClient,
    CveOrgClient,
    FirstEpssClient,
    NvdClient,
    parse_cve_org_record,
    parse_nvd_cve_item,
)
from database.connection import Database
from database.vulnerability_repository import VulnerabilityRepository


def _settings(tmp_path: Path, **overrides) -> Settings:
    base = {
        "telegram_bot_token": None,
        "virustotal_api_key": None,
        "virustotal_timeout_seconds": 10.0,
        "n8n_webhook_url": "https://n8n.example.com/webhook/delta/scan-event",
        "n8n_webhook_secret": "test-webhook-secret",
        "database_path": tmp_path / "delta_m10.sqlite3",
        "delta_api_keys": ("alpha-key-1234567890", "beta-key-0987654321"),
        "max_requests_per_minute": 20,
        "reports_dir": tmp_path / "reports",
        "nvd_api_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "cisa_kev_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "epss_api_url": "https://api.first.org/data/v1/epss",
        "cve_org_api_url": "https://cveawg.mitre.org/api/cve",
    }
    base.update(overrides)
    return Settings(**base)


def _sample_nvd_payload(
    *,
    cve_id: str = "CVE-2024-7347",
    vendor: str = "f5",
    product: str = "nginx",
    start_inc: str = "1.25.0",
    end_exc: str = "1.25.4",
    cvss_score: float = 7.5,
    severity: str = "HIGH",
) -> dict:
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "published": "2024-08-14T16:00:00.000",
                    "lastModified": "2024-08-20T12:00:00.000",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": f"Worker crash in {product}\x00 before {end_exc}",
                        }
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "version": "3.1",
                                    "baseScore": cvss_score,
                                    "baseSeverity": severity,
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                                    "attackVector": "NETWORK",
                                    "attackComplexity": "LOW",
                                    "privilegesRequired": "NONE",
                                    "userInteraction": "NONE",
                                }
                            }
                        ]
                    },
                    "weaknesses": [
                        {"description": [{"lang": "en", "value": "CWE-476"}]}
                    ],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*",
                                            "versionStartIncluding": start_inc,
                                            "versionEndExcluding": end_exc,
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                    "references": [
                        {"url": "https://nginx.org/en/security_advisories.html"},
                        {"url": "javascript:alert(1)"},
                        {"url": "file:///etc/passwd"},
                    ],
                }
            }
        ]
    }


def _sample_kev_payload(cve_id: str = "CVE-2024-7347") -> dict:
    return {
        "catalogVersion": "2026.12.17",
        "vulnerabilities": [
            {
                "cveID": cve_id,
                "vendorProject": "F5",
                "product": "NGINX",
                "dateAdded": "2024-09-01",
                "dueDate": "2024-09-22",
                "requiredAction": "Upgrade NGINX to fixed release.",
                "knownRansomwareCampaignUse": "Unknown",
                "notes": "See vendor advisory.",
            }
        ],
    }


def _sample_epss_payload(
    cve_id: str = "CVE-2024-7347", epss: str = "0.61234", percentile: str = "0.97120"
) -> dict:
    return {
        "status": "OK",
        "data": [
            {
                "cve": cve_id,
                "epss": epss,
                "percentile": percentile,
                "date": "2026-12-16",
            }
        ],
    }


def _sample_cve_org_payload(cve_id: str = "CVE-2024-7347") -> dict:
    return {
        "cveMetadata": {
            "cveId": cve_id,
            "datePublished": "2024-08-14T16:00:00Z",
            "dateUpdated": "2024-08-15T10:00:00Z",
        },
        "containers": {
            "cna": {
                "descriptions": [{"lang": "en", "value": "Official CVE.org summary."}],
                "affected": [
                    {
                        "vendor": "F5",
                        "product": "nginx",
                        "versions": [
                            {
                                "version": "1.25.0",
                                "lessThan": "1.25.4",
                                "status": "affected",
                            }
                        ],
                    }
                ],
                "references": [{"url": "https://example.org/advisory"}],
                "metrics": [
                    {
                        "cvssV3_1": {
                            "version": "3.1",
                            "baseScore": 7.5,
                            "baseSeverity": "HIGH",
                        }
                    }
                ],
            }
        },
    }


def _make_vuln_transport(
    *,
    nvd_status: int = 200,
    kev_status: int = 200,
    epss_status: int = 200,
    cve_org_status: int = 200,
    cve_id: str = "CVE-2024-7347",
    call_counter: dict[str, int] | None = None,
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        host = (request.url.host or "").lower()
        if call_counter is not None:
            call_counter[host] = call_counter.get(host, 0) + 1

        if "nvd.nist.gov" in host:
            if nvd_status != 200:
                return httpx.Response(nvd_status, json={"error": "upstream unavailable"})
            return httpx.Response(200, json=_sample_nvd_payload(cve_id=cve_id))
        if "cisa.gov" in host:
            if kev_status != 200:
                return httpx.Response(kev_status, json={"error": "kev error"})
            return httpx.Response(200, json=_sample_kev_payload(cve_id=cve_id))
        if "first.org" in host:
            if epss_status != 200:
                return httpx.Response(epss_status, json={"error": "epss error"})
            return httpx.Response(200, json=_sample_epss_payload(cve_id=cve_id))
        if "mitre.org" in host:
            if cve_org_status != 200:
                return httpx.Response(cve_org_status, json={"error": "cve.org error"})
            return httpx.Response(200, json=_sample_cve_org_payload(cve_id=cve_id))
        return httpx.Response(404, json={"error": "unknown mock host"})

    return httpx.MockTransport(handler)


def test_parsers_sanitize_descriptions_filter_unsafe_urls_and_preserve_unknowns() -> None:
    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    item = _sample_nvd_payload()["vulnerabilities"][0]
    parsed = parse_nvd_cve_item(item, retrieved_at=now)
    assert parsed is not None
    assert parsed.cve_id == "CVE-2024-7347"
    assert "\x00" not in (parsed.description or "")
    assert parsed.references == ["https://nginx.org/en/security_advisories.html"]
    assert parsed.cvss.score == 7.5
    assert parsed.cvss.severity == "HIGH"
    assert parsed.epss.epss_score is None
    assert parsed.kev.listed is False

    # CVE.org without CVSS preserves UNKNOWN instead of fabricating metrics
    cve_org_no_cvss = _sample_cve_org_payload()
    del cve_org_no_cvss["containers"]["cna"]["metrics"]
    org_rec = parse_cve_org_record(cve_org_no_cvss, retrieved_at=now)
    assert org_rec is not None
    assert org_rec.cvss.score is None
    assert org_rec.cvss.severity == "UNKNOWN"


def test_version_range_matching_and_no_false_positive_confirmed_without_version() -> None:
    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    cve = CveRecord(
        cve_id="CVE-2024-7347",
        affected_vendors=["f5"],
        affected_products=["nginx"],
        affected_ranges=[
            AffectedRange(
                vendor="f5",
                product="nginx",
                version_start_including="1.25.0",
                version_end_excluding="1.25.4",
            )
        ],
        retrieved_at=now,
    )

    assert version_matches_range("1.25.2", cve.affected_ranges[0]) is True
    assert version_matches_range("1.25.4", cve.affected_ranges[0]) is False

    confirmed = SoftwareObservation(
        asset_identifier="example.com",
        vendor="f5",
        product="nginx",
        version="1.25.2",
        evidence_source="http_header",
    )
    res_confirmed = evaluate_cve_match(confirmed, cve)
    assert res_confirmed is not None
    assert res_confirmed[0] == "confirmed_version_match"

    patched = SoftwareObservation(
        asset_identifier="example.com",
        vendor="f5",
        product="nginx",
        version="1.26.0",
        evidence_source="http_header",
    )
    assert evaluate_cve_match(patched, cve) is None

    # Product observed WITHOUT version must NEVER be confirmed_version_match
    no_version = SoftwareObservation(
        asset_identifier="example.com",
        product="nginx",
        version=None,
        evidence_source="http_header",
    )
    res_no_ver = evaluate_cve_match(no_version, cve)
    assert res_no_ver is not None
    assert res_no_ver[0] == "probable_product_match"

    # Weak M8 ASN/DNS hint produces possible_technology_match, never confirmed
    weak_hint = SoftwareObservation(
        asset_identifier="example.com",
        product="nginx",
        version=None,
        evidence_source="m8_hint_asn",
    )
    res_weak = evaluate_cve_match(weak_hint, cve)
    assert res_weak is not None
    assert res_weak[0] == "possible_technology_match"

    # Vendor mismatch prevents false positive
    wrong_vendor = SoftwareObservation(
        asset_identifier="example.com",
        vendor="unrelated_vendor",
        product="nginx",
        version="1.25.2",
        evidence_source="analyst_api",
    )
    assert evaluate_cve_match(wrong_vendor, cve) is None


def test_http_header_extraction_parses_multiple_products() -> None:
    obs = extract_software_from_headers(
        {"Server": "nginx/1.25.2", "X-Powered-By": "OpenSSL/3.0.12"},
        asset_identifier="example.com",
    )
    products = {(o.product, o.version) for o in obs}
    assert ("nginx", "1.25.2") in products
    assert ("openssl", "3.0.12") in products


def test_prioritization_preserves_official_cvss_epss_and_boosts_kev() -> None:
    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    software = SoftwareObservation(
        asset_identifier="example.com",
        vendor="f5",
        product="nginx",
        version="1.25.2",
        evidence_source="http_header",
        asset_importance="high",
    )
    cve_no_kev = CveRecord(
        cve_id="CVE-2024-1111",
        cvss=CvssMetrics(version="3.1", score=8.0, severity="HIGH"),
        epss=EpssMetrics(epss_score=0.5, percentile=0.9),
        kev=KevEntry(listed=False),
        retrieved_at=now,
    )
    cve_kev = cve_no_kev.model_copy(
        update={"kev": KevEntry(listed=True, date_added="2024-09-01")}
    )

    p_no_kev = compute_priority(cve_no_kev, software, "confirmed_version_match")
    p_kev = compute_priority(cve_kev, software, "confirmed_version_match")
    p_possible = compute_priority(cve_kev, software, "possible_technology_match")

    assert cve_no_kev.cvss.score == 8.0
    assert cve_no_kev.epss.epss_score == 0.5
    assert p_kev.delta_priority_score == p_no_kev.delta_priority_score + 20
    assert p_possible.delta_priority_score < p_kev.delta_priority_score


def test_provider_caching_and_ssrf_blocking(tmp_path: Path) -> None:
    async def _run() -> None:
        db = Database(str(tmp_path / "cache.sqlite3"))
        db.initialize()
        repo = VulnerabilityRepository(db)
        counts: dict[str, int] = {}
        transport = _make_vuln_transport(call_counter=counts)

        nvd = NvdClient(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            cache_ttl_seconds=3600,
            vuln_repo=repo,
            transport=transport,
        )
        rec1, st1 = await nvd.get_cve("CVE-2024-7347")
        rec2, st2 = await nvd.get_cve("CVE-2024-7347")
        assert rec1 is not None and rec2 is not None
        assert st1.cached is False
        assert st2.cached is True
        assert counts["services.nvd.nist.gov"] == 1

        # Expired cache is purged cleanly
        repo.purge_expired_cache(now=datetime.now(UTC) + timedelta(hours=2))
        _, st3 = await nvd.get_cve("CVE-2024-7347")
        assert st3.cached is False
        assert counts["services.nvd.nist.gov"] == 2

        # Private / SSRF configurable feed URL fails closed
        ssrf_client = CveOrgClient("http://127.0.0.1:8080/api/cve")
        rec_ssrf, st_ssrf = await ssrf_client.get_cve("CVE-2024-7347")
        assert rec_ssrf is None
        assert st_ssrf.status == "BLOCKED_SSRF"

        # Non-200 provider responses handled gracefully without throwing
        err_kev = CisaKevClient(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            transport=_make_vuln_transport(kev_status=503),
        )
        kev_map, kev_st = await err_kev.get_catalog_map()
        assert kev_map == {}
        assert kev_st.status == "UNAVAILABLE"

        err_epss = FirstEpssClient(
            "https://api.first.org/data/v1/epss",
            transport=_make_vuln_transport(epss_status=500),
        )
        epss_map, epss_st = await err_epss.get_scores(["CVE-2024-7347"])
        assert epss_map == {}
        assert epss_st.status == "UNAVAILABLE"

    asyncio.run(_run())


def test_service_assessment_n8n_failure_isolation_and_telegram_commands(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        vuln_transport = _make_vuln_transport()
        n8n_requests: list[dict] = []

        def failing_n8n_handler(request: httpx.Request) -> httpx.Response:
            n8n_requests.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(500, json={"error": "n8n down"})

        runtime = build_runtime(
            _settings(tmp_path),
            vuln_transport=vuln_transport,
            n8n_transport=httpx.MockTransport(failing_n8n_handler),
        )

        assert runtime.vulnerability_service is not None
        assert runtime.vulnerability_repository is not None

        bot_data = {
            "vulnerability_service": runtime.vulnerability_service,
            "vulnerability_repository": runtime.vulnerability_repository,
            "user_rate_limiter": SlidingWindowRateLimiter(5, window_seconds=60.0),
        }

        # 1. /cve lookup
        progress_cve = SimpleNamespace(edit_text=AsyncMock())
        update_cve = SimpleNamespace(
            effective_user=SimpleNamespace(id=101),
            effective_message=SimpleNamespace(reply_text=AsyncMock(return_value=progress_cve)),
        )
        ctx_cve = SimpleNamespace(
            args=["CVE-2024-7347"], application=SimpleNamespace(bot_data=bot_data)
        )
        await cve_command(update_cve, ctx_cve)
        cve_reply_text = progress_cve.edit_text.call_args.args[0]
        assert "CVE-2024-7347" in cve_reply_text
        assert "CISA KEV: LISTED" in cve_reply_text

        # 2. /vulns assessment (succeeds even when n8n returns HTTP 500)
        progress_vulns = SimpleNamespace(edit_text=AsyncMock())
        update_vulns = SimpleNamespace(
            effective_user=SimpleNamespace(id=101),
            effective_message=SimpleNamespace(
                reply_text=AsyncMock(return_value=progress_vulns)
            ),
        )
        ctx_vulns = SimpleNamespace(
            args=["example.com", "--product", "nginx", "--version", "1.25.2"],
            application=SimpleNamespace(bot_data=bot_data),
        )
        await vulns_command(update_vulns, ctx_vulns)
        vuln_reply_text = progress_vulns.edit_text.call_args.args[0]
        assert "CVE-2024-7347" in vuln_reply_text
        assert "confirmed_version_match" in vuln_reply_text
        assert len(n8n_requests) == 1
        assert n8n_requests[0]["event_type"] == "vulnerability_assessment_completed"
        assert n8n_requests[0]["kev_match_count"] == 1

        # Extract persisted assessment UUID and verify ownership isolation on /vulnreport
        assessments = runtime.vulnerability_repository.get_user_assessment_report
        with runtime.database.connection() as conn:
            aid = conn.execute(
                "SELECT id FROM vulnerability_assessments WHERE telegram_user_id = 101"
            ).fetchone()[0]
        assert assessments(aid, 101) is not None

        # Different Telegram user cannot access user 101's report
        other_reply = AsyncMock()
        update_other = SimpleNamespace(
            effective_user=SimpleNamespace(id=202),
            effective_message=SimpleNamespace(reply_text=other_reply),
        )
        await vulnreport_command(
            update_other,
            SimpleNamespace(args=[aid], application=SimpleNamespace(bot_data=bot_data)),
        )
        assert "available in your history" in other_reply.call_args.args[0]

        # SSRF rejected on /vulns
        ssrf_reply = AsyncMock()
        await vulns_command(
            SimpleNamespace(
                effective_user=SimpleNamespace(id=101),
                effective_message=SimpleNamespace(reply_text=ssrf_reply),
            ),
            SimpleNamespace(
                args=["127.0.0.1"], application=SimpleNamespace(bot_data=bot_data)
            ),
        )
        assert "blocked" in ssrf_reply.call_args.args[0].lower()

    asyncio.run(_run())


def test_api_endpoints_auth_ownership_and_prioritization(tmp_path: Path) -> None:
    runtime = build_runtime(
        _settings(tmp_path),
        vuln_transport=_make_vuln_transport(),
        n8n_transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True})),
    )
    app = create_app(runtime=runtime)
    client = TestClient(app)

    # Unauthenticated returns 401
    unauth = client.get("/vulnerabilities/cve/CVE-2024-7347")
    assert unauth.status_code == 401

    alpha_headers = {"X-API-Key": "alpha-key-1234567890"}
    beta_headers = {"X-API-Key": "beta-key-0987654321"}

    # Authenticated CVE lookup
    cve_res = client.get("/vulnerabilities/cve/CVE-2024-7347", headers=alpha_headers)
    assert cve_res.status_code == 200
    cve_body = cve_res.json()
    assert cve_body["found"] is True
    assert cve_body["cve"]["cvss"]["score"] == 7.5
    assert cve_body["cve"]["kev"]["listed"] is True

    # Invalid CVE returns 400
    bad_cve = client.get("/vulnerabilities/cve/not-a-cve", headers=alpha_headers)
    assert bad_cve.status_code == 400

    # SSRF assessment target returns 400
    ssrf_res = client.post(
        "/vulnerabilities/assess",
        headers=alpha_headers,
        json={"target": "http://169.254.169.254/latest/meta-data"},
    )
    assert ssrf_res.status_code == 400

    # Valid vulnerability assessment with confirmed version + HTTP headers
    assess_res = client.post(
        "/vulnerabilities/assess",
        headers=alpha_headers,
        json={
            "target": "example.com",
            "asset_importance": "critical",
            "http_headers": {"Server": "nginx/1.25.2"},
        },
    )
    assert assess_res.status_code == 200
    report = assess_res.json()
    aid = report["assessment_id"]
    assert report["assessment_status"] == "completed"
    assert report["kev_match_count"] == 1
    assert len(report["findings"]) == 1
    assert report["findings"][0]["match_confidence"] == "confirmed_version_match"

    # Findings & prioritization endpoints work for owner
    findings_res = client.get(
        f"/vulnerabilities/assessments/{aid}/findings?kev_only=true",
        headers=alpha_headers,
    )
    assert findings_res.status_code == 200
    assert findings_res.json()["total"] == 1

    prio_res = client.get(
        f"/vulnerabilities/assessments/{aid}/prioritization",
        headers=alpha_headers,
    )
    assert prio_res.status_code == 200
    prio_item = prio_res.json()["items"][0]
    assert prio_item["official_cvss_score"] == 7.5
    assert prio_item["cisa_kev_listed"] is True
    assert prio_item["priority"]["delta_priority_score"] == 75

    # API ownership isolation: beta key cannot read alpha's report or findings
    assert (
        client.get(
            f"/vulnerabilities/assessments/{aid}", headers=beta_headers
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/vulnerabilities/assessments/{aid}/findings", headers=beta_headers
        ).status_code
        == 404
    )


def test_m10_n8n_workflow_json_is_valid_and_inactive() -> None:
    wf_path = Path(r"C:\DELTA\n8n\workflows\DELTA_MASTER_WORKFLOW.json")
    data = json.loads(wf_path.read_text(encoding="utf-8"))
    assert data["active"] is False
    assert (
        data["name"]
        == "DELTA — Master Security, Intelligence, Monitoring & Telegram Platform"
    )
    nodes = data["nodes"]
    assert len(nodes) >= 50
    webhook = next(
        n
        for n in nodes
        if n["type"] == "n8n-nodes-base.webhook"
        and n["parameters"].get("path") == "delta/vulnerability-event"
    )
    assert webhook["parameters"]["authentication"] == "headerAuth"
    assert webhook["credentials"]["httpHeaderAuth"]["id"] == "REPLACE_AFTER_IMPORT"
    telegram_node = next(n for n in nodes if n["name"] == "Notify DELTA Admin")
    assert telegram_node["credentials"]["telegramApi"]["id"] == "REPLACE_AFTER_IMPORT"
    assert (
        "REPLACE_WITH_ADMIN_TELEGRAM_CHAT_ID"
        in telegram_node["parameters"]["chatId"]
    )


def test_m10_1_adversarial_version_comparison_and_suffixes() -> None:
    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    # Upstream OpenSSL letter patch ordering: 1.1.1 < 1.1.1a < 1.1.1w < 1.1.2
    assert compare_versions("1.1.1", "1.1.1a") == -1
    assert compare_versions("1.1.1a", "1.1.1w") == -1
    assert compare_versions("1.1.1w", "1.1.2") == -1
    # OpenSSH post-patch ordering
    assert compare_versions("8.9", "8.9p1") == -1
    assert compare_versions("8.9p1", "9.0") == -1
    # Pre-release ordering: alpha < beta < rc < final
    assert compare_versions("1.25.0-alpha.1", "1.25.0-beta.1") == -1
    assert compare_versions("1.25.0-beta.1", "1.25.0-rc.1") == -1
    assert compare_versions("1.25.0-rc.1", "1.25.0") == -1
    assert compare_versions("1.25.0-a1", "1.25.0") == -1

    # Distro packaging, epochs, CalVer mismatch, and unknown suffixes must return None (uncertain)
    assert compare_versions("1.25.2-1ubuntu1", "1.25.4") is None
    assert compare_versions("2:1.25.2-1", "1.25.4") is None
    assert compare_versions("1.25.2+deb12u1", "1.25.4") is None
    assert compare_versions("1.25.2.el9", "1.25.4") is None
    assert compare_versions("20240115", "1.25.4") is None
    assert compare_versions("latest", "1.25.4") is None
    assert compare_versions("1.25.2-customxyz", "1.25.4") is None

    # Exact match vs excluded boundary vs multiple ranges
    multi_cve = CveRecord(
        cve_id="CVE-2024-8888",
        affected_vendors=["openssl"],
        affected_products=["openssl"],
        affected_ranges=[
            AffectedRange(
                vendor="openssl",
                product="openssl",
                exact_version="1.1.1a",
            ),
            AffectedRange(
                vendor="openssl",
                product="openssl",
                version_start_including="3.0.0",
                version_end_excluding="3.0.12",
            ),
        ],
        retrieved_at=now,
    )
    assert evaluate_cve_match(
        SoftwareObservation(
            asset_identifier="example.com",
            vendor="openssl",
            product="openssl",
            version="3.0.11",
            evidence_source="analyst_api",
        ),
        multi_cve,
    )[0] == "confirmed_version_match"  # type: ignore[index]
    assert (
        evaluate_cve_match(
            SoftwareObservation(
                asset_identifier="example.com",
                vendor="openssl",
                product="openssl",
                version="3.0.12",
                evidence_source="analyst_api",
            ),
            multi_cve,
        )
        is None
    )
    # Backported Debian OpenSSL stays probable_product_match rather than confirmed or patched
    distro_match = evaluate_cve_match(
        SoftwareObservation(
            asset_identifier="example.com",
            vendor="openssl",
            product="openssl",
            version="3.0.11-1~deb12u2",
            evidence_source="analyst_api",
        ),
        multi_cve,
    )
    assert distro_match is not None
    assert distro_match[0] == "probable_product_match"


def test_m10_1_false_positive_resistance_and_cve_org_cvss_preservation() -> None:
    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    # CVE mentions 'nginx' and 'cloudflare' in description prose ONLY (different affected product)
    prose_cve = CveRecord(
        cve_id="CVE-2024-9001",
        description="Improper proxy handling in custom-proxy when fronted by nginx or cloudflare.",
        affected_vendors=["acme"],
        affected_products=["custom-proxy"],
        affected_ranges=[
            AffectedRange(vendor="acme", product="custom-proxy", version_end_excluding="2.0")
        ],
        retrieved_at=now,
    )
    nginx_obs = SoftwareObservation(
        asset_identifier="example.com",
        product="nginx",
        version="1.25.2",
        evidence_source="http_header",
    )
    assert evaluate_cve_match(nginx_obs, prose_cve) is None

    # Generic proxy headers without recognizable vendor products must produce no findings
    assert (
        extract_software_from_headers(
            {"Via": "1.1 varnish", "X-Custom": "proxy"},
            asset_identifier="example.com",
        )
        == []
    )

    # CVE.org fallback preserves cna CVSS v3.1 metrics, while NVD v2 without baseSeverity
    # maps 10.0 to HIGH (not CRITICAL) and invalid EPSS values stay None.
    org_with_cvss = parse_cve_org_record(
        {
            "cveMetadata": {"cveId": "CVE-2024-7347"},
            "containers": {
                "cna": {
                    "descriptions": [{"lang": "en", "value": "Test summary"}],
                    "metrics": [
                        {
                            "cvssV3_1": {
                                "version": "3.1",
                                "baseScore": 9.8,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            }
                        }
                    ],
                }
            },
        },
        retrieved_at=now,
    )
    assert org_with_cvss is not None
    assert org_with_cvss.cvss.score == 9.8
    assert org_with_cvss.cvss.severity == "CRITICAL"

    v2_item = {
        "cve": {
            "id": "CVE-2014-0160",
            "metrics": {
                "cvssMetricV2": [
                    {"cvssData": {"version": "2.0", "baseScore": 10.0}}
                ]
            },
        }
    }
    parsed_v2 = parse_nvd_cve_item(v2_item, retrieved_at=now)
    assert parsed_v2 is not None
    assert parsed_v2.cvss.version == "2.0"
    assert parsed_v2.cvss.score == 10.0
    assert parsed_v2.cvss.severity == "HIGH"


def test_m10_1_epss_batching_secret_redaction_and_concurrent_assessments(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        # 1. Verify EPSS >30 CVEs batches into 2 requests without dropping IDs
        requested_batches: list[list[str]] = []

        def epss_batch_handler(request: httpx.Request) -> httpx.Response:
            cves = (request.url.params.get("cve") or "").split(",")
            requested_batches.append(cves)
            return httpx.Response(
                200,
                json={
                    "status": "OK",
                    "data": [
                        {"cve": cid, "epss": "0.12", "percentile": "0.55"}
                        for cid in cves
                        if cid
                    ],
                },
            )

        epss_client = FirstEpssClient(
            "https://api.first.org/data/v1/epss",
            transport=httpx.MockTransport(epss_batch_handler),
        )
        many_cves = [f"CVE-2024-{1000 + i}" for i in range(35)]
        scores, st = await epss_client.get_scores(many_cves)
        assert st.status == "SUCCESS"
        assert len(requested_batches) == 2
        assert len(scores) == 35

        # 2. Verify NVD_API_KEY never leaks on HTTP 429 / partial outage & concurrent assessments work
        secret_key = "SUPER-SECRET-NVD-KEY-DO-NOT-LEAK"

        def mixed_handler(request: httpx.Request) -> httpx.Response:
            host = (request.url.host or "").lower()
            if "nvd.nist.gov" in host:
                # Simulate NVD rate limit / failure for lookup while KEV succeeds
                return httpx.Response(
                    429,
                    headers={"Retry-After": "99"},
                    json={"message": f"invalid key {secret_key}"},
                )
            if "cisa.gov" in host:
                return httpx.Response(200, json=_sample_kev_payload())
            if "mitre.org" in host:
                return httpx.Response(200, json=_sample_cve_org_payload())
            return httpx.Response(200, json={"status": "OK", "data": []})

        runtime = build_runtime(
            _settings(tmp_path, nvd_api_key=secret_key),
            vuln_transport=httpx.MockTransport(mixed_handler),
            n8n_transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True})),
        )
        assert runtime.vulnerability_service is not None

        cve_rec, cve_statuses = await runtime.vulnerability_service.lookup_cve("CVE-2024-7347")
        # Independent providers (CVE.org + KEV) still succeed even when NVD returns 429
        assert cve_rec is not None
        assert cve_rec.kev.listed is True
        assert any(s.provider_name == "NVD" and s.status == "RATE_LIMITED" for s in cve_statuses)
        assert secret_key not in json.dumps([s.model_dump(mode="json") for s in cve_statuses])

        # Concurrent target assessments serialize cleanly into SQLite
        reports = await asyncio.gather(
            runtime.vulnerability_service.assess_target(
                "example.com",
                api_identity="concurrent-owner-a",
                software_hints=[
                    SoftwareObservation(
                        asset_identifier="example.com",
                        product="nginx",
                        version="1.25.2",
                        evidence_source="analyst_api",
                    )
                ],
            ),
            runtime.vulnerability_service.assess_target(
                "example.org",
                api_identity="concurrent-owner-b",
            ),
        )
        assert reports[0].assessment_status == "partial"
        assert reports[1].assessment_status == "completed"
        assert reports[1].findings == []
        assert secret_key not in json.dumps([r.model_dump(mode="json") for r in reports])
        assert runtime.vulnerability_repository is not None
        assert (
            runtime.vulnerability_repository.get_api_assessment_report(
                reports[0].assessment_id, "concurrent-owner-b"
            )
            is None
        )

    asyncio.run(_run())


def test_m10_1_missing_m8_tls_no_fabricated_openssl() -> None:
    from core.domain_intel.models import (
        CategorizedFindings,
        DnsIntelligence,
        DomainIntelReport,
        IntelLookupStatus,
        RdapIntelligence,
        TlsIntelligence,
    )
    from core.models import ConfidenceLevel, RiskCategory

    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    report = DomainIntelReport(
        scan_id="scan-1",
        submitted_target="example.com",
        normalized_target="example.com",
        target_type="domain",
        resolved_ips=[],
        dns=DnsIntelligence(
            status=IntelLookupStatus.SUCCESS,
            source="DoH",
            retrieved_at=now,
        ),
        ip_intelligence=[],
        rdap=RdapIntelligence(
            status=IntelLookupStatus.NOT_FOUND,
            retrieved_at=now,
        ),
        tls=TlsIntelligence(
            status=IntelLookupStatus.SUCCESS,
            authorized=True,
            issuer="Sectigo",
            tls_version="TLSv1.0",
            retrieved_at=now,
        ),
        risk_score=10,
        risk_category=RiskCategory.LOW,
        confidence=ConfidenceLevel.MEDIUM,
        findings=CategorizedFindings(),
        risk_explanation="Legacy TLS observed.",
        scan_timestamp=now,
    )
    # Legacy TLS alone must NOT fabricate OpenSSL product observations
    assert extract_software_from_m8_m9(target="example.com", intel_report=report) == []
