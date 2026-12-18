import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from bot.config import Settings
from core.models import (
    AnalysisResult,
    ConfidenceLevel,
    ProviderResult,
    ProviderStatus,
    RiskAssessment,
    RiskCategory,
)
from core.runtime import build_runtime
from database.connection import Database
from database.repository import ScanRepository


def _vt_payload(malicious: int = 0, suspicious: int = 0) -> dict:
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": 40,
                    "undetected": 5,
                    "timeout": 0,
                },
                "reputation": 10 if malicious == 0 else -5,
                "last_analysis_date": 1_760_000_000,
            }
        }
    }


def _make_settings(tmp_path: Path, **overrides) -> Settings:
    defaults = {
        "telegram_bot_token": None,
        "max_requests_per_minute": 5,
        "virustotal_api_key": "vt-secret-test-key",
        "virustotal_timeout_seconds": 10.0,
        "database_path": tmp_path / "delta_api.sqlite3",
        "n8n_webhook_url": None,
        "n8n_webhook_secret": None,
        "virustotal_cache_ttl_seconds": 300.0,
        "virustotal_max_retries": 0,
        "delta_api_keys": ("key-alpha-123456", "key-beta-654321"),
        "api_request_timeout_seconds": 10.0,
        "api_max_request_bytes": 4096,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _build_test_client(
    tmp_path: Path,
    vt_handler,
    **setting_overrides,
) -> tuple[TestClient, object]:
    settings = _make_settings(tmp_path, **setting_overrides)
    runtime = build_runtime(
        settings,
        vt_transport=httpx.MockTransport(vt_handler),
    )
    app = create_app(settings, runtime=runtime)
    return TestClient(app, raise_server_exceptions=False), runtime


def test_health_and_swagger_docs_are_public(tmp_path):
    async def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_vt_payload(), request=request)

    client, _ = _build_test_client(tmp_path, vt_handler)

    health = client.get("/health")
    docs = client.get("/docs")
    openapi = client.get("/openapi.json")

    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert body["app"] == "DELTA"
    assert body["version"] == "0.5.0"
    assert "timestamp" in body
    assert docs.status_code == 200
    assert openapi.status_code == 200
    assert "/scan" in openapi.json()["paths"]


@pytest.mark.parametrize(
    ("method", "path", "json_body"),
    [
        ("GET", "/status", None),
        ("POST", "/scan", {"target": "example.com"}),
        ("GET", "/history", None),
    ],
)
def test_protected_endpoints_reject_missing_and_invalid_keys(
    tmp_path, method, path, json_body
):
    async def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_vt_payload(), request=request)

    client, _ = _build_test_client(tmp_path, vt_handler)

    missing = client.request(method, path, json=json_body)
    invalid = client.request(
        method,
        path,
        json=json_body,
        headers={"X-API-Key": "wrong-key"},
    )
    invalid_bearer = client.request(
        method,
        path,
        json=json_body,
        headers={"Authorization": "Bearer wrong-key"},
    )

    assert missing.status_code == 401
    assert invalid.status_code == 401
    assert invalid_bearer.status_code == 401
    assert "vt-secret-test-key" not in invalid.text


def test_empty_api_keys_config_rejects_all_authenticated_requests(tmp_path):
    async def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_vt_payload(), request=request)

    client, _ = _build_test_client(tmp_path, vt_handler, delta_api_keys=())

    response = client.get("/status", headers={"X-API-Key": ""})
    assert response.status_code == 401


def test_status_endpoint_reports_health_and_never_exposes_secrets(tmp_path):
    async def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_vt_payload(), request=request)

    client, _ = _build_test_client(tmp_path, vt_handler)

    response = client.get(
        "/status",
        headers={"Authorization": "Bearer key-alpha-123456"},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["database"] == "available"
    assert payload["cache"]["enabled"] is True
    assert payload["cache"]["status"] == "available"
    assert payload["providers"][0]["provider_name"] == "VirusTotal"
    assert payload["providers"][0]["configured"] is True
    assert payload["providers"][0]["available"] is True
    text = response.text
    assert "vt-secret-test-key" not in text
    assert "key-alpha-123456" not in text
    assert str(tmp_path) not in text


@pytest.mark.parametrize(
    ("target", "expected_type", "expected_category"),
    [
        ("https://example.com/login", "url", "HIGH"),
        ("example.com", "domain", "HIGH"),
        ("8.8.8.8", "ip", "HIGH"),
    ],
)
def test_scan_endpoint_analyzes_url_domain_and_ip(
    tmp_path, target, expected_type, expected_category
):
    vt_calls = 0

    async def vt_handler(request: httpx.Request) -> httpx.Response:
        nonlocal vt_calls
        vt_calls += 1
        return httpx.Response(
            200, json=_vt_payload(malicious=2), request=request
        )

    client, _ = _build_test_client(tmp_path, vt_handler)

    first = client.post(
        "/scan",
        json={"target": target},
        headers={"X-API-Key": "key-alpha-123456"},
    )
    second = client.post(
        "/scan",
        json={"target": target},
        headers={"X-API-Key": "key-alpha-123456"},
    )

    assert first.status_code == 200
    assert second.status_code == 200
    body = first.json()
    assert body["target"] == target
    assert body["target_type"] == expected_type
    assert body["risk_category"] == expected_category
    assert body["risk_score"] == 85
    assert body["scan_status"] == "completed"
    assert body["persisted"] is True
    assert body["provider_results"][0]["malicious"] == 2
    assert vt_calls == 1  # second call served by M4 SQLite cache


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "not a valid domain",
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.5",
        "http://localhost:8080/admin",
        "http://169.254.169.254/latest/meta-data/",
        "https://example.local/internal",
    ],
)
def test_scan_rejects_invalid_and_ssrf_targets_before_provider_call(
    tmp_path, bad_target
):
    vt_calls = 0

    async def vt_handler(request: httpx.Request) -> httpx.Response:
        nonlocal vt_calls
        vt_calls += 1
        return httpx.Response(200, json=_vt_payload(), request=request)

    client, _ = _build_test_client(tmp_path, vt_handler)

    response = client.post(
        "/scan",
        json={"target": bad_target},
        headers={"X-API-Key": "key-alpha-123456"},
    )

    assert response.status_code in (400, 422)
    assert vt_calls == 0


def test_scan_enforces_request_size_limit(tmp_path):
    async def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_vt_payload(), request=request)

    client, _ = _build_test_client(
        tmp_path, vt_handler, api_max_request_bytes=128
    )

    oversized = client.post(
        "/scan",
        json={"target": "https://example.com/" + ("a" * 300)},
        headers={"X-API-Key": "key-alpha-123456"},
    )
    assert oversized.status_code == 413


def test_scan_enforces_per_api_key_rate_limiting_and_isolation(tmp_path):
    async def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_vt_payload(), request=request)

    client, _ = _build_test_client(
        tmp_path, vt_handler, max_requests_per_minute=2
    )

    r1 = client.post(
        "/scan",
        json={"target": "one.example"},
        headers={"X-API-Key": "key-alpha-123456"},
    )
    r2 = client.post(
        "/scan",
        json={"target": "two.example"},
        headers={"X-API-Key": "key-alpha-123456"},
    )
    r3 = client.post(
        "/scan",
        json={"target": "three.example"},
        headers={"X-API-Key": "key-alpha-123456"},
    )
    other_key = client.post(
        "/scan",
        json={"target": "four.example"},
        headers={"X-API-Key": "key-beta-654321"},
    )

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 429
    assert int(r3.headers["Retry-After"]) >= 1
    assert other_key.status_code == 200


def test_api_history_ownership_pagination_and_telegram_isolation(tmp_path):
    async def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_vt_payload(), request=request)

    client, runtime = _build_test_client(
        tmp_path, vt_handler, max_requests_per_minute=20
    )

    # Seed a Telegram scan in the same database; API keys must never see it.
    tg_repo = ScanRepository(Database(runtime.settings.database_path))
    tg_repo.save_scan(
        999,
        AnalysisResult(
            scan_id="11111111-1111-4111-8111-111111111111",
            scan_time="2026-12-17T08:00:00+00:00",
            target="telegram-only.example",
            target_type="domain",
            provider_results=[
                ProviderResult(
                    provider_name="VirusTotal",
                    target="telegram-only.example",
                    target_type="domain",
                    provider_status=ProviderStatus.SUCCESS,
                    malicious=0,
                    suspicious=0,
                )
            ],
            assessment=RiskAssessment(
                risk_score=10,
                category=RiskCategory.LOW,
                confidence=ConfidenceLevel.LOW,
                reasons=["Zero detections."],
                evidence_summary="Test.",
                missing_sources=[],
            ),
        ),
    )

    alpha_ids = []
    for idx in range(3):
        res = client.post(
            "/scan",
            json={"target": f"alpha-{idx}.example"},
            headers={"X-API-Key": "key-alpha-123456"},
        )
        assert res.status_code == 200
        alpha_ids.append(res.json()["scan_id"])

    beta_res = client.post(
        "/scan",
        json={"target": "beta-only.example"},
        headers={"X-API-Key": "key-beta-654321"},
    )
    beta_id = beta_res.json()["scan_id"]

    page1 = client.get(
        "/history?limit=2&offset=0",
        headers={"X-API-Key": "key-alpha-123456"},
    )
    page2 = client.get(
        "/history?limit=2&offset=2",
        headers={"X-API-Key": "key-alpha-123456"},
    )
    beta_history = client.get(
        "/history",
        headers={"X-API-Key": "key-beta-654321"},
    )

    assert page1.status_code == 200
    assert page1.json()["total"] == 3
    assert len(page1.json()["items"]) == 2
    assert page1.json()["has_more"] is True
    assert len(page2.json()["items"]) == 1
    assert page2.json()["has_more"] is False
    assert beta_history.json()["total"] == 1
    assert beta_history.json()["items"][0]["target"] == "beta-only.example"

    # Cross-owner isolation on single scan endpoint
    assert (
        client.get(
            f"/history/{beta_id}",
            headers={"X-API-Key": "key-alpha-123456"},
        ).status_code
        == 404
    )
    assert (
        client.get(
            "/history/11111111-1111-4111-8111-111111111111",
            headers={"X-API-Key": "key-alpha-123456"},
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/history/{alpha_ids[0]}",
            headers={"X-API-Key": "key-alpha-123456"},
        ).status_code
        == 200
    )
    assert tg_repo.get_user_scan_count(999) == 1


def test_provider_failure_returns_safe_unknown_scan_and_degraded_status(tmp_path):
    async def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, request=request)

    client, _ = _build_test_client(tmp_path, vt_handler)

    scan_res = client.post(
        "/scan",
        json={"target": "outage.example"},
        headers={"X-API-Key": "key-alpha-123456"},
    )
    status_res = client.get(
        "/status",
        headers={"X-API-Key": "key-alpha-123456"},
    )

    assert scan_res.status_code == 200
    scan_body = scan_res.json()
    assert scan_body["scan_status"] == "failed"
    assert scan_body["risk_category"] == "UNKNOWN"
    assert scan_body["risk_score"] is None
    assert scan_body["provider_results"][0]["provider_status"] == "ERROR"

    assert status_res.status_code == 200
    status_body = status_res.json()
    assert status_body["status"] == "degraded"
    assert status_body["providers"][0]["available"] is False


def test_m5_n8n_workflow_json_is_valid_inactive_and_has_placeholders():
    workflow_path = (
        Path(__file__).resolve().parents[1]
        / "n8n"
        / "workflows"
        / "DELTA_MASTER_WORKFLOW.json"
    )
    raw = workflow_path.read_text(encoding="utf-8")
    workflow = json.loads(raw)

    assert (
        workflow["name"]
        == "DELTA — Master Security, Intelligence, Monitoring & Telegram Platform"
    )
    assert workflow["active"] is False

    nodes = {node["name"]: node for node in workflow["nodes"]}
    required_nodes = {
        "M5 API Health Schedule",
        "Check API Health",
        "Check API Status",
        "Validate API Health Response",
        "Is API Healthy?",
        "Record API Health Success",
        "Notify Admin (API Health Alert)",
    }
    assert required_nodes <= set(nodes)
    assert (
        nodes["Check API Status"]["credentials"]["httpHeaderAuth"]["id"]
        == "REPLACE_AFTER_IMPORT"
    )
    assert (
        nodes["Notify Admin (API Health Alert)"]["credentials"]["telegramApi"]["id"]
        == "REPLACE_AFTER_IMPORT"
    )
    assert (
        "REPLACE_WITH_ADMIN_TELEGRAM_CHAT_ID"
        in nodes["Notify Admin (API Health Alert)"]["parameters"]["chatId"]
    )
    for source, mapping in workflow["connections"].items():
        assert source in nodes
        for branch in mapping["main"]:
            for link in branch:
                assert link["node"] in nodes
