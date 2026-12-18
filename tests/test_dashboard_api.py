import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from backend.app import create_app
from bot.config import Settings
from core.runtime import build_runtime
from database.connection import Database
from database.repository import ScanRepository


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
                "reputation": 5 if malicious == 0 else -10,
                "last_analysis_date": 1_765_000_000,
            }
        }
    }


def test_dashboard_overview_metrics_trends_and_ownership_isolation(tmp_path):
    async def vt_handler(request: httpx.Request) -> httpx.Response:
        malicious = 3 if "bad.example" in request.url.path else 0
        return httpx.Response(
            200, json=_vt_payload(malicious=malicious), request=request
        )

    settings = Settings(
        telegram_bot_token=None,
        max_requests_per_minute=20,
        virustotal_api_key="vt-secret-test-key",
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "m7.sqlite3",
        n8n_webhook_url=None,
        n8n_webhook_secret=None,
        delta_api_keys=("alpha-key-111", "beta-key-222"),
        virustotal_cache_ttl_seconds=300.0,
    )
    runtime = build_runtime(settings, vt_transport=httpx.MockTransport(vt_handler))
    app = create_app(settings, runtime=runtime)
    client = TestClient(app)

    assert client.get("/dashboard/overview").status_code == 401

    # Before any upstream call, provider is configured_unverified, not claimed verified.
    initial_status = client.get(
        "/status", headers={"X-API-Key": "alpha-key-111"}
    ).json()
    assert (
        initial_status["providers"][0]["operational_state"]
        == "configured_unverified"
    )
    assert initial_status["providers"][0]["last_success_at"] is None

    # Submit scans for alpha and beta keys
    assert (
        client.post(
            "/scan",
            json={"target": "good.example"},
            headers={"X-API-Key": "alpha-key-111"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/scan",
            json={"target": "bad.example"},
            headers={"X-API-Key": "alpha-key-111"},
        ).status_code
        == 200
    )
    # Cache hit for good.example
    assert (
        client.post(
            "/scan",
            json={"target": "good.example"},
            headers={"X-API-Key": "alpha-key-111"},
        ).status_code
        == 200
    )
    # Beta key scan must stay isolated from alpha overview
    assert (
        client.post(
            "/scan",
            json={"target": "beta-only.example"},
            headers={"X-API-Key": "beta-key-222"},
        ).status_code
        == 200
    )

    overview = client.get(
        "/dashboard/overview?days=7",
        headers={"X-API-Key": "alpha-key-111"},
    )
    assert overview.status_code == 200
    data = overview.json()
    assert data["total_scans"] == 3
    assert data["safe_count"] == 2
    assert data["malicious_count"] == 1
    assert data["critical_and_high_count"] == 1
    assert len(data["daily_trends"]) == 7
    assert sum(point["total"] for point in data["daily_trends"]) == 3
    assert all(
        scan["target"] != "beta-only.example" for scan in data["recent_scans"]
    )

    provider_status = data["service_status"]["providers"][0]
    assert provider_status["operational_state"] == "verified_operational"
    assert provider_status["last_success_at"] is not None
    assert data["service_status"]["cache"]["hits"] == 1
    assert data["service_status"]["cache"]["misses"] >= 2


def test_history_filtering_by_search_risk_type_and_date(tmp_path):
    async def vt_handler(request: httpx.Request) -> httpx.Response:
        malicious = 3 if "evil.example" in request.url.path else 0
        return httpx.Response(
            200, json=_vt_payload(malicious=malicious), request=request
        )

    settings = Settings(
        telegram_bot_token=None,
        max_requests_per_minute=20,
        virustotal_api_key="vt-secret-test-key",
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "filter.sqlite3",
        n8n_webhook_url=None,
        n8n_webhook_secret=None,
        delta_api_keys=("alpha-key-111",),
    )
    runtime = build_runtime(settings, vt_transport=httpx.MockTransport(vt_handler))
    app = create_app(settings, runtime=runtime)
    client = TestClient(app)

    client.post(
        "/scan",
        json={"target": "evil.example"},
        headers={"X-API-Key": "alpha-key-111"},
    )
    client.post(
        "/scan",
        json={"target": "8.8.8.8"},
        headers={"X-API-Key": "alpha-key-111"},
    )

    # Backdate 8.8.8.8 row in DB to verify date filtering
    db = Database(settings.database_path)
    old_iso = (datetime.now(UTC) - timedelta(days=10)).isoformat()
    with db.connection() as conn, conn:
        conn.execute(
            "UPDATE scans SET created_at = ? WHERE target = ?",
            (old_iso, "8.8.8.8"),
        )
    repo = ScanRepository(db)
    assert repo.get_api_scan_count(
        app.state.authenticator.authenticate("alpha-key-111").identity_id
    ) == 2

    by_search = client.get(
        "/history?search=evil",
        headers={"X-API-Key": "alpha-key-111"},
    ).json()
    assert by_search["total"] == 1
    assert by_search["items"][0]["target"] == "evil.example"

    by_risk = client.get(
        "/history?risk_category=CRITICAL",
        headers={"X-API-Key": "alpha-key-111"},
    ).json()
    assert by_risk["total"] == 1

    by_type = client.get(
        "/history?target_type=IP",
        headers={"X-API-Key": "alpha-key-111"},
    ).json()
    assert by_type["total"] == 1
    assert by_type["items"][0]["target"] == "8.8.8.8"

    today = datetime.now(UTC).date().isoformat()
    by_date = client.get(
        f"/history?start_date={today}&end_date={today}",
        headers={"X-API-Key": "alpha-key-111"},
    ).json()
    assert by_date["total"] == 1
    assert by_date["items"][0]["target"] == "evil.example"


def test_security_events_for_auth_failure_and_rate_limit_authenticate_to_n8n(
    tmp_path,
):
    n8n_requests = []

    async def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_vt_payload(), request=request)

    def n8n_handler(request: httpx.Request) -> httpx.Response:
        n8n_requests.append(request)
        return httpx.Response(202, json={"accepted": True}, request=request)

    settings = Settings(
        telegram_bot_token=None,
        max_requests_per_minute=1,
        virustotal_api_key="vt-secret-test-key",
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "sec.sqlite3",
        n8n_webhook_url="https://n8n.example.test/webhook/delta/scan-event",
        n8n_webhook_secret="shared-sec-webhook-secret",
        delta_api_keys=("alpha-secret-key",),
    )
    runtime = build_runtime(
        settings,
        vt_transport=httpx.MockTransport(vt_handler),
        n8n_transport=httpx.MockTransport(n8n_handler),
    )
    app = create_app(settings, runtime=runtime)
    client = TestClient(app)

    # 1. Invalid key -> 401 + auth_failure security event (without leaking invalid key)
    bad_auth = client.get(
        "/status", headers={"X-API-Key": "attacker-invalid-secret"}
    )
    assert bad_auth.status_code == 401

    # 2. Valid scan followed by rate-limit -> 429 + rate_limit_exceeded event
    assert (
        client.post(
            "/scan",
            json={"target": "one.example"},
            headers={"X-API-Key": "alpha-secret-key"},
        ).status_code
        == 200
    )
    limited = client.post(
        "/scan",
        json={"target": "two.example"},
        headers={"X-API-Key": "alpha-secret-key"},
    )
    assert limited.status_code == 429

    security_events = [
        req for req in n8n_requests if req.url.path.endswith("/delta/security-event")
    ]
    assert len(security_events) == 2
    for req in security_events:
        assert req.headers["x-delta-secret"] == "shared-sec-webhook-secret"
        raw_body = req.content.decode()
        assert "attacker-invalid-secret" not in raw_body
        assert "alpha-secret-key" not in raw_body

    payloads = [json.loads(req.content) for req in security_events]
    assert payloads[0]["event_type"] == "auth_failure"
    assert payloads[0]["status_code"] == 401
    assert payloads[1]["event_type"] == "rate_limit_exceeded"
    assert payloads[1]["status_code"] == 429


def test_m7_n8n_security_workflow_json_is_valid_inactive_and_has_placeholders():
    workflow_path = (
        Path(__file__).resolve().parents[1]
        / "n8n"
        / "workflows"
        / "DELTA_MASTER_WORKFLOW.json"
    )
    workflow = json.loads(workflow_path.read_text(encoding="utf-8"))

    assert workflow["active"] is False

    nodes = {node["name"]: node for node in workflow["nodes"]}
    assert {
        "Receive DELTA Security Event",
        "Validate & Normalize Inbound Event",
        "Is Inbound Event Valid?",
        "Reject Invalid Event Webhook",
        "Evaluate Central Alert Policy",
        "Route Alert Severity",
        "Notify DELTA Admin",
        "Respond Event Accepted",
    } <= set(nodes)
    assert (
        nodes["Receive DELTA Security Event"]["parameters"]["path"]
        == "delta/security-event"
    )
    assert (
        nodes["Receive DELTA Security Event"]["parameters"]["authentication"]
        == "headerAuth"
    )
    assert (
        nodes["Receive DELTA Security Event"]["credentials"]["httpHeaderAuth"]["id"]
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
