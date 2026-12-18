import json
from collections import deque
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from backend.app import create_app
from bot.config import Settings
from core.runtime import build_runtime
from tools.validate_n8n_workflows import validate_all_workflows

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MASTER_WORKFLOW_REL = "n8n/workflows/DELTA_MASTER_WORKFLOW.json"
MASTER_WORKFLOW_PATH = PROJECT_ROOT / MASTER_WORKFLOW_REL


def _load_master() -> dict:
    return json.loads(MASTER_WORKFLOW_PATH.read_text(encoding="utf-8"))


def test_single_consolidated_master_workflow_exists_and_passes_validator():
    all_jsons = [
        p.relative_to(PROJECT_ROOT).as_posix()
        for p in (PROJECT_ROOT / "n8n").rglob("*.json")
    ]
    assert all_jsons == [MASTER_WORKFLOW_REL]

    report = validate_all_workflows()
    assert report["workflows_scanned"] == 1
    assert report["openapi_route_count"] >= 70
    assert report["summary"]["confirmed_errors"] == 0, report["confirmed_errors"]
    assert report["summary"]["security_warnings"] == 0, report["security_warnings"]
    assert report["summary"]["version_warnings"] == 0, report["version_warnings"]
    assert report["workflows"][0]["active"] is False


def test_master_workflow_is_fully_connected_without_orphans_or_localhost_urls():
    data = _load_master()
    assert data.get("active") is False
    nodes = {n["name"]: n for n in data["nodes"]}
    conns = data["connections"]

    trigger_types = {
        "n8n-nodes-base.telegramTrigger",
        "n8n-nodes-base.scheduleTrigger",
        "n8n-nodes-base.webhook",
        "n8n-nodes-base.errorTrigger",
    }
    triggers = [n["name"] for n in data["nodes"] if n["type"] in trigger_types]
    assert len(triggers) == 15

    visited = set(triggers)
    q = deque(triggers)
    while q:
        cur = q.popleft()
        for branch in conns.get(cur, {}).get("main", []):
            for link in branch:
                tgt = link["node"]
                assert tgt in nodes
                if tgt not in visited:
                    visited.add(tgt)
                    q.append(tgt)
    assert set(nodes) == visited

    for node in data["nodes"]:
        for cred in (node.get("credentials") or {}).values():
            if isinstance(cred, dict):
                assert cred.get("id") == "REPLACE_AFTER_IMPORT"
        if node.get("type") == "n8n-nodes-base.httpRequest":
            url_expr = str(node["parameters"]["url"])
            assert "DELTA_API_BASE_URL" in url_expr
            assert "127.0.0.1" not in url_expr
            assert "localhost" not in url_expr.lower()
            assert node.get("retryOnFail") is True
            assert node.get("maxTries") == 2


def test_master_workflow_routes_all_m1_to_m14_telegram_commands_and_webhooks():
    data = _load_master()
    nodes = {n["name"]: n for n in data["nodes"]}

    assert "Telegram Trigger" in nodes
    assert nodes["Telegram Trigger"]["type"] == "n8n-nodes-base.telegramTrigger"

    router_js = nodes["Authorize & Route Telegram Command"]["parameters"]["jsCode"]
    for cmd in (
        "/start",
        "/help",
        "/scan",
        "/history",
        "/report",
        "/intel",
        "/discover",
        "/cve",
        "/vulns",
        "/repo",
        "/deps",
        "/investigate",
        "/monitor_list",
        "/monitor_add",
        "/monitor_scan",
        "/monitor_alerts",
        "/monitor_ack",
        "/hunt",
        "/overview",
        "/status",
    ):
        assert cmd in router_js

    formatter_js = nodes["Format Unified Telegram Reply"]["parameters"]["jsCode"]
    assert "3900" in formatter_js
    assert "[REDACTED]" in formatter_js

    webhook_paths = {
        n["parameters"]["path"]
        for n in data["nodes"]
        if n["type"] == "n8n-nodes-base.webhook"
    }
    assert webhook_paths == {
        "delta/scan-event",
        "delta/provider-event",
        "delta/security-event",
        "delta/domain-intel-event",
        "delta/discovery-event",
        "delta/vulnerability-event",
        "delta/repo-scan-event",
        "delta/dependency-event",
        "delta/investigation-event",
        "delta/monitoring-event",
    }
    for n in data["nodes"]:
        if n["type"] == "n8n-nodes-base.webhook":
            assert n["parameters"]["authentication"] == "headerAuth"


def test_master_workflow_prevents_feedback_loops_and_covers_error_redaction():
    data = _load_master()
    nodes = {n["name"]: n for n in data["nodes"]}

    assert "Fetch M11 Repo Status GET" in nodes
    assert nodes["Fetch M11 Repo Status GET"]["parameters"]["method"] == "GET"
    assert "Fetch M12 Deps Report GET" in nodes
    assert nodes["Fetch M12 Deps Report GET"]["parameters"]["method"] == "GET"
    assert "Fetch M13 Investigation GET" in nodes
    assert nodes["Fetch M13 Investigation GET"]["parameters"]["method"] == "GET"

    validator_js = nodes["Validate & Normalize Inbound Event"]["parameters"]["jsCode"]
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        assert sev in validator_js

    alert_js = nodes["Evaluate Central Alert Policy"]["parameters"]["jsCode"]
    assert "INSUFFICIENT" in alert_js
    assert "critical_escalate" in alert_js
    assert "high_or_medium" in alert_js
    assert "low_or_suppressed" in alert_js

    err_js = nodes["Classify Error & Quarantine DLQ"]["parameters"]["jsCode"]
    for code in ("400", "401", "403", "404", "422", "429", "500"):
        assert code in err_js
    assert "[REDACTED]" in err_js
    assert "retry-after" in err_js


def test_reporting_api_matches_master_workflow_contracts(tmp_path):
    async def mock_vt(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"attributes": {}}}, request=request)

    settings = Settings(
        telegram_bot_token=None,
        max_requests_per_minute=10,
        virustotal_api_key="test-vt-key",
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "n8n_contract_test.sqlite3",
        reports_dir=tmp_path / "reports",
        n8n_webhook_url=None,
        n8n_webhook_secret=None,
        delta_api_keys=("eco-test-key-123456",),
    )
    runtime = build_runtime(settings, vt_transport=httpx.MockTransport(mock_vt))
    app = create_app(settings, runtime=runtime)
    client = TestClient(app, raise_server_exceptions=False)
    headers = {"X-API-Key": "eco-test-key-123456"}

    for valid_period in ("daily", "weekly"):
        resp = client.get(f"/reports/summary?period={valid_period}", headers=headers)
        assert resp.status_code == 200
        payload = resp.json()
        assert payload["period"] == valid_period
        assert "total_scans" in payload
        assert "by_risk_category" in payload

    assert (
        client.get(
            "/reports/summary?period=weekly&start_date=2026-11-18T00:00:00Z&end_date=2026-12-18T00:00:00Z",
            headers=headers,
        ).status_code
        == 200
    )
    assert client.get("/reports/summary?period=monthly", headers=headers).status_code == 422
    assert client.get("/reports/export?format=json", headers=headers).status_code == 200
    assert client.get("/reports/export?format=csv", headers=headers).status_code == 200
    assert client.get("/reports/export?format=pdf", headers=headers).status_code == 400


def test_prepare_n8n_cloud_workflow_generates_inactive_https_copy_and_rejects_local(tmp_path):
    import pytest

    from tools.prepare_n8n_cloud_workflow import prepare_cloud_workflow

    with pytest.raises(ValueError, match="https"):
        prepare_cloud_workflow("http://delta-api.run.app", output_path=tmp_path / "bad.json")
    with pytest.raises(ValueError, match="localhost"):
        prepare_cloud_workflow("https://localhost:8080", output_path=tmp_path / "bad.json")
    with pytest.raises(ValueError, match="localhost"):
        prepare_cloud_workflow("https://127.0.0.1:8080", output_path=tmp_path / "bad.json")
    with pytest.raises(ValueError, match="private"):
        prepare_cloud_workflow("https://10.0.0.5:8080", output_path=tmp_path / "bad.json")

    out = prepare_cloud_workflow(
        "https://delta-api-demo-el.a.run.app/",
        admin_chat_id="987654321",
        allowed_telegram_ids="111,222",
        report_period="weekly",
        output_path=tmp_path / "DELTA_MASTER_WORKFLOW.cloud.json",
    )
    generated = json.loads(out.read_text(encoding="utf-8"))
    assert generated["active"] is False
    nodes = {n["name"]: n for n in generated["nodes"]}
    assert "https://delta-api-demo-el.a.run.app" in nodes["API Scan"]["parameters"]["url"]
    assert "127.0.0.1" not in nodes["API Scan"]["parameters"]["url"]
    assert nodes["Notify DELTA Admin"]["parameters"]["chatId"] == "=987654321"
    assert "'https://delta-api-demo-el.a.run.app'" in nodes["Authorize & Route Telegram Command"]["parameters"]["jsCode"]
    assert "'111,222'" in nodes["Authorize & Route Telegram Command"]["parameters"]["jsCode"]
    assert "'weekly'" in nodes["Build Report Request"]["parameters"]["jsCode"]
    for node in generated["nodes"]:
        for cred in (node.get("credentials") or {}).values():
            if isinstance(cred, dict):
                assert cred.get("id") == "REPLACE_AFTER_IMPORT"
