import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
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
from database.models import ScanStatus
from database.repository import ScanRepository
from tools.backup_sqlite import backup_database

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _make_settings(tmp_path: Path, **overrides) -> Settings:
    defaults = {
        "telegram_bot_token": None,
        "max_requests_per_minute": 3,
        "virustotal_api_key": "vt-test-key",
        "virustotal_timeout_seconds": 10.0,
        "database_path": tmp_path / "m15_test.sqlite3",
        "reports_dir": tmp_path / "reports",
        "n8n_webhook_url": None,
        "n8n_webhook_secret": None,
        "delta_api_keys": ("regular-api-key-123", "gateway-api-key-456"),
        "delta_gateway_api_keys": ("gateway-api-key-456",),
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_sqlite_thread_local_connection_reuse_and_clean_close(tmp_path):
    db = Database(tmp_path / "pool.sqlite3")
    db.initialize()
    try:
        with db.connection() as conn1:
            id1 = id(conn1)
            with conn1:
                conn1.execute("CREATE TABLE IF NOT EXISTS probe (x INTEGER)")
                conn1.execute("INSERT INTO probe VALUES (42)")
        with db.connection() as conn2:
            assert id(conn2) == id1
            row = conn2.execute("SELECT x FROM probe").fetchone()
            assert row[0] == 42
    finally:
        db.close()

    # Re-opening after explicit close still succeeds cleanly
    assert db.ping() is True
    db.close()


def test_dashboard_sql_aggregates_match_seeded_scans_and_isolate_tenants(tmp_path):
    db = Database(tmp_path / "agg.sqlite3")
    repo = ScanRepository(db)
    repo.initialize()
    now = datetime.now(UTC)

    for idx, (cat, day_offset) in enumerate(
        [
            (RiskCategory.LOW, 0),
            (RiskCategory.LOW, 1),
            (RiskCategory.MEDIUM, 1),
            (RiskCategory.HIGH, 2),
            (RiskCategory.CRITICAL, 0),
            (RiskCategory.UNKNOWN, 3),
        ]
    ):
        repo.save_api_scan(
            "api_owner_a",
            AnalysisResult(
                scan_id=f"scan-a-{idx}",
                target=f"host{idx}.example",
                target_type="domain",
                scan_time=now - timedelta(days=day_offset),
                assessment=RiskAssessment(
                    risk_score=10 * idx if cat != RiskCategory.UNKNOWN else None,
                    category=cat,
                    confidence=ConfidenceLevel.HIGH,
                    reasons=["test"],
                    evidence_summary="test summary",
                    missing_sources=[],
                ),
                provider_results=[
                    ProviderResult(
                        provider_name="virustotal",
                        target=f"host{idx}.example",
                        target_type="domain",
                        provider_status=ProviderStatus.SUCCESS,
                    )
                ],
            ),
            scan_status=ScanStatus.COMPLETED,
        )

    repo.save_api_scan(
        "api_owner_b",
        AnalysisResult(
            scan_id="scan-b-0",
            target="other.example",
            target_type="domain",
            scan_time=now,
            assessment=RiskAssessment(
                risk_score=95,
                category=RiskCategory.CRITICAL,
                confidence=ConfidenceLevel.HIGH,
                reasons=["test"],
                evidence_summary="test summary",
                missing_sources=[],
            ),
            provider_results=[],
        ),
    )

    dist, total, trends, recent = repo.get_api_dashboard_aggregates(
        "api_owner_a",
        window_start=now - timedelta(days=13),
        window_end=now,
        recent_limit=4,
    )
    db.close()

    assert total == 6
    assert dist["LOW"] == 2
    assert dist["MEDIUM"] == 1
    assert dist["HIGH"] == 1
    assert dist["CRITICAL"] == 1
    assert dist["UNKNOWN"] == 1
    assert len(recent) == 4
    assert all(r.api_identity == "api_owner_a" for r in recent)
    assert sum(cnt for _, _, cnt in trends) == 6


def test_http_clients_reuse_pooled_client_and_runtime_aclose_tears_down(tmp_path):
    async def mock_vt(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 10, "undetected": 0, "timeout": 0}}}},
            request=request,
        )

    async def exercise():
        rt = build_runtime(_make_settings(tmp_path), vt_transport=httpx.MockTransport(mock_vt))
        vt_client = rt.virustotal_provider._provider
        await vt_client.fetch_report("domain", "first.example")
        client_ref_1 = vt_client._http_client
        await vt_client.fetch_report("domain", "second.example")
        client_ref_2 = vt_client._http_client
        assert client_ref_1 is not None
        assert client_ref_1 is client_ref_2
        await rt.aclose()
        assert vt_client._http_client is None

    asyncio.run(exercise())


def test_trusted_telegram_gateway_delegation_isolation_and_spoofing_protection(tmp_path):
    async def mock_vt(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 15, "undetected": 0, "timeout": 0}}}},
            request=request,
        )

    settings = _make_settings(tmp_path, max_requests_per_minute=2)
    runtime = build_runtime(settings, vt_transport=httpx.MockTransport(mock_vt))
    app = create_app(settings, runtime=runtime)

    with TestClient(app, raise_server_exceptions=False) as client:
        # Regular key cannot spoof Telegram delegation header
        spoof = client.post(
            "/scan",
            headers={"X-API-Key": "regular-api-key-123", "X-DELTA-Telegram-User-Id": "111111"},
            json={"target": "example.com"},
        )
        assert spoof.status_code == 403

        # Malformed Telegram header rejected cleanly
        bad_hdr = client.post(
            "/scan",
            headers={"X-API-Key": "gateway-api-key-456", "X-DELTA-Telegram-User-Id": "not-an-id"},
            json={"target": "example.com"},
        )
        assert bad_hdr.status_code == 400

        # Gateway isolates Telegram User 111111 vs Telegram User 222222
        r1 = client.post(
            "/scan",
            headers={"X-API-Key": "gateway-api-key-456", "X-DELTA-Telegram-User-Id": "111111"},
            json={"target": "alpha.example"},
        )
        assert r1.status_code == 200
        scan1_id = r1.json()["scan_id"]

        r2 = client.post(
            "/scan",
            headers={"X-API-Key": "gateway-api-key-456", "X-DELTA-Telegram-User-Id": "222222"},
            json={"target": "beta.example"},
        )
        assert r2.status_code == 200

        hist_111 = client.get(
            "/history",
            headers={"X-API-Key": "gateway-api-key-456", "X-DELTA-Telegram-User-Id": "111111"},
        ).json()
        assert [i["target"] for i in hist_111["items"]] == ["alpha.example"]

        # Cross-user lookup denied
        cross = client.get(
            f"/history/{scan1_id}",
            headers={"X-API-Key": "gateway-api-key-456", "X-DELTA-Telegram-User-Id": "222222"},
        )
        assert cross.status_code == 404

        # Rate limit of User 111111 (2/min) does NOT block User 222222
        assert (
            client.post(
                "/scan",
                headers={"X-API-Key": "gateway-api-key-456", "X-DELTA-Telegram-User-Id": "111111"},
                json={"target": "gamma.example"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/scan",
                headers={"X-API-Key": "gateway-api-key-456", "X-DELTA-Telegram-User-Id": "111111"},
                json={"target": "delta.example"},
            ).status_code
            == 429
        )
        assert (
            client.post(
                "/scan",
                headers={"X-API-Key": "gateway-api-key-456", "X-DELTA-Telegram-User-Id": "222222"},
                json={"target": "epsilon.example"},
            ).status_code
            == 200
        )


def test_online_sqlite_backup_and_deployment_manifests(tmp_path):
    db_path = tmp_path / "live.sqlite3"
    db = Database(db_path)
    db.initialize()
    db.close()

    backup_dir = tmp_path / "backups"
    snap = backup_database(db_path, backup_dir, retain_count=2)
    assert snap.exists()
    assert snap.stat().st_size > 0

    # Verify deployment files exist and contain required Cloud Run safety guards
    dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "requirements-prod.txt" in dockerfile
    assert "backend.app:create_app" in dockerfile and "--factory" in dockerfile
    assert "--workers" in dockerfile and "1" in dockerfile
    assert "${PORT:-8080}" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "USER delta" in dockerfile

    dockerignore = (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8")
    for ignored in (".venv/", ".env", "backups/", "data/", "tests/", "docs/"):
        assert ignored in dockerignore

    prod_reqs = (PROJECT_ROOT / "requirements-prod.txt").read_text(encoding="utf-8")
    assert "psycopg[binary]" in prod_reqs
    assert "psycopg-pool" in prod_reqs
    assert "uvicorn" in prod_reqs
    assert "pytest" not in prod_reqs
    assert "ruff" not in prod_reqs

    compose = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "delta_data:/app/data" in compose
    assert "n8n_data:/home/node/.n8n" in compose
    assert "service_healthy" in compose

    prod_env = (PROJECT_ROOT / ".env.production.example").read_text(encoding="utf-8")
    assert "DELTA_GATEWAY_API_KEYS=" in prod_env
    assert "DATABASE_PATH=/app/data/delta.sqlite3" in prod_env


def test_cloud_run_port_environment_fallback(monkeypatch, tmp_path):
    monkeypatch.setattr("bot.config.load_dotenv", lambda *args, **kwargs: False)
    monkeypatch.delenv("API_PORT", raising=False)
    monkeypatch.setenv("PORT", "9090")
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "port_test.sqlite3"))
    s = Settings.from_env(require_telegram_token=False)
    assert s.api_port == 9090

    monkeypatch.setenv("API_PORT", "")
    s_empty = Settings.from_env(require_telegram_token=False)
    assert s_empty.api_port == 9090

    monkeypatch.setenv("API_PORT", "8081")
    s2 = Settings.from_env(require_telegram_token=False)
    assert s2.api_port == 8081
