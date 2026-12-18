import re
from pathlib import Path

from bot.config import Settings

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_settings_accepts_cloud_sql_unix_socket_database_url(monkeypatch, tmp_path):
    monkeypatch.setattr("bot.config.load_dotenv", lambda *args, **kwargs: False)
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "unused.sqlite3"))
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql://delta_app:url_safe_pw@/delta?host=/cloudsql/my-proj:asia-south1:delta-pg",
    )
    monkeypatch.setenv("DB_POOL_MIN_SIZE", "1")
    monkeypatch.setenv("DB_POOL_MAX_SIZE", "5")
    monkeypatch.delenv("API_PORT", raising=False)
    monkeypatch.setenv("PORT", "8080")

    settings = Settings.from_env(require_telegram_token=False)

    assert settings.database_url is not None
    assert "/cloudsql/my-proj:asia-south1:delta-pg" in settings.database_url
    assert settings.db_pool_min_size == 1
    assert settings.db_pool_max_size == 5
    assert settings.api_port == 8080


def test_cloud_build_and_cloud_run_manifests_are_valid_and_secret_safe():
    cloudbuild_text = (PROJECT_ROOT / "deploy" / "cloudbuild.yaml").read_text(encoding="utf-8")
    assert "_REGION: asia-south1" in cloudbuild_text
    assert "_SERVICE: delta-api" in cloudbuild_text
    assert "--file=Dockerfile" in cloudbuild_text
    assert "- ${_REGION}-docker.pkg.dev/${PROJECT_ID}/${_REPO}/${_SERVICE}:${_TAG}" in cloudbuild_text

    service_text = (PROJECT_ROOT / "deploy" / "cloudrun-service.yaml").read_text(encoding="utf-8")
    assert "kind: Service" in service_text
    assert "cloud.googleapis.com/location: asia-south1" in service_text
    assert "run.googleapis.com/cloudsql-instances: REPLACE_PROJECT_ID:asia-south1:delta-pg" in service_text
    assert 'autoscaling.knative.dev/maxScale: "2"' in service_text
    assert "timeoutSeconds: 180" in service_text
    assert "containerPort: 8080" in service_text
    assert "path: /health" in service_text
    assert not re.search(r"name:\s+API_PORT\b", service_text)
    assert "name: delta-database-url" in service_text
    assert "name: delta-api-keys" in service_text
    assert "https://sudhirgunnam.app.n8n.cloud/webhook/delta/scan-event" in service_text
    assert "TELEGRAM_BOT_TOKEN" in service_text
    assert "localhost" not in service_text
    assert "127.0.0.1" not in service_text

    raw_env_example = (PROJECT_ROOT / ".env.cloudrun.example").read_text(encoding="utf-8")
    assert "API_PORT=" not in raw_env_example
    assert "host=/cloudsql/" in raw_env_example
    assert "https://sudhirgunnam.app.n8n.cloud/webhook/delta/scan-event" in raw_env_example
    assert "localhost" not in raw_env_example
    assert "127.0.0.1" not in raw_env_example


def test_cloud_run_cors_allows_configured_dashboard_origin_and_blocks_others(tmp_path):
    from fastapi.testclient import TestClient

    from backend.app import create_app

    settings = Settings(
        telegram_bot_token=None,
        max_requests_per_minute=5,
        virustotal_api_key=None,
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "cors_test.sqlite3",
        reports_dir=tmp_path / "reports",
        n8n_webhook_url=None,
        n8n_webhook_secret=None,
        delta_api_keys=("dash-cors-test-key",),
        api_cors_origins=("https://delta-soc.web.app",),
    )
    app = create_app(settings)
    try:
        client = TestClient(app)
        allowed = client.options(
            "/status",
            headers={
                "Origin": "https://delta-soc.web.app",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "X-API-Key, Content-Type",
            },
        )
        assert allowed.status_code == 200
        assert allowed.headers.get("access-control-allow-origin") == "https://delta-soc.web.app"

        blocked = client.options(
            "/status",
            headers={
                "Origin": "https://untrusted.example.com",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert "access-control-allow-origin" not in blocked.headers
    finally:
        app.state.runtime.database.close()


def test_production_env_dockerfile_vite_and_iam_runbook_hardening():
    dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "REPORTS_DIR=/tmp/delta_reports" in dockerfile
    assert "REPORTS_DIR=/app/reports" not in dockerfile

    dockerignore = (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert "deploy/" in dockerignore

    prod_env = (PROJECT_ROOT / "deploy" / "production.env.example").read_text(encoding="utf-8")
    assert "host=/cloudsql/" in prod_env
    assert "REPORTS_DIR=/tmp/delta_reports" in prod_env
    assert "TELEGRAM_BOT_TOKEN=" in prod_env
    assert "API_PORT=" not in prod_env
    assert "localhost" not in prod_env

    vite_cfg = (PROJECT_ROOT / "dashboard" / "vite.config.ts").read_text(encoding="utf-8")
    assert "sourcemap: false" in vite_cfg

    guide = (PROJECT_ROOT / "docs" / "CLOUD_RUN_DEPLOYMENT_GUIDE.md").read_text(encoding="utf-8")
    assert "roles/cloudsql.client" in guide
    assert "roles/logging.logWriter" in guide
    assert "roles/secretmanager.secretAccessor" in guide
    assert "upsert_secret()" in guide
    assert "gcloud secrets versions add" in guide


def test_security_headers_gateway_isolation_and_dashboard_cloudbuild(tmp_path):
    from fastapi.testclient import TestClient

    from backend.app import create_app

    dash_cb = (PROJECT_ROOT / "deploy" / "cloudbuild-dashboard.yaml").read_text(encoding="utf-8")
    assert "node:22-slim" in dash_cb
    assert "npm test -- --run" in dash_cb
    assert "VITE_API_BASE_URL" in dash_cb

    settings = Settings(
        telegram_bot_token=None,
        max_requests_per_minute=5,
        virustotal_api_key=None,
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "sec_headers.sqlite3",
        reports_dir=tmp_path / "reports",
        n8n_webhook_url=None,
        n8n_webhook_secret=None,
        delta_api_keys=("human-key-1", "gw-key-1"),
        delta_gateway_api_keys=("gw-key-1",),
    )
    app = create_app(settings)
    try:
        client = TestClient(app)

        health = client.get("/health")
        assert health.status_code == 200
        assert health.headers.get("x-content-type-options") == "nosniff"
        assert health.headers.get("x-frame-options") == "DENY"
        assert health.headers.get("referrer-policy") == "no-referrer"
        assert health.headers.get("cache-control") == "no-store"

        # /status rejects missing & invalid keys
        assert client.get("/status").status_code == 401
        assert client.get("/status", headers={"X-API-Key": "wrong-key"}).status_code == 401

        # Non-gateway human key cannot delegate Telegram user IDs (privileged gateway boundary)
        spoof = client.get(
            "/history",
            headers={"X-API-Key": "human-key-1", "X-DELTA-Telegram-User-Id": "1001"},
        )
        assert spoof.status_code == 403

        # Gateway key isolates separate Telegram user IDs
        r1 = client.get(
            "/history",
            headers={"X-API-Key": "gw-key-1", "X-DELTA-Telegram-User-Id": "1001"},
        )
        assert r1.status_code == 200
        assert r1.headers.get("x-content-type-options") == "nosniff"
    finally:
        app.state.runtime.database.close()
