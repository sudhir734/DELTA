import json
import sys
from pathlib import Path
from types import ModuleType

from bot.config import Settings
from database.connection import Database

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_supabase_pooler_dsn_and_prepare_threshold_disabled(monkeypatch, tmp_path):
    monkeypatch.setattr("bot.config.load_dotenv", lambda *args, **kwargs: False)
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "unused.sqlite3"))
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql://postgres.projref:UrlSafePw123@aws-0-ap-south-1.pooler.supabase.com:6543/postgres?sslmode=require",
    )
    monkeypatch.setenv("DB_POOL_MIN_SIZE", "1")
    monkeypatch.setenv("DB_POOL_MAX_SIZE", "3")
    monkeypatch.delenv("API_PORT", raising=False)
    monkeypatch.setenv("PORT", "10000")

    settings = Settings.from_env(require_telegram_token=False)
    assert settings.database_url is not None
    assert "pooler.supabase.com:6543" in settings.database_url
    assert "sslmode=require" in settings.database_url
    assert settings.db_pool_min_size == 1
    assert settings.db_pool_max_size == 3
    assert settings.api_port == 10000

    captured: dict[str, object] = {}

    class FakePool:
        def __init__(self, dsn, **kwargs):
            captured["dsn"] = dsn
            captured["kwargs"] = kwargs

        def close(self):
            captured["closed"] = True

    fake_mod = ModuleType("psycopg_pool")
    fake_mod.ConnectionPool = FakePool  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "psycopg_pool", fake_mod)

    db = Database(
        settings.database_url,
        pool_min_size=settings.db_pool_min_size,
        pool_max_size=settings.db_pool_max_size,
    )
    db._get_or_open_pg_pool()
    assert captured["kwargs"]["kwargs"] == {"autocommit": False, "prepare_threshold": None}  # type: ignore[index]
    assert captured["kwargs"]["min_size"] == 1  # type: ignore[index]
    assert captured["kwargs"]["max_size"] == 3  # type: ignore[index]
    db.close()


def test_render_github_pages_and_supabase_configs_are_zero_cost_and_secret_safe():
    render_yaml = (PROJECT_ROOT / "render.yaml").read_text(encoding="utf-8")
    assert "plan: free" in render_yaml
    assert "uvicorn backend.app:create_app --factory --host 0.0.0.0 --port $PORT --workers 1" in render_yaml
    assert "healthCheckPath: /health" in render_yaml
    assert "value: /tmp/delta_reports" in render_yaml
    assert "key: DATABASE_PATH" not in render_yaml
    assert "key: DATABASE_URL" in render_yaml and "sync: false" in render_yaml

    pages_wf = (PROJECT_ROOT / ".github" / "workflows" / "deploy-pages.yml").read_text(encoding="utf-8")
    assert "vars.VITE_API_BASE_URL" in pages_wf
    assert "secrets.VITE_" not in pages_wf
    assert "VITE_BASE_PATH" in pages_wf
    assert "cp dist/index.html dist/404.html" in pages_wf
    assert "actions/deploy-pages" in pages_wf

    ci_wf = (PROJECT_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "pytest tests -v" in ci_wf
    assert "ruff check ." in ci_wf
    assert "validate_n8n_workflows.py" in ci_wf

    vite_cfg = (PROJECT_ROOT / "dashboard" / "vite.config.ts").read_text(encoding="utf-8")
    assert "process.env.VITE_BASE_PATH" in vite_cfg
    assert "sourcemap: false" in vite_cfg

    env_tpl = (PROJECT_ROOT / "deploy" / "m16.render-supabase.env.example").read_text(encoding="utf-8")
    assert "pooler.supabase.com" in env_tpl
    assert "sslmode=require" in env_tpl
    assert "REPORTS_DIR=/tmp/delta_reports" in env_tpl
    assert "API_PORT=" not in env_tpl
    assert "localhost" not in env_tpl
    assert "127.0.0.1" not in env_tpl
    assert "https://sudhirgunnam.app.n8n.cloud/webhook/delta/scan-event" in env_tpl

    dockerignore = (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert ".github/" in dockerignore
    assert "render.yaml" in dockerignore


def test_master_n8n_workflow_timeouts_support_render_free_cold_starts():
    wf = json.loads(
        (PROJECT_ROOT / "n8n" / "workflows" / "DELTA_MASTER_WORKFLOW.json").read_text(
            encoding="utf-8"
        )
    )
    assert wf["active"] is False
    for node in wf["nodes"]:
        if node.get("type") == "n8n-nodes-base.httpRequest":
            timeout = (node.get("parameters") or {}).get("options", {}).get("timeout")
            assert isinstance(timeout, int) and timeout >= 45000
