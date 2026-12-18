from pathlib import Path

import pytest

from bot.config import Settings


def test_settings_load_required_token(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "test-token")
    monkeypatch.setenv("MAX_REQUESTS_PER_MINUTE", "7")
    monkeypatch.setenv("VIRUSTOTAL_TIMEOUT_SECONDS", "3.5")
    monkeypatch.setenv("DATABASE_PATH", "custom/scans.sqlite3")
    monkeypatch.setenv("N8N_WEBHOOK_URL", " https://n8n.example.test/webhook ")
    monkeypatch.setenv("N8N_WEBHOOK_SECRET", " test-shared-secret ")

    settings = Settings.from_env()

    assert settings.telegram_bot_token == "test-token"
    assert settings.max_requests_per_minute == 7
    assert settings.virustotal_timeout_seconds == 3.5
    assert settings.database_path == (
        Path(__file__).resolve().parents[1] / "custom" / "scans.sqlite3"
    )
    assert settings.n8n_webhook_url == "https://n8n.example.test/webhook"
    assert settings.n8n_webhook_secret == "test-shared-secret"


def test_settings_leave_n8n_unconfigured_when_values_are_missing(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "test-token")
    monkeypatch.setenv("N8N_WEBHOOK_URL", "")
    monkeypatch.setenv("N8N_WEBHOOK_SECRET", "")

    settings = Settings.from_env()

    assert settings.n8n_webhook_url is None
    assert settings.n8n_webhook_secret is None


def test_settings_default_database_path_uses_data_directory(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "test-token")
    monkeypatch.setenv("DATABASE_PATH", "")

    settings = Settings.from_env()

    assert settings.database_path == (
        Path(__file__).resolve().parents[1] / "data" / "delta.sqlite3"
    )


def test_settings_reject_missing_token(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "")

    with pytest.raises(ValueError, match="TELEGRAM_BOT_TOKEN"):
        Settings.from_env()


@pytest.mark.parametrize("value", ["0", "-1", "many"])
def test_settings_reject_invalid_request_limit(monkeypatch, value):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "test-token")
    monkeypatch.setenv("MAX_REQUESTS_PER_MINUTE", value)

    with pytest.raises(ValueError, match="MAX_REQUESTS_PER_MINUTE"):
        Settings.from_env()


@pytest.mark.parametrize("value", ["0", "-1", "inf", "invalid"])
def test_settings_reject_invalid_virustotal_timeout(monkeypatch, value):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "test-token")
    monkeypatch.setenv("VIRUSTOTAL_TIMEOUT_SECONDS", value)

    with pytest.raises(ValueError, match="VIRUSTOTAL_TIMEOUT_SECONDS"):
        Settings.from_env()


def test_settings_load_m4_provider_controls_and_defaults(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "test-token")
    monkeypatch.setenv("VIRUSTOTAL_QUOTA_LIMIT", "4")
    monkeypatch.setenv("VIRUSTOTAL_QUOTA_WINDOW_SECONDS", "60")
    monkeypatch.setenv("VIRUSTOTAL_QUOTA_WARNING_RATIO", "0.75")
    monkeypatch.setenv("VIRUSTOTAL_CACHE_TTL_SECONDS", "1800")
    monkeypatch.setenv("VIRUSTOTAL_MAX_CONCURRENCY", "2")
    monkeypatch.setenv("VIRUSTOTAL_MAX_RETRIES", "3")
    monkeypatch.setenv("VIRUSTOTAL_RETRY_BASE_DELAY_SECONDS", "0.5")
    monkeypatch.setenv("VIRUSTOTAL_RETRY_MAX_DELAY_SECONDS", "8")
    monkeypatch.setenv(
        "N8N_PROVIDER_WEBHOOK_URL",
        " https://n8n.example.test/webhook/delta/provider-event ",
    )

    settings = Settings.from_env()

    assert settings.virustotal_quota_limit == 4
    assert settings.virustotal_quota_window_seconds == 60.0
    assert settings.virustotal_quota_warning_ratio == 0.75
    assert settings.virustotal_cache_ttl_seconds == 1800.0
    assert settings.virustotal_max_concurrency == 2
    assert settings.virustotal_max_retries == 3
    assert settings.virustotal_retry_base_delay_seconds == 0.5
    assert settings.virustotal_retry_max_delay_seconds == 8.0
    assert (
        settings.n8n_provider_webhook_url
        == "https://n8n.example.test/webhook/delta/provider-event"
    )


def test_settings_default_quota_limit_is_none(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "test-token")
    monkeypatch.delenv("VIRUSTOTAL_QUOTA_LIMIT", raising=False)

    settings = Settings.from_env()

    assert settings.virustotal_quota_limit is None


def test_settings_reject_invalid_retry_bounds(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "test-token")
    monkeypatch.setenv("VIRUSTOTAL_RETRY_BASE_DELAY_SECONDS", "5")
    monkeypatch.setenv("VIRUSTOTAL_RETRY_MAX_DELAY_SECONDS", "2")

    with pytest.raises(ValueError, match="VIRUSTOTAL_RETRY_MAX_DELAY_SECONDS"):
        Settings.from_env()


def test_settings_load_api_configuration_without_telegram_token(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "")
    monkeypatch.setenv("DELTA_API_KEYS", "key-one, , key-two")
    monkeypatch.setenv("API_HOST", "0.0.0.0")
    monkeypatch.setenv("API_PORT", "8080")
    monkeypatch.setenv("API_MAX_REQUEST_BYTES", "8192")
    monkeypatch.setenv("API_REQUEST_TIMEOUT_SECONDS", "15")
    monkeypatch.setenv("API_CORS_ORIGINS", "https://dashboard.example.test")

    settings = Settings.from_env(require_telegram_token=False)

    assert settings.telegram_bot_token is None
    assert settings.delta_api_keys == ("key-one", "key-two")
    assert settings.api_host == "0.0.0.0"
    assert settings.api_port == 8080
    assert settings.api_max_request_bytes == 8192
    assert settings.api_request_timeout_seconds == 15.0
    assert settings.api_cors_origins == ("https://dashboard.example.test",)


def test_settings_load_reporting_configuration(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "")
    monkeypatch.setenv("REPORTS_DIR", "custom_reports")
    monkeypatch.setenv("REPORT_RETENTION_HOURS", "48")
    monkeypatch.setenv("REPORT_MAX_EXPORT_RECORDS", "250")

    settings = Settings.from_env(require_telegram_token=False)

    assert settings.reports_dir == (
        Path(__file__).resolve().parents[1] / "custom_reports"
    )
    assert settings.report_retention_hours == 48.0
    assert settings.report_max_export_records == 250
