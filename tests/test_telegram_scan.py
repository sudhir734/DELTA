import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from telegram import Update

from bot.config import Settings
from bot.main import (
    build_application,
    error_handler,
    scan,
    scan_domain,
    scan_ip,
    scan_url,
)
from bot.virustotal import VirusTotalClient
from core.analyzer import AnalysisService
from core.models import ProviderResult, ProviderStatus
from core.rate_limiter import SlidingWindowRateLimiter


class EchoProvider:
    provider_name = "VirusTotal"

    def __init__(self):
        self.calls = []

    async def get_report(self, target_type, target):
        self.calls.append((target_type, target))
        return ProviderResult(
            provider_name=self.provider_name,
            target=target,
            target_type=target_type,
            provider_status=ProviderStatus.SUCCESS,
            malicious=1,
            suspicious=0,
        )


def _update_context(handler_args, service):
    progress = SimpleNamespace(edit_text=AsyncMock())
    message = SimpleNamespace(reply_text=AsyncMock(return_value=progress))
    update = SimpleNamespace(
        effective_message=message,
        effective_user=SimpleNamespace(id=123),
    )
    context = SimpleNamespace(
        args=handler_args,
        application=SimpleNamespace(
            bot_data={"analysis_service": service}
        ),
    )
    return update, context, message, progress


@pytest.mark.parametrize(
    ("handler", "args", "expected_type", "expected_value"),
    [
        (scan, ["https://example.com/path"], "url", "https://example.com/path"),
        (scan_url, ["https://example.com/path"], "url", "https://example.com/path"),
        (scan_domain, ["Example.com"], "domain", "example.com"),
        (scan_ip, ["2001:4860:4860::8888"], "ip", "2001:4860:4860::8888"),
    ],
)
def test_scan_commands_run_analysis_and_replace_progress_message(
    handler, args, expected_type, expected_value
):
    provider = EchoProvider()
    update, context, message, progress = _update_context(
        args, AnalysisService([provider])
    )

    asyncio.run(handler(update, context))

    assert provider.calls == [(expected_type, expected_value)]
    message.reply_text.assert_awaited_once_with(
        "Checking the target with VirusTotal..."
    )
    report = progress.edit_text.await_args.args[0]
    assert "DELTA — CYBERSECURITY INTELLIGENCE REPORT" in report
    assert "Malicious: 1" in report


def test_invalid_specific_target_is_rejected_before_provider_call():
    provider = EchoProvider()
    update, context, message, _ = _update_context(
        ["example.com"], AnalysisService([provider])
    )

    asyncio.run(scan_url(update, context))

    message.reply_text.assert_awaited_once()
    assert "Invalid target" in message.reply_text.await_args.args[0]
    assert provider.calls == []


def test_unconfigured_virustotal_yields_unknown_report_without_crashing():
    service = AnalysisService([VirusTotalClient(None)])
    update, context, _, progress = _update_context(["example.com"], service)

    asyncio.run(scan(update, context))

    report = progress.edit_text.await_args.args[0]
    assert "Risk Category: UNKNOWN" in report
    assert "NOT_CONFIGURED" in report
    assert "Malicious: Unavailable" in report


def test_unexpected_handler_error_is_sanitized_for_user(monkeypatch):
    reply = AsyncMock()
    monkeypatch.setattr("bot.main._reply", reply)
    update = Update(update_id=1)
    context = SimpleNamespace(error=RuntimeError("private implementation detail"))

    asyncio.run(error_handler(update, context))

    reply.assert_awaited_once_with(
        update,
        "Analysis could not be completed because of an internal error.",
    )
    assert "private implementation detail" not in reply.await_args.args[1]


def test_per_user_rate_limit_blocks_scan_before_provider_call():
    provider = EchoProvider()
    limiter = SlidingWindowRateLimiter(1, 60.0)
    service = AnalysisService([provider])

    progress = SimpleNamespace(edit_text=AsyncMock())
    message = SimpleNamespace(reply_text=AsyncMock(return_value=progress))
    user_one_update = SimpleNamespace(
        effective_message=message,
        effective_user=SimpleNamespace(id=101),
    )
    user_two_update = SimpleNamespace(
        effective_message=message,
        effective_user=SimpleNamespace(id=202),
    )
    context = SimpleNamespace(
        args=["example.com"],
        application=SimpleNamespace(
            bot_data={
                "analysis_service": service,
                "user_rate_limiter": limiter,
            }
        ),
    )

    asyncio.run(scan(user_one_update, context))
    asyncio.run(scan(user_one_update, context))
    asyncio.run(scan(user_two_update, context))

    assert len(provider.calls) == 2
    replies = [call.args[0] for call in message.reply_text.await_args_list]
    assert any("Rate limit exceeded" in text for text in replies)


def test_build_application_wires_m4_components(tmp_path):
    settings = Settings(
        telegram_bot_token="123456:test-token",
        max_requests_per_minute=4,
        virustotal_api_key=None,
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "delta.sqlite3",
        n8n_webhook_url=None,
        n8n_webhook_secret=None,
    )

    app = build_application(settings)

    assert isinstance(app.bot_data["analysis_service"], AnalysisService)
    assert isinstance(
        app.bot_data["user_rate_limiter"], SlidingWindowRateLimiter
    )
    assert app.bot_data["user_rate_limiter"].max_requests == 4
    assert app.bot_data["scan_repository"] is not None
    assert app.bot_data["provider_cache_repository"] is not None
