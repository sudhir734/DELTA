import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx

from bot.history import (
    history_clear_callback,
    history_command,
    history_page_callback,
)
from bot.main import scan
from core.analyzer import AnalysisService
from core.models import (
    AnalysisResult,
    ConfidenceLevel,
    ProviderResult,
    ProviderStatus,
    RiskAssessment,
    RiskCategory,
)
from database.connection import Database
from database.repository import ScanRepository
from integrations.n8n_client import N8nClient


class EchoProvider:
    provider_name = "VirusTotal"

    async def get_report(self, target_type, target):
        return ProviderResult(
            provider_name=self.provider_name,
            target=target,
            target_type=target_type,
            provider_status=ProviderStatus.SUCCESS,
            malicious=1,
            suspicious=0,
        )


def _analysis(target="example.com"):
    return AnalysisResult(
        scan_id=str(uuid4()),
        scan_time=datetime.now(UTC),
        target=target,
        target_type="domain",
        provider_results=[
            ProviderResult(
                provider_name="VirusTotal",
                target=target,
                target_type="domain",
                provider_status=ProviderStatus.SUCCESS,
                malicious=1,
                suspicious=0,
            )
        ],
        assessment=RiskAssessment(
            risk_score=85,
            category=RiskCategory.HIGH,
            confidence=ConfidenceLevel.LOW,
            reasons=["Mock provider finding."],
            evidence_summary="Mock test evidence.",
            missing_sources=[],
        ),
    )


def _repository(tmp_path):
    repository = ScanRepository(Database(tmp_path / "history.sqlite3"))
    repository.initialize()
    return repository


def test_scan_handler_persists_results_for_telegram_user(tmp_path):
    repository = _repository(tmp_path)
    progress = SimpleNamespace(edit_text=AsyncMock())
    message = SimpleNamespace(reply_text=AsyncMock(return_value=progress))
    update = SimpleNamespace(
        effective_message=message,
        effective_user=SimpleNamespace(id=321),
        callback_query=None,
    )
    context = SimpleNamespace(
        args=["example.com"],
        application=SimpleNamespace(
            bot_data={
                "analysis_service": AnalysisService([EchoProvider()]),
                "scan_repository": repository,
            }
        ),
    )

    asyncio.run(scan(update, context))

    records = repository.get_user_scan_history(321)
    assert len(records) == 1
    assert records[0].target == "example.com"
    assert records[0].provider_results[0].malicious == 1
    assert "History: saved." in progress.edit_text.await_args.args[0]


def test_scan_handler_reports_database_failure_without_crashing(tmp_path):
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("test", encoding="utf-8")
    repository = ScanRepository(Database(blocker / "history.sqlite3"))
    requests = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(202, request=request)

    n8n_client = N8nClient(
        "https://n8n.example.test/webhook",
        "test-shared-secret",
        transport=httpx.MockTransport(handle),
    )
    progress = SimpleNamespace(edit_text=AsyncMock())
    message = SimpleNamespace(reply_text=AsyncMock(return_value=progress))
    update = SimpleNamespace(
        effective_message=message,
        effective_user=SimpleNamespace(id=321),
    )
    context = SimpleNamespace(
        args=["example.com"],
        application=SimpleNamespace(
            bot_data={
                "analysis_service": AnalysisService([EchoProvider()]),
                "scan_repository": repository,
                "n8n_client": n8n_client,
            }
        ),
    )

    asyncio.run(scan(update, context))

    report = progress.edit_text.await_args.args[0]
    assert "Risk Category: HIGH" in report
    assert "History: not saved because storage is unavailable." in report
    assert requests == []


def test_scan_persists_history_when_n8n_is_unavailable(tmp_path, caplog):
    repository = _repository(tmp_path)

    def fail_connection(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("private connection detail", request=request)

    n8n_client = N8nClient(
        "https://n8n.example.test/webhook",
        "test-shared-secret",
        transport=httpx.MockTransport(fail_connection),
    )
    progress = SimpleNamespace(edit_text=AsyncMock())
    message = SimpleNamespace(reply_text=AsyncMock(return_value=progress))
    update = SimpleNamespace(
        effective_message=message,
        effective_user=SimpleNamespace(id=321),
    )
    context = SimpleNamespace(
        args=["example.com"],
        application=SimpleNamespace(
            bot_data={
                "analysis_service": AnalysisService([EchoProvider()]),
                "scan_repository": repository,
                "n8n_client": n8n_client,
            }
        ),
    )

    asyncio.run(scan(update, context))

    assert repository.get_user_scan_count(321) == 1
    report = progress.edit_text.await_args.args[0]
    assert "History: saved." in report
    assert "n8n received" not in report
    assert "n8n webhook request failed (ConnectError)." in caplog.text
    assert "private connection detail" not in caplog.text
    assert "test-shared-secret" not in caplog.text


def test_history_detail_is_not_available_to_another_user(tmp_path):
    repository = _repository(tmp_path)
    saved = repository.save_scan(321, _analysis())
    message = SimpleNamespace(reply_text=AsyncMock())
    update = SimpleNamespace(
        effective_message=message,
        effective_user=SimpleNamespace(id=654),
    )
    context = SimpleNamespace(
        args=[saved.id],
        application=SimpleNamespace(bot_data={"scan_repository": repository}),
        user_data={},
    )

    asyncio.run(history_command(update, context))

    reply = message.reply_text.await_args.args[0]
    assert "No scan with that ID" in reply
    assert "example.com" not in reply


def test_history_command_shows_latest_ten_with_bound_pagination(tmp_path):
    repository = _repository(tmp_path)
    for _ in range(12):
        repository.save_scan(321, _analysis())
    message = SimpleNamespace(reply_text=AsyncMock())
    update = SimpleNamespace(
        effective_message=message,
        effective_user=SimpleNamespace(id=321),
        callback_query=None,
    )
    context = SimpleNamespace(
        args=[],
        application=SimpleNamespace(bot_data={"scan_repository": repository}),
        user_data={},
    )

    asyncio.run(history_command(update, context))

    reply, = message.reply_text.await_args.args
    keyboard = message.reply_text.await_args.kwargs["reply_markup"]
    assert reply.count("ID: ") == 10
    assert keyboard.inline_keyboard[0][0].callback_data.startswith(
        "history_page:321:"
    )


def test_history_pagination_callback_cannot_be_used_by_another_user():
    query = SimpleNamespace(
        data="history_page:321:2",
        answer=AsyncMock(),
        edit_message_text=AsyncMock(),
    )
    update = SimpleNamespace(
        callback_query=query,
        effective_user=SimpleNamespace(id=654),
    )
    context = SimpleNamespace(
        application=SimpleNamespace(bot_data={}),
        user_data={},
    )

    asyncio.run(history_page_callback(update, context))

    query.answer.assert_awaited_once_with(
        "This history belongs to another user.",
        show_alert=True,
    )
    query.edit_message_text.assert_not_awaited()


def test_confirmed_history_clear_only_deletes_requesting_users_records(
    tmp_path,
):
    repository = _repository(tmp_path)
    repository.save_scan(321, _analysis())
    repository.save_scan(321, _analysis())
    repository.save_scan(654, _analysis("other.example"))
    message = SimpleNamespace(reply_text=AsyncMock())
    update = SimpleNamespace(
        effective_message=message,
        effective_user=SimpleNamespace(id=321),
    )
    context = SimpleNamespace(
        args=["clear"],
        application=SimpleNamespace(bot_data={"scan_repository": repository}),
        user_data={},
    )

    asyncio.run(history_command(update, context))

    keyboard = message.reply_text.await_args.kwargs["reply_markup"]
    callback_data = keyboard.inline_keyboard[0][0].callback_data
    assert callback_data == "history_clear:321:confirm"
    query = SimpleNamespace(
        data=callback_data,
        answer=AsyncMock(),
        edit_message_text=AsyncMock(),
    )
    clear_update = SimpleNamespace(
        callback_query=query,
        effective_user=SimpleNamespace(id=321),
    )

    asyncio.run(history_clear_callback(clear_update, context))

    assert repository.get_user_scan_count(321) == 0
    assert repository.get_user_scan_count(654) == 1
    query.edit_message_text.assert_awaited_once_with(
        "Cleared 2 scan(s) from your history."
    )
