import asyncio
import logging
from html import escape as html_escape
from uuid import UUID

from telegram import Update
from telegram.ext import ContextTypes

from core.rate_limiter import SlidingWindowRateLimiter
from core.repo_scanner.models import (
    RepoScanReport,
    parse_github_repo_target,
)
from core.repo_scanner.service import (
    RepoScannerService,
    format_telegram_repo_report,
)
from core.report_generator import split_telegram_message
from database.connection import DatabaseError
from database.repo_scanner_repository import RepoScannerRepository

logger = logging.getLogger(__name__)

_REPO_USAGE = (
    "Usage:\n\n"
    "/repo owner/repository\n"
    "/repo https://github.com/owner/repository"
)
_STATUS_USAGE = "Usage:\n\n/repo_status <scan_id>"
_REPORT_USAGE = "Usage:\n\n/repo_report <scan_id>"


async def _reply(
    update: Update, text: str, *, parse_mode: str | None = None
) -> None:
    message = update.effective_message
    if message is None:
        return
    for chunk in split_telegram_message(text):
        await message.reply_text(chunk, parse_mode=parse_mode)


async def repo_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, _REPO_USAGE)
        return

    raw_target = context.args[0].strip()
    try:
        repo_id = parse_github_repo_target(raw_target)
    except ValueError as exc:
        await _reply(update, str(exc))
        return

    service = context.application.bot_data.get("repo_scanner_service")
    if not isinstance(service, RepoScannerService):
        await _reply(update, "GitHub repository scanner service is unavailable.")
        return

    user = update.effective_user
    if user is None:
        await _reply(update, "Unable to identify your Telegram user.")
        return

    rate_limiter = context.application.bot_data.get("user_rate_limiter")
    if isinstance(rate_limiter, SlidingWindowRateLimiter):
        decision = rate_limiter.check_and_consume(user.id)
        if not decision.allowed:
            await _reply(
                update,
                (
                    f"Rate limit exceeded. You can submit up to {decision.limit} "
                    "requests per minute. Please try again in "
                    f"{decision.retry_after_seconds} second(s)."
                ),
            )
            return

    message = update.effective_message
    if message is None:
        return

    progress = await message.reply_text(
        f"Safely inspecting {repo_id.full_name} via GitHub API (static analysis only, zero execution)..."
    )
    try:
        report = await service.scan_repository(
            raw_target, telegram_user_id=user.id
        )
    except ValueError as exc:
        await progress.edit_text(str(exc))
        return
    except Exception as exc:  # noqa: BLE001
        logger.error("Telegram /repo command failed (%s).", type(exc).__name__)
        await progress.edit_text(
            "Repository security scan could not be completed due to an internal error."
        )
        return

    chunks = split_telegram_message(format_telegram_repo_report(report))
    await progress.edit_text(chunks[0], parse_mode="HTML")
    for chunk in chunks[1:]:
        await message.reply_text(chunk, parse_mode="HTML")


async def repo_status_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, _STATUS_USAGE)
        return
    try:
        scan_uuid = str(UUID(context.args[0].strip()))
    except ValueError:
        await _reply(update, _STATUS_USAGE)
        return

    user = update.effective_user
    if user is None:
        await _reply(update, "Unable to identify your Telegram user.")
        return
    storage = context.application.bot_data.get("repo_scanner_repository")
    if not isinstance(storage, RepoScannerRepository):
        await _reply(update, "Repository scan history storage is unavailable.")
        return

    try:
        payload = await asyncio.to_thread(
            storage.get_user_repo_report, scan_uuid, user.id
        )
    except DatabaseError:
        await _reply(update, "Repository scan history is temporarily unavailable.")
        return

    if payload is None:
        await _reply(
            update,
            "No repository scan with that ID is available in your history.",
        )
        return

    report = RepoScanReport(**payload)
    score_val = (
        f"{report.risk_summary.risk_score}/100 ({report.risk_summary.risk_category.value})"
        if report.risk_summary.risk_score is not None
        else f"N/A ({report.risk_summary.risk_category.value})"
    )
    analyzed = sum(1 for f in report.files_inspected if f.analyzed)
    await _reply(
        update,
        (
            "<b>DELTA Repository Scan Status</b>\n"
            f"Scan ID: <code>{html_escape(report.scan_id)}</code>\n"
            f"Repository: <code>{html_escape(report.full_name)}</code>\n"
            f"Status: {html_escape(report.scan_status.upper())}\n"
            f"Risk: {html_escape(score_val)}\n"
            f"Files Analyzed: {analyzed} | Findings: {len(report.findings)} | Masked Secrets: {len(report.secret_summary)} | Dependencies: {len(report.dependencies)}"
        ),
        parse_mode="HTML",
    )


async def repo_report_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, _REPORT_USAGE)
        return
    try:
        scan_uuid = str(UUID(context.args[0].strip()))
    except ValueError:
        await _reply(update, _REPORT_USAGE)
        return

    user = update.effective_user
    if user is None:
        await _reply(update, "Unable to identify your Telegram user.")
        return
    storage = context.application.bot_data.get("repo_scanner_repository")
    if not isinstance(storage, RepoScannerRepository):
        await _reply(update, "Repository scan history storage is unavailable.")
        return

    try:
        payload = await asyncio.to_thread(
            storage.get_user_repo_report, scan_uuid, user.id
        )
    except DatabaseError:
        await _reply(update, "Repository scan history is temporarily unavailable.")
        return

    if payload is None:
        await _reply(
            update,
            "No repository scan with that ID is available in your history.",
        )
        return

    report = RepoScanReport(**payload)
    await _reply(
        update,
        format_telegram_repo_report(report),
        parse_mode="HTML",
    )
