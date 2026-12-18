import asyncio
import io
import logging
from typing import Literal
from uuid import UUID

from telegram import Update
from telegram.ext import ContextTypes

from core.report_generator import split_telegram_message
from core.report_storage import ReportStorage, sanitize_filename
from core.reporting import ReportingService, SummaryPeriod
from database.connection import DatabaseError
from database.repository import ScanRepository

logger = logging.getLogger(__name__)

_USAGE_TEXT = (
    "Usage:\n\n"
    "/report <scan_id> - Detailed scan report\n"
    "/report summary [daily|weekly] - Daily or weekly summary\n"
    "/report export [json|csv] - Export your scan history"
)


def _repository(context: ContextTypes.DEFAULT_TYPE) -> ScanRepository | None:
    repository = context.application.bot_data.get("scan_repository")
    return repository if isinstance(repository, ScanRepository) else None


def _reporting_service(context: ContextTypes.DEFAULT_TYPE) -> ReportingService:
    service = context.application.bot_data.get("reporting_service")
    return service if isinstance(service, ReportingService) else ReportingService()


def _report_storage(context: ContextTypes.DEFAULT_TYPE) -> ReportStorage | None:
    storage = context.application.bot_data.get("report_storage")
    return storage if isinstance(storage, ReportStorage) else None


async def _reply_chunks(update: Update, text: str) -> None:
    message = update.effective_message
    if message is None:
        logger.warning("Received a Telegram update without a message.")
        return
    for chunk in split_telegram_message(text):
        await message.reply_text(chunk)


async def _handle_individual_report(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    scan_id_arg: str,
) -> None:
    user = update.effective_user
    repository = _repository(context)
    if user is None:
        await _reply_chunks(update, "Unable to identify your Telegram user.")
        return
    if repository is None:
        await _reply_chunks(update, "Scan history storage is unavailable.")
        return

    try:
        scan_id = str(UUID(scan_id_arg))
    except ValueError:
        await _reply_chunks(
            update,
            "Invalid scan ID. Use /report <scan_id> with a valid scan ID.",
        )
        return

    try:
        record = await asyncio.to_thread(
            repository.get_scan_by_id,
            scan_id,
            user.id,
        )
    except DatabaseError as exc:
        logger.error("Report scan lookup failed (%s).", type(exc).__name__)
        await _reply_chunks(update, "Scan history is temporarily unavailable.")
        return

    if record is None:
        await _reply_chunks(
            update,
            "No scan with that ID is available in your history.",
        )
        return

    reporting = _reporting_service(context)
    report = reporting.build_individual_report(record)
    await _reply_chunks(update, reporting.format_individual_text(report))


async def _handle_summary(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    args: list[str],
) -> None:
    user = update.effective_user
    repository = _repository(context)
    if user is None:
        await _reply_chunks(update, "Unable to identify your Telegram user.")
        return
    if repository is None:
        await _reply_chunks(update, "Scan history storage is unavailable.")
        return

    raw_period = args[0].casefold() if args else "daily"
    if raw_period not in {"daily", "weekly"}:
        await _reply_chunks(update, "Usage: /report summary [daily|weekly]")
        return
    period: SummaryPeriod = "weekly" if raw_period == "weekly" else "daily"

    reporting = _reporting_service(context)
    resolved_period, window_start, window_end = (
        reporting.resolve_summary_window(period)
    )
    try:
        records, _ = await asyncio.to_thread(
            repository.get_user_scans_in_range,
            user.id,
            start_at=window_start,
            end_at=window_end,
            limit=500,
            offset=0,
        )
    except DatabaseError as exc:
        logger.error("Summary lookup failed (%s).", type(exc).__name__)
        await _reply_chunks(update, "Scan history is temporarily unavailable.")
        return

    summary = reporting.build_summary(
        records,
        period=resolved_period,
        period_start=window_start,
        period_end=window_end,
    )
    await _reply_chunks(update, reporting.format_summary_text(summary))


async def _handle_export(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    args: list[str],
) -> None:
    user = update.effective_user
    repository = _repository(context)
    message = update.effective_message
    if message is None:
        return
    if user is None:
        await _reply_chunks(update, "Unable to identify your Telegram user.")
        return
    if repository is None:
        await _reply_chunks(update, "Scan history storage is unavailable.")
        return

    raw_format = args[0].casefold() if args else "json"
    if raw_format not in {"json", "csv"}:
        await _reply_chunks(update, "Usage: /report export [json|csv]")
        return
    ext: Literal["json", "csv"] = "csv" if raw_format == "csv" else "json"

    try:
        records, total = await asyncio.to_thread(
            repository.get_user_scans_in_range,
            user.id,
            limit=500,
            offset=0,
        )
    except DatabaseError as exc:
        logger.error("Export lookup failed (%s).", type(exc).__name__)
        await _reply_chunks(update, "Scan history is temporarily unavailable.")
        return

    reporting = _reporting_service(context)
    content = (
        reporting.export_json(records, total_records=total)
        if ext == "json"
        else reporting.export_csv(records)
    )

    storage = _report_storage(context)
    filename = f"delta_export_tg_{user.id}.{ext}"
    if storage is not None:
        try:
            stored = await asyncio.to_thread(
                storage.store_export,
                content,
                prefix="export",
                owner_tag=f"tg_{user.id}",
                extension=ext,
            )
            filename = sanitize_filename(stored.name)
        except (OSError, ValueError) as exc:
            logger.warning(
                "Telegram report storage skipped (%s).",
                type(exc).__name__,
            )

    reply_document = getattr(message, "reply_document", None)
    if callable(reply_document):
        buffer = io.BytesIO(content.encode("utf-8"))
        buffer.name = filename
        await reply_document(
            document=buffer,
            filename=filename,
            caption=f"DELTA {ext.upper()} export ({len(records)} scan(s)).",
        )
        return

    await _reply_chunks(
        update,
        f"DELTA {ext.upper()} export ({len(records)} scan(s), file: {filename}):\n\n"
        f"{content}",
    )


async def report_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args:
        await _reply_chunks(update, _USAGE_TEXT)
        return

    action = context.args[0].casefold()
    if action == "summary":
        if len(context.args) > 2:
            await _reply_chunks(update, "Usage: /report summary [daily|weekly]")
            return
        await _handle_summary(update, context, context.args[1:])
        return

    if action == "export":
        if len(context.args) > 2:
            await _reply_chunks(update, "Usage: /report export [json|csv]")
            return
        await _handle_export(update, context, context.args[1:])
        return

    if len(context.args) == 1:
        await _handle_individual_report(update, context, context.args[0])
        return

    await _reply_chunks(update, _USAGE_TEXT)
