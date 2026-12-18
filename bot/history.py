import asyncio
import logging
from datetime import UTC
from uuid import UUID

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import ContextTypes

from core.models import AnalysisResult
from core.report_generator import split_telegram_message
from database.connection import DatabaseError
from database.repository import ScanRepository
from integrations.n8n_client import N8nClient

logger = logging.getLogger(__name__)


def _repository(context: ContextTypes.DEFAULT_TYPE) -> ScanRepository | None:
    repository = context.application.bot_data.get("scan_repository")
    return repository if isinstance(repository, ScanRepository) else None


async def save_scan_history(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    analysis: AnalysisResult,
) -> str:
    repository = _repository(context)
    user = update.effective_user
    if repository is None:
        return "History: not saved because storage is unavailable."
    if user is None:
        return "History: not saved because the Telegram user is unavailable."
    try:
        saved_scan = await asyncio.to_thread(
            repository.save_scan,
            user.id,
            analysis,
        )
    except DatabaseError as exc:
        logger.error(
            "Scan history persistence failed (%s).",
            type(exc).__name__,
        )
        return "History: not saved because storage is unavailable."

    n8n_client = context.application.bot_data.get("n8n_client")
    if isinstance(n8n_client, N8nClient):
        await n8n_client.send_scan_completed(saved_scan)
    return "History: saved. View it with /history."


def _history_keyboard(
    page: int,
    pages: int,
    user_id: int,
) -> InlineKeyboardMarkup | None:
    buttons = []
    if page > 1:
        buttons.append(
            InlineKeyboardButton(
                "Previous",
                callback_data=f"history_page:{user_id}:{page - 1}",
            )
        )
    if page < pages:
        buttons.append(
            InlineKeyboardButton(
                "Next",
                callback_data=f"history_page:{user_id}:{page + 1}",
            )
        )
    return InlineKeyboardMarkup([buttons]) if buttons else None


def _history_page_text(records, page: int, pages: int, total: int) -> str:
    if total == 0:
        return "You have no saved scans yet."
    lines = [
        f"Your scan history - page {page}/{pages} ({total} scans)",
        "Use /history <scan_id> for provider details.",
        "",
    ]
    for record in records:
        target = record.target
        if len(target) > 140:
            target = f"{target[:137]}..."
        timestamp = record.created_at.astimezone(UTC).strftime(
            "%Y-%m-%d %H:%M UTC"
        )
        lines.extend(
            [
                (
                    f"{target} ({record.target_type}) - "
                    f"{record.risk_category.value} - {timestamp}"
                ),
                f"ID: {record.id}",
            ]
        )
    return "\n".join(lines)


def _history_detail_text(record) -> str:
    score = (
        str(record.risk_score)
        if record.risk_score is not None
        else "Unavailable"
    )
    confidence = (
        record.confidence.value if record.confidence is not None else "Unavailable"
    )
    lines = [
        "DELTA - SAVED SCAN DETAILS",
        f"Scan ID: {record.id}",
        f"Target: {record.target}",
        f"Target Type: {record.target_type}",
        f"Scan Status: {record.scan_status.value}",
        f"Risk Category: {record.risk_category.value}",
        f"Risk Score: {score}/100",
        f"Confidence: {confidence}",
        f"Created: {record.created_at.astimezone(UTC).isoformat()}",
        "",
        "Provider Results:",
    ]
    if not record.provider_results:
        lines.append("No provider results were stored.")
    for result in record.provider_results:
        lines.extend(
            [
                f"{result.provider_name} - {result.provider_status.value}",
                f"Malicious: {result.malicious if result.malicious is not None else 'Unavailable'}",
                f"Suspicious: {result.suspicious if result.suspicious is not None else 'Unavailable'}",
                f"Harmless: {result.harmless if result.harmless is not None else 'Unavailable'}",
                f"Undetected: {result.undetected if result.undetected is not None else 'Unavailable'}",
                f"Reputation: {result.reputation if result.reputation is not None else 'Unavailable'}",
                f"Last Analysis: {result.last_analysis_date.astimezone(UTC).isoformat() if result.last_analysis_date is not None else 'Unavailable'}",
                "",
            ]
        )
    return "\n".join(lines)


async def _reply_with_keyboard(
    update: Update,
    text: str,
    reply_markup: InlineKeyboardMarkup | None = None,
) -> None:
    message = update.effective_message
    if message is None:
        logger.warning("Received a Telegram update without a message.")
        return
    chunks = split_telegram_message(text)
    for index, chunk in enumerate(chunks):
        markup = reply_markup if index == len(chunks) - 1 else None
        await message.reply_text(chunk, reply_markup=markup)


async def _reply(update: Update, text: str) -> None:
    await _reply_with_keyboard(update, text)


async def _show_history_page(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    page: int,
    *,
    edit_message: bool = False,
) -> None:
    user = update.effective_user
    repository = _repository(context)
    query = update.callback_query
    pages = 1
    keyboard = None
    if user is None:
        text = "Unable to identify your Telegram user."
    elif repository is None:
        text = "Scan history storage is unavailable."
    else:
        try:
            total = await asyncio.to_thread(
                repository.get_user_scan_count, user.id
            )
            pages = max(1, (total + 9) // 10)
            if page < 1 or page > pages:
                text = f"Page must be between 1 and {pages}."
            else:
                records = await asyncio.to_thread(
                    repository.get_user_scan_history,
                    user.id,
                    limit=10,
                    offset=(page - 1) * 10,
                )
                text = _history_page_text(records, page, pages, total)
                keyboard = _history_keyboard(page, pages, user.id)
        except DatabaseError as exc:
            logger.error(
                "Scan history lookup failed (%s).",
                type(exc).__name__,
            )
            text = "Scan history is temporarily unavailable."

    if edit_message and query is not None:
        await query.edit_message_text(text, reply_markup=keyboard)
    else:
        await _reply_with_keyboard(update, text, keyboard)


async def _show_scan_detail(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    scan_id: str,
) -> None:
    user = update.effective_user
    repository = _repository(context)
    if user is None:
        await _reply(update, "Unable to identify your Telegram user.")
        return
    if repository is None:
        await _reply(update, "Scan history storage is unavailable.")
        return
    try:
        record = await asyncio.to_thread(
            repository.get_scan_by_id,
            scan_id,
            user.id,
        )
    except DatabaseError as exc:
        logger.error("Scan detail lookup failed (%s).", type(exc).__name__)
        await _reply(update, "Scan history is temporarily unavailable.")
        return
    if record is None:
        await _reply(update, "No scan with that ID is available in your history.")
        return
    await _reply_with_keyboard(update, _history_detail_text(record))


async def history_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if len(context.args) > 1:
        await _reply(update, "Usage: /history [page | scan_id | clear]")
        return
    if not context.args:
        await _show_history_page(update, context, 1)
        return

    argument = context.args[0]
    if argument.casefold() == "clear":
        user = update.effective_user
        if user is None:
            await _reply(update, "Unable to identify your Telegram user.")
            return
        context.user_data["history_clear_pending"] = True
        keyboard = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton(
                        "Confirm clear",
                        callback_data=f"history_clear:{user.id}:confirm",
                    ),
                    InlineKeyboardButton(
                        "Cancel",
                        callback_data=f"history_clear:{user.id}:cancel",
                    ),
                ]
            ]
        )
        await _reply_with_keyboard(
            update,
            "Clear all of your saved scans? This cannot be undone.",
            keyboard,
        )
        return
    if argument.isdecimal():
        page = int(argument)
        if page < 1 or page > 100_000:
            await _reply(update, "History page must be between 1 and 100000.")
            return
        await _show_history_page(update, context, page)
        return
    try:
        scan_id = str(UUID(argument))
    except ValueError:
        await _reply(
            update,
            "Invalid scan ID. Use a valid scan ID from your history.",
        )
        return
    await _show_scan_detail(update, context, scan_id)


async def history_page_callback(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    query = update.callback_query
    user = update.effective_user
    if query is None:
        return
    try:
        _prefix, owner_id, page_text = query.data.split(":")
        page = int(page_text)
    except (AttributeError, ValueError):
        await query.edit_message_text("Invalid history page.")
        return
    if user is None or str(user.id) != owner_id:
        await query.answer("This history belongs to another user.", show_alert=True)
        return
    await query.answer()
    await _show_history_page(update, context, page, edit_message=True)


async def history_clear_callback(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    query = update.callback_query
    user = update.effective_user
    if query is None:
        return
    try:
        _prefix, owner_id, action = query.data.split(":")
    except (AttributeError, ValueError):
        await query.edit_message_text("Invalid history confirmation.")
        return
    if user is None or str(user.id) != owner_id:
        await query.answer("This confirmation belongs to another user.", show_alert=True)
        return
    await query.answer()
    if not context.user_data.pop("history_clear_pending", False):
        await query.edit_message_text("This history confirmation has expired.")
        return
    if action == "cancel":
        await query.edit_message_text("History clear cancelled.")
        return
    if action != "confirm":
        await query.edit_message_text("Invalid history confirmation.")
        return

    repository = _repository(context)
    if repository is None:
        await query.edit_message_text("Scan history storage is unavailable.")
        return
    try:
        deleted_count = await asyncio.to_thread(
            repository.clear_user_scan_history,
            user.id,
        )
    except DatabaseError as exc:
        logger.error("History clear failed (%s).", type(exc).__name__)
        await query.edit_message_text(
            "Your history could not be cleared because storage is unavailable."
        )
        return
    await query.edit_message_text(
        f"Cleared {deleted_count} scan(s) from your history."
    )
