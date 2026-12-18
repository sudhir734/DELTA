import asyncio
import logging
from uuid import UUID

from telegram import Update
from telegram.ext import ContextTypes

from core.discovery.models import DiscoveryReport
from core.discovery.service import (
    DiscoveryService,
    format_telegram_discovery_report,
)
from core.discovery.subdomain_collector import normalize_root_domain
from core.domain_intel.network import SsrfBlockedError
from core.rate_limiter import SlidingWindowRateLimiter
from core.report_generator import split_telegram_message
from database.connection import DatabaseError
from database.discovery_repository import DiscoveryRepository

logger = logging.getLogger(__name__)

_USAGE = (
    "Usage:\n\n"
    "/discover example.com\n"
    "/discover example.com --passive  (skip HTML/JS crawl)\n"
    "/discover <discovery_id>       (retrieve a saved report)"
)


async def _reply(update: Update, text: str) -> None:
    message = update.effective_message
    if message is None:
        return
    for chunk in split_telegram_message(text):
        await message.reply_text(chunk)


async def discover_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) > 2:
        await _reply(update, _USAGE)
        return

    first_arg = context.args[0].strip()

    # Check if user requested a previously persisted discovery report by UUID
    try:
        discovery_uuid = str(UUID(first_arg))
    except ValueError:
        discovery_uuid = None

    if discovery_uuid is not None:
        if len(context.args) != 1:
            await _reply(update, _USAGE)
            return
        user = update.effective_user
        repo = context.application.bot_data.get("discovery_repository")
        if user is None:
            await _reply(update, "Unable to identify your Telegram user.")
            return
        if not isinstance(repo, DiscoveryRepository):
            await _reply(update, "Discovery history storage is unavailable.")
            return
        try:
            payload = await asyncio.to_thread(
                repo.get_user_discovery_report,
                discovery_uuid,
                user.id,
            )
        except DatabaseError:
            await _reply(update, "Discovery history is temporarily unavailable.")
            return
        if payload is None:
            await _reply(
                update,
                "No discovery report with that ID is available in your history.",
            )
            return
        report = DiscoveryReport(**payload)
        await _reply(update, format_telegram_discovery_report(report))
        return

    include_crawl = True
    if len(context.args) == 2:
        flag = context.args[1].strip().lower()
        if flag not in {"--passive", "passive"}:
            await _reply(update, _USAGE)
            return
        include_crawl = False

    try:
        normalize_root_domain(first_arg)
    except SsrfBlockedError:
        await _reply(
            update,
            "Target rejected: private, loopback, or restricted destinations are blocked.",
        )
        return
    except ValueError:
        await _reply(
            update,
            "Invalid target. Please submit a valid public domain or URL.",
        )
        return

    service = context.application.bot_data.get("discovery_service")
    if not isinstance(service, DiscoveryService):
        logger.error("Discovery service is unavailable in bot_data.")
        await _reply(update, "Subdomain & URL discovery service is unavailable.")
        return

    rate_limiter = context.application.bot_data.get("user_rate_limiter")
    user = update.effective_user
    if isinstance(rate_limiter, SlidingWindowRateLimiter):
        if user is None:
            await _reply(update, "Unable to identify your Telegram user.")
            return
        decision = rate_limiter.check_and_consume(user.id)
        if not decision.allowed:
            await _reply(
                update,
                f"Rate limit exceeded. You can submit up to {decision.limit} "
                "requests per minute. Please try again in "
                f"{decision.retry_after_seconds} second(s).",
            )
            return

    message = update.effective_message
    if message is None:
        return

    progress = await message.reply_text(
        "Running passive subdomain & URL discovery..."
    )
    try:
        report = await service.discover(
            first_arg,
            include_crawl=include_crawl,
            telegram_user_id=user.id if user is not None else None,
        )
    except SsrfBlockedError:
        await progress.edit_text(
            "Target rejected: private, loopback, or restricted destinations are blocked."
        )
        return
    except ValueError:
        await progress.edit_text(
            "Invalid target. Please submit a valid public domain or URL."
        )
        return
    except RuntimeError:
        await progress.edit_text(
            "Discovery service is currently disabled or unavailable."
        )
        return
    except Exception as exc:  # noqa: BLE001
        logger.error(
            "Telegram /discover command failed (%s).", type(exc).__name__
        )
        await progress.edit_text(
            "Discovery analysis could not be completed due to an internal error."
        )
        return

    chunks = split_telegram_message(format_telegram_discovery_report(report))
    await progress.edit_text(chunks[0])
    for chunk in chunks[1:]:
        await message.reply_text(chunk)
