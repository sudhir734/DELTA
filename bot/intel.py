import logging

from telegram import Update
from telegram.ext import ContextTypes

from core.domain_intel.network import SsrfBlockedError, validate_intel_target
from core.domain_intel.service import (
    DomainIntelService,
    format_telegram_intel_report,
)
from core.rate_limiter import SlidingWindowRateLimiter
from core.report_generator import split_telegram_message

logger = logging.getLogger(__name__)

_USAGE = (
    "Usage:\n\n"
    "/intel https://example.com\n"
    "/intel example.com\n"
    "/intel 8.8.8.8\n"
    "/intel example.com --tls  (authorize active TLS check)"
)


async def _reply(update: Update, text: str) -> None:
    message = update.effective_message
    if message is None:
        return
    for chunk in split_telegram_message(text):
        await message.reply_text(chunk)


async def intel_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) > 2:
        await _reply(update, _USAGE)
        return

    raw_target = context.args[0]
    authorize_tls: bool | None = None
    if len(context.args) == 2:
        flag = context.args[1].strip().lower()
        if flag not in {"--tls", "tls"}:
            await _reply(update, _USAGE)
            return
        authorize_tls = True

    try:
        validate_intel_target(raw_target)
    except SsrfBlockedError:
        await _reply(
            update,
            "Target rejected: private, loopback, or restricted destinations are blocked.",
        )
        return
    except ValueError:
        await _reply(
            update,
            "Invalid target. Please submit a valid public URL, domain, or IP address.",
        )
        return

    service = context.application.bot_data.get("domain_intel_service")
    if not isinstance(service, DomainIntelService):
        logger.error("Domain intelligence service is unavailable in bot_data.")
        await _reply(update, "Domain & IP intelligence service is unavailable.")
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
        "Running Domain & IP intelligence analysis..."
    )
    try:
        report = await service.analyze(
            raw_target,
            authorize_active_tls=authorize_tls,
            telegram_user_id=user.id if user is not None else None,
        )
    except SsrfBlockedError:
        await progress.edit_text(
            "Target rejected: private, loopback, or restricted destinations are blocked."
        )
        return
    except ValueError:
        await progress.edit_text(
            "Invalid target. Please submit a valid public URL, domain, or IP address."
        )
        return
    except RuntimeError:
        await progress.edit_text(
            "Domain & IP intelligence service is currently disabled or unavailable."
        )
        return
    except Exception as exc:  # noqa: BLE001 - sanitize unexpected failures
        logger.error(
            "Telegram /intel command failed (%s).",
            type(exc).__name__,
        )
        await progress.edit_text(
            "Domain & IP intelligence analysis could not be completed due to an internal error."
        )
        return

    text = format_telegram_intel_report(report)
    chunks = split_telegram_message(text)
    await progress.edit_text(chunks[0])
    for chunk in chunks[1:]:
        await message.reply_text(chunk)
