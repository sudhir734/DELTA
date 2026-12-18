import asyncio
import logging
from uuid import UUID

from telegram import Update
from telegram.ext import ContextTypes

from core.domain_intel.network import SsrfBlockedError, validate_intel_target
from core.rate_limiter import SlidingWindowRateLimiter
from core.report_generator import split_telegram_message
from core.vulnerabilities.models import (
    SoftwareObservation,
    VulnerabilityAssessmentReport,
    normalize_cve_id,
)
from core.vulnerabilities.service import (
    VulnerabilityService,
    format_telegram_cve_report,
    format_telegram_vuln_report,
)
from database.connection import DatabaseError
from database.vulnerability_repository import VulnerabilityRepository

logger = logging.getLogger(__name__)

_CVE_USAGE = "Usage:\n\n/cve CVE-2024-3400"
_VULNS_USAGE = (
    "Usage:\n\n"
    "/vulns example.com\n"
    "/vulns example.com --product nginx --version 1.25.3"
)
_REPORT_USAGE = "Usage:\n\n/vulnreport <assessment_id>"


async def _reply(
    update: Update, text: str, *, parse_mode: str | None = None
) -> None:
    message = update.effective_message
    if message is None:
        return
    for chunk in split_telegram_message(text):
        await message.reply_text(chunk, parse_mode=parse_mode)


def _check_rate_limit(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> tuple[bool, int | None, str | None]:
    user = update.effective_user
    if user is None:
        return False, None, "Unable to identify your Telegram user."
    rate_limiter = context.application.bot_data.get("user_rate_limiter")
    if isinstance(rate_limiter, SlidingWindowRateLimiter):
        decision = rate_limiter.check_and_consume(user.id)
        if not decision.allowed:
            return (
                False,
                user.id,
                (
                    f"Rate limit exceeded. You can submit up to {decision.limit} "
                    "requests per minute. Please try again in "
                    f"{decision.retry_after_seconds} second(s)."
                ),
            )
    return True, user.id, None


def _parse_vulns_args(
    args: list[str],
) -> tuple[str, list[SoftwareObservation]] | None:
    if not args:
        return None
    target = args[0].strip()
    if not target or target.startswith("--"):
        return None
    product: str | None = None
    version: str | None = None
    idx = 1
    while idx < len(args):
        token = args[idx].strip()
        if token == "--product" and idx + 1 < len(args):
            product = args[idx + 1].strip()
            idx += 2
        elif token == "--version" and idx + 1 < len(args):
            version = args[idx + 1].strip()
            idx += 2
        else:
            return None
    hints: list[SoftwareObservation] = []
    if product:
        hints.append(
            SoftwareObservation(
                asset_identifier=target,
                product=product,
                version=version or None,
                evidence_source="analyst_telegram",
                evidence_detail="Submitted via /vulns command flags",
            )
        )
    return target, hints


async def cve_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, _CVE_USAGE)
        return

    try:
        cve_id = normalize_cve_id(context.args[0])
    except ValueError:
        await _reply(
            update,
            "Invalid CVE format. Expected format like CVE-2024-3400.",
        )
        return

    service = context.application.bot_data.get("vulnerability_service")
    if not isinstance(service, VulnerabilityService):
        await _reply(update, "Vulnerability intelligence service is unavailable.")
        return

    allowed, _, limit_msg = _check_rate_limit(update, context)
    if not allowed:
        await _reply(update, limit_msg or "Request rejected.")
        return

    message = update.effective_message
    if message is None:
        return

    progress = await message.reply_text(f"Looking up {cve_id} across vulnerability feeds...")
    try:
        record, statuses = await service.lookup_cve(cve_id)
    except Exception as exc:  # noqa: BLE001
        logger.error("Telegram /cve command failed (%s).", type(exc).__name__)
        await progress.edit_text(
            "CVE lookup could not be completed due to an internal error."
        )
        return

    chunks = split_telegram_message(
        format_telegram_cve_report(record, statuses, cve_id)
    )
    await progress.edit_text(chunks[0], parse_mode="HTML")
    for chunk in chunks[1:]:
        await message.reply_text(chunk, parse_mode="HTML")


async def vulns_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    parsed = _parse_vulns_args(list(context.args or []))
    if parsed is None:
        await _reply(update, _VULNS_USAGE)
        return
    target, hints = parsed

    try:
        validate_intel_target(target)
    except SsrfBlockedError:
        await _reply(
            update,
            "Target rejected: private, loopback, or restricted destinations are blocked.",
        )
        return
    except ValueError:
        await _reply(
            update,
            "Invalid target. Please submit a valid public domain, URL, or IP address.",
        )
        return

    service = context.application.bot_data.get("vulnerability_service")
    if not isinstance(service, VulnerabilityService):
        await _reply(update, "Vulnerability intelligence service is unavailable.")
        return

    allowed, user_id, limit_msg = _check_rate_limit(update, context)
    if not allowed:
        await _reply(update, limit_msg or "Request rejected.")
        return

    message = update.effective_message
    if message is None:
        return

    progress = await message.reply_text("Running vulnerability correlation & prioritization...")
    try:
        report = await service.assess_target(
            target,
            telegram_user_id=user_id,
            software_hints=hints or None,
        )
    except SsrfBlockedError:
        await progress.edit_text(
            "Target rejected: private, loopback, or restricted destinations are blocked."
        )
        return
    except ValueError:
        await progress.edit_text(
            "Invalid target. Please submit a valid public domain, URL, or IP address."
        )
        return
    except Exception as exc:  # noqa: BLE001
        logger.error("Telegram /vulns command failed (%s).", type(exc).__name__)
        await progress.edit_text(
            "Vulnerability assessment could not be completed due to an internal error."
        )
        return

    chunks = split_telegram_message(format_telegram_vuln_report(report))
    await progress.edit_text(chunks[0], parse_mode="HTML")
    for chunk in chunks[1:]:
        await message.reply_text(chunk, parse_mode="HTML")


async def vulnreport_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, _REPORT_USAGE)
        return
    try:
        assessment_uuid = str(UUID(context.args[0].strip()))
    except ValueError:
        await _reply(update, _REPORT_USAGE)
        return

    user = update.effective_user
    if user is None:
        await _reply(update, "Unable to identify your Telegram user.")
        return

    repo = context.application.bot_data.get("vulnerability_repository")
    if not isinstance(repo, VulnerabilityRepository):
        await _reply(update, "Vulnerability history storage is unavailable.")
        return

    try:
        payload = await asyncio.to_thread(
            repo.get_user_assessment_report,
            assessment_uuid,
            user.id,
        )
    except DatabaseError:
        await _reply(update, "Vulnerability history is temporarily unavailable.")
        return

    if payload is None:
        await _reply(
            update,
            "No vulnerability assessment with that ID is available in your history.",
        )
        return

    report = VulnerabilityAssessmentReport(**payload)
    await _reply(
        update,
        format_telegram_vuln_report(report),
        parse_mode="HTML",
    )
