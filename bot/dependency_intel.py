import asyncio
import logging
from html import escape as html_escape
from uuid import UUID

from telegram import Update
from telegram.ext import ContextTypes

from core.dependency_intel.models import DependencyIntelReport
from core.dependency_intel.service import (
    DependencyIntelService,
    format_telegram_dependency_report,
)
from core.rate_limiter import SlidingWindowRateLimiter
from core.repo_scanner.models import parse_github_repo_target
from core.report_generator import split_telegram_message
from database.connection import DatabaseError
from database.dependency_repository import DependencyRepository

logger = logging.getLogger(__name__)

_DEPS_USAGE = (
    "Usage:\n\n"
    "/deps owner/repository\n"
    "/deps https://github.com/owner/repository"
)
_SUPPLYCHAIN_USAGE = (
    "Usage:\n\n"
    "/supplychain owner/repository\n"
    "/supplychain https://github.com/owner/repository"
)
_STATUS_USAGE = "Usage:\n\n/deps_status <scan_id>"
_REPORT_USAGE = "Usage:\n\n/deps_report <scan_id>"
_VULNS_USAGE = "Usage:\n\n/deps_vulns <scan_id>"
_SECRETS_USAGE = "Usage:\n\n/deps_secrets <scan_id>"


async def _reply(
    update: Update, text: str, *, parse_mode: str | None = None
) -> None:
    message = update.effective_message
    if message is None:
        return
    for chunk in split_telegram_message(text):
        await message.reply_text(chunk, parse_mode=parse_mode)


async def _load_owned_scan(
    update: Update, context: ContextTypes.DEFAULT_TYPE, usage: str
) -> DependencyIntelReport | None:
    if not context.args or len(context.args) != 1:
        await _reply(update, usage)
        return None
    try:
        scan_uuid = str(UUID(context.args[0].strip()))
    except ValueError:
        await _reply(update, usage)
        return None

    user = update.effective_user
    if user is None:
        await _reply(update, "Unable to identify your Telegram user.")
        return None

    repo = context.application.bot_data.get("dependency_repository")
    if not isinstance(repo, DependencyRepository):
        await _reply(update, "Dependency scan history storage is unavailable.")
        return None

    try:
        payload = await asyncio.to_thread(repo.get_user_report, scan_uuid, user.id)
    except DatabaseError as exc:
        logger.error("Failed loading M12 scan (%s).", type(exc).__name__)
        await _reply(update, "Dependency scan storage is temporarily unavailable.")
        return None

    if payload is None:
        await _reply(
            update,
            "No dependency intelligence scan with that ID was found for your Telegram account.",
        )
        return None

    return DependencyIntelReport(**payload)


async def _run_repo_dep_scan(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    usage: str,
    *,
    mode: str,
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, usage)
        return
    raw_target = context.args[0].strip()
    try:
        repo_id = parse_github_repo_target(raw_target)
    except ValueError as exc:
        await _reply(update, str(exc))
        return

    service = context.application.bot_data.get("dependency_intel_service")
    if not isinstance(service, DependencyIntelService):
        await _reply(update, "Dependency intelligence service is unavailable.")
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
        f"Analyzing dependencies, secrets & supply-chain signals for {repo_id.full_name} (read-only)..."
    )
    try:
        report = await service.scan_repository(
            raw_target,
            telegram_user_id=user.id,
        )
    except ValueError as exc:
        await progress.edit_text(str(exc))
        return
    except Exception as exc:  # noqa: BLE001
        logger.error("Telegram /%s failed (%s).", mode, type(exc).__name__)
        await progress.edit_text(
            "Dependency intelligence scan could not be completed due to an internal error."
        )
        return

    if mode == "supplychain":
        text = _format_supply_chain_telegram(report)
    else:
        text = format_telegram_dependency_report(report)

    chunks = split_telegram_message(text)
    await progress.edit_text(chunks[0], parse_mode="HTML")
    for chunk in chunks[1:]:
        await message.reply_text(chunk, parse_mode="HTML")


async def deps_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    await _run_repo_dep_scan(update, context, _DEPS_USAGE, mode="deps")


async def supplychain_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    await _run_repo_dep_scan(update, context, _SUPPLYCHAIN_USAGE, mode="supplychain")


async def deps_status_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    report = await _load_owned_scan(update, context, _STATUS_USAGE)
    if report is None:
        return
    rs = report.risk_summary
    gs = report.graph_stats
    score_txt = (
        f"{rs.overall_risk_score}/100 ({rs.overall_risk_category.value})"
        if rs.overall_risk_score is not None
        else f"N/A ({rs.overall_risk_category.value})"
    )
    await _reply(
        update,
        (
            f"<b>Dependency Scan Status</b>\n"
            f"<b>Repo:</b> <code>{html_escape(report.full_name)}</code>\n"
            f"<b>Scan ID:</b> <code>{html_escape(report.scan_id)}</code>\n"
            f"<b>Status:</b> {html_escape(report.scan_status.upper())}\n"
            f"<b>Overall Risk:</b> {html_escape(score_txt)}\n"
            f"<b>Nodes:</b> {gs.total_nodes} (Direct={gs.direct_count}, Transitive={gs.transitive_count})\n"
            f"<b>CVEs:</b> {len(report.vulnerabilities)} | <b>Secrets:</b> {len(report.secrets)} | "
            f"<b>SupplyChain:</b> {len(report.supply_chain_findings)}\n"
            f"<b>Completed:</b> {html_escape(report.completed_at.isoformat())}"
        ),
        parse_mode="HTML",
    )


async def deps_report_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    report = await _load_owned_scan(update, context, _REPORT_USAGE)
    if report is None:
        return
    await _reply(
        update, format_telegram_dependency_report(report), parse_mode="HTML"
    )


async def deps_vulns_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    report = await _load_owned_scan(update, context, _VULNS_USAGE)
    if report is None:
        return
    if not report.vulnerabilities:
        await _reply(
            update,
            (
                f"<b>Dependency Vulnerabilities</b> — <code>{html_escape(report.full_name)}</code>\n"
                "No CVE matches confirmed from available M10 observations."
                + (
                    "\n<i>Note: coverage is incomplete due to missing lockfile or unpinned constraints.</i>"
                    if report.graph_stats.incomplete_coverage
                    else ""
                )
            ),
            parse_mode="HTML",
        )
        return

    lines = [
        f"<b>Dependency Vulnerabilities ({len(report.vulnerabilities)})</b> — <code>{html_escape(report.full_name)}</code>"
    ]
    for item in report.vulnerabilities[:15]:
        kev_tag = " [CISA KEV]" if item.kev_listed else ""
        epss_txt = f"EPSS={item.epss_score:.2f}" if item.epss_score is not None else "EPSS=N/A"
        lines.append(
            f"- <code>{html_escape(item.cve_id)}</code> | <b>{html_escape(item.package_name)}</b> "
            f"({html_escape(item.resolved_version or 'unpinned')}) | "
            f"CVSS={item.cvss_severity}{kev_tag} | DELTA={item.delta_priority_score} ({epss_txt})"
        )
    if len(report.vulnerabilities) > 15:
        lines.append(
            f"<i>Showing top 15 of {len(report.vulnerabilities)} matches. Use API export for full CSV/JSON.</i>"
        )
    await _reply(update, "\n".join(lines), parse_mode="HTML")


async def deps_secrets_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    report = await _load_owned_scan(update, context, _SECRETS_USAGE)
    if report is None:
        return
    if not report.secrets:
        await _reply(
            update,
            f"<b>Secret Intelligence</b> — <code>{html_escape(report.full_name)}</code>\nNo exposed credential patterns detected.",
            parse_mode="HTML",
        )
        return

    lines = [
        f"<b>Secret Intelligence ({len(report.secrets)} masked findings)</b> — <code>{html_escape(report.full_name)}</code>"
    ]
    for s in report.secrets[:15]:
        lines.append(
            f"- [{html_escape(s.severity)}] <b>{html_escape(s.provider)}</b> ({html_escape(s.secret_type)}) "
            f"at <code>{html_escape(s.file_path)}:{s.line_number}</code> | "
            f"<code>{html_escape(s.masked_evidence)}</code> | hmac:{html_escape(s.hmac_fingerprint[:12])} "
            f"({html_escape(s.duplicate_status)})"
        )
    await _reply(update, "\n".join(lines), parse_mode="HTML")


def _format_supply_chain_telegram(report: DependencyIntelReport) -> str:
    rs = report.risk_summary
    lines = [
        f"<b>DELTA Supply-Chain Intelligence</b> — <code>{html_escape(report.full_name)}</code>",
        f"<b>Scan ID:</b> <code>{html_escape(report.scan_id)}</code>",
        (
            f"<b>Supply-Chain Score:</b> {rs.supply_chain_breakdown.score}/100 "
            f"({html_escape(rs.supply_chain_breakdown.category.value)}) | "
            f"<b>Indicators:</b> {len(report.supply_chain_findings)}"
        ),
    ]
    if not report.supply_chain_findings:
        lines.append("No supply-chain anomaly indicators triggered.")
    else:
        for item in report.supply_chain_findings[:12]:
            lines.append(
                f"- [{html_escape(item.severity)}] <b>{html_escape(item.title)}</b>\n"
                f"  <i>{html_escape(item.evidence[:160])}</i>"
            )
    if report.graph_stats.incomplete_coverage:
        lines.append(
            f"<b>Coverage:</b> {html_escape('; '.join(report.graph_stats.coverage_notes[:2]))}"
        )
    return "\n".join(lines)
