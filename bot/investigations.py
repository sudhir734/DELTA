import asyncio
import logging
from html import escape as html_escape
from uuid import UUID

from telegram import Update
from telegram.ext import ContextTypes

from core.rate_limiter import SlidingWindowRateLimiter
from core.report_generator import split_telegram_message
from core.unified_intel.service import (
    UnifiedInvestigationService,
    format_telegram_investigation_report,
)
from database.connection import DatabaseError
from database.investigation_repository import (
    InvestigationRepository,
    make_tenant_scope,
)

logger = logging.getLogger(__name__)

_INVESTIGATE_USAGE = "Usage:\n\n/investigate <domain|ip|url|owner/repo|CVE-ID>"
_INV_ID_USAGE = "Usage:\n\n/investigation <investigation_id>"
_INV_ADD_USAGE = "Usage:\n\n/investigation_add <investigation_id> <target>"
_INV_REPORT_USAGE = "Usage:\n\n/investigation_report <investigation_id>"
_INV_GRAPH_USAGE = "Usage:\n\n/investigation_graph <investigation_id>"
_INV_TIMELINE_USAGE = "Usage:\n\n/investigation_timeline <investigation_id>"
_INV_RISK_USAGE = "Usage:\n\n/investigation_risk <investigation_id>"


async def _reply(
    update: Update, text: str, *, parse_mode: str | None = None
) -> None:
    message = update.effective_message
    if message is None:
        return
    for chunk in split_telegram_message(text):
        await message.reply_text(chunk, parse_mode=parse_mode)


def _get_service(context: ContextTypes.DEFAULT_TYPE) -> UnifiedInvestigationService | None:
    svc = context.application.bot_data.get("unified_investigation_service")
    return svc if isinstance(svc, UnifiedInvestigationService) else None


def _get_repo(context: ContextTypes.DEFAULT_TYPE) -> InvestigationRepository | None:
    repo = context.application.bot_data.get("investigation_repository")
    return repo if isinstance(repo, InvestigationRepository) else None


async def investigate_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args:
        await _reply(update, _INVESTIGATE_USAGE)
        return
    target = " ".join(context.args).strip()

    user = update.effective_user
    if user is None:
        await _reply(update, "Unable to identify your Telegram user.")
        return

    svc = _get_service(context)
    if svc is None or not svc.is_enabled:
        await _reply(update, "Unified investigation service is unavailable.")
        return

    rate_limiter = context.application.bot_data.get("user_rate_limiter")
    if isinstance(rate_limiter, SlidingWindowRateLimiter):
        decision = rate_limiter.check_and_consume(user.id)
        if not decision.allowed:
            await _reply(
                update,
                f"Rate limit exceeded ({decision.limit} requests/min). Retry in {decision.retry_after_seconds}s.",
            )
            return

    message = update.effective_message
    if message is None:
        return
    progress = await message.reply_text(
        f"Correlating M8-M12 intelligence for {target[:120]}..."
    )
    try:
        report = await svc.correlate_target(
            raw_target=target,
            telegram_user_id=user.id,
        )
    except ValueError as exc:
        await progress.edit_text(str(exc))
        return
    except Exception as exc:  # noqa: BLE001
        logger.error("Telegram /investigate failed (%s).", type(exc).__name__)
        await progress.edit_text(
            "Unified investigation could not be completed due to an internal error."
        )
        return

    chunks = split_telegram_message(format_telegram_investigation_report(report))
    await progress.edit_text(chunks[0], parse_mode="HTML")
    for chunk in chunks[1:]:
        await message.reply_text(chunk, parse_mode="HTML")


async def investigations_list_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    user = update.effective_user
    if user is None:
        await _reply(update, "Unable to identify your Telegram user.")
        return
    repo = _get_repo(context)
    if repo is None:
        await _reply(update, "Investigation repository is unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    try:
        items, total = await asyncio.to_thread(
            repo.list_investigations, tenant_scope=scope, limit=10
        )
    except DatabaseError:
        await _reply(update, "Investigation storage is temporarily unavailable.")
        return

    if not items:
        await _reply(update, "You have no saved investigations. Start one with /investigate <target>.")
        return

    lines = [f"<b>Your Investigations ({total})</b>"]
    for inv in items:
        sc = f"{inv.overall_risk_score}/100 ({inv.overall_risk_category.value})" if inv.overall_risk_score is not None else inv.overall_risk_category.value
        lines.append(
            f"- <code>{html_escape(inv.investigation_id)}</code> | <b>{html_escape(inv.title)}</b>\n"
            f"  Status={inv.status} | Risk={html_escape(sc)} | Entities={inv.entity_count}"
        )
    await _reply(update, "\n".join(lines), parse_mode="HTML")


async def _parse_inv_uuid(
    update: Update, raw_id: str, usage: str
) -> str | None:
    try:
        return str(UUID(raw_id.strip()))
    except ValueError:
        await _reply(update, usage)
        return None


async def investigation_detail_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, _INV_ID_USAGE)
        return
    inv_id = await _parse_inv_uuid(update, context.args[0], _INV_ID_USAGE)
    if inv_id is None:
        return
    user = update.effective_user
    if user is None:
        await _reply(update, "Unable to identify your Telegram user.")
        return
    svc = _get_service(context)
    if svc is None:
        await _reply(update, "Unified investigation service is unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    report = await svc.build_investigation_report(investigation_id=inv_id, tenant_scope=scope)
    if report is None:
        await _reply(update, "No investigation with that ID belongs to your account.")
        return
    await _reply(update, format_telegram_investigation_report(report), parse_mode="HTML")


async def investigation_add_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) < 2:
        await _reply(update, _INV_ADD_USAGE)
        return
    inv_id = await _parse_inv_uuid(update, context.args[0], _INV_ADD_USAGE)
    if inv_id is None:
        return
    target = " ".join(context.args[1:]).strip()
    user = update.effective_user
    if user is None:
        await _reply(update, "Unable to identify your Telegram user.")
        return
    svc = _get_service(context)
    if svc is None:
        await _reply(update, "Unified investigation service is unavailable.")
        return
    try:
        ent, rep = await svc.add_entity_target(
            investigation_id=inv_id,
            raw_target=target,
            telegram_user_id=user.id,
            correlate=True,
        )
    except LookupError:
        await _reply(update, "No investigation with that ID belongs to your account.")
        return
    except ValueError as exc:
        await _reply(update, str(exc))
        return

    assert rep is not None
    await _reply(
        update,
        f"Added <code>{html_escape(ent.entity_type)}:{html_escape(ent.display_value)}</code> to investigation <code>{html_escape(inv_id)}</code>.\n\n"
        + format_telegram_investigation_report(rep),
        parse_mode="HTML",
    )


async def investigation_report_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, _INV_REPORT_USAGE)
        return
    inv_id = await _parse_inv_uuid(update, context.args[0], _INV_REPORT_USAGE)
    if inv_id is None:
        return
    user = update.effective_user
    svc = _get_service(context)
    if user is None or svc is None:
        await _reply(update, "Investigation service unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    report = await svc.build_investigation_report(investigation_id=inv_id, tenant_scope=scope)
    if report is None:
        await _reply(update, "No investigation with that ID belongs to your account.")
        return
    await _reply(update, format_telegram_investigation_report(report), parse_mode="HTML")


async def investigation_graph_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, _INV_GRAPH_USAGE)
        return
    inv_id = await _parse_inv_uuid(update, context.args[0], _INV_GRAPH_USAGE)
    if inv_id is None:
        return
    user = update.effective_user
    svc = _get_service(context)
    if user is None or svc is None:
        await _reply(update, "Investigation service unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    graph = await svc.get_investigation_graph(investigation_id=inv_id, tenant_scope=scope)
    if graph is None:
        await _reply(update, "No investigation with that ID belongs to your account.")
        return
    lines = [
        f"<b>Investigation Graph</b> — <code>{html_escape(inv_id)}</code>",
        f"Nodes: {len(graph.nodes)} | Edges: {len(graph.edges)} | Depth: {graph.depth_reached}",
    ]
    for rel in graph.edges[:15]:
        lines.append(
            f"- <code>{html_escape(rel.source_entity_id)}</code> --[{html_escape(rel.relationship_type)} ({html_escape(rel.observation_kind)}, {rel.confidence})]--> <code>{html_escape(rel.target_entity_id)}</code>"
        )
    await _reply(update, "\n".join(lines), parse_mode="HTML")


async def investigation_timeline_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, _INV_TIMELINE_USAGE)
        return
    inv_id = await _parse_inv_uuid(update, context.args[0], _INV_TIMELINE_USAGE)
    if inv_id is None:
        return
    user = update.effective_user
    repo = _get_repo(context)
    if user is None or repo is None:
        await _reply(update, "Investigation storage unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    tl_res = await asyncio.to_thread(
        repo.list_investigation_timeline, inv_id, tenant_scope=scope, limit=15
    )
    if tl_res is None:
        await _reply(update, "No investigation with that ID belongs to your account.")
        return
    events, total = tl_res
    lines = [f"<b>Investigation Timeline ({total} events)</b>"]
    for ev in events:
        lines.append(
            f"- [{html_escape(ev.event_time.isoformat()[:19])}] <b>{html_escape(ev.event_type)}</b> ({html_escape(ev.source_subsystem)}): {html_escape(ev.summary[:160])}"
        )
    await _reply(update, "\n".join(lines), parse_mode="HTML")


async def investigation_risk_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, _INV_RISK_USAGE)
        return
    inv_id = await _parse_inv_uuid(update, context.args[0], _INV_RISK_USAGE)
    if inv_id is None:
        return
    user = update.effective_user
    repo = _get_repo(context)
    if user is None or repo is None:
        await _reply(update, "Investigation storage unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    inv = await asyncio.to_thread(repo.get_investigation, inv_id, tenant_scope=scope)
    if inv is None:
        await _reply(update, "No investigation with that ID belongs to your account.")
        return
    risk = await asyncio.to_thread(repo.get_latest_risk_assessment, inv_id, tenant_scope=scope)
    if risk is None:
        await _reply(update, "No unified risk assessment recorded yet for this investigation.")
        return
    sc_txt = f"{risk.overall_risk_score}/100 ({risk.overall_risk_category.value})" if risk.overall_risk_score is not None else risk.overall_risk_category.value
    lines = [
        f"<b>Unified Risk Assessment</b> — <code>{html_escape(inv.title)}</code>",
        f"<b>Overall Risk:</b> {html_escape(sc_txt)} | <b>Confidence:</b> {html_escape(risk.confidence)}",
        f"<b>Official External CVSS Max:</b> {risk.official_cvss_max if risk.official_cvss_max is not None else 'N/A'} | <b>KEV:</b> {risk.kev_match_count}",
    ]
    for dim in risk.dimensions:
        dval = f"{dim.score}/100" if dim.score is not None else "UNKNOWN"
        lines.append(f"- {html_escape(dim.dimension)} ({int(dim.weight * 100)}%): {dval}")
    if risk.missing_intelligence:
        lines.append(f"<b>Missing:</b> {html_escape('; '.join(risk.missing_intelligence[:4]))}")
    await _reply(update, "\n".join(lines), parse_mode="HTML")
