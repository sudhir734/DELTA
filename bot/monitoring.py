from __future__ import annotations

import asyncio
import logging
from html import escape as html_escape

from telegram import Update
from telegram.ext import ContextTypes

from core.monitoring.service import (
    ContinuousMonitoringService,
    TenantLimitError,
    format_telegram_monitoring_report,
)
from core.rate_limiter import SlidingWindowRateLimiter
from core.report_generator import split_telegram_message
from database.connection import DatabaseError
from database.investigation_repository import make_tenant_scope
from database.monitoring_repository import (
    DuplicateMonitoredAssetError,
    DuplicateMonitoringJobError,
    MonitoringRepository,
)

logger = logging.getLogger(__name__)


async def _reply(
    update: Update, text: str, *, parse_mode: str | None = None
) -> None:
    message = update.effective_message
    if message is None:
        return
    for chunk in split_telegram_message(text):
        await message.reply_text(chunk, parse_mode=parse_mode)


def _get_service(
    context: ContextTypes.DEFAULT_TYPE,
) -> ContinuousMonitoringService | None:
    svc = context.application.bot_data.get("monitoring_service")
    return svc if isinstance(svc, ContinuousMonitoringService) else None


def _get_repo(context: ContextTypes.DEFAULT_TYPE) -> MonitoringRepository | None:
    repo = context.application.bot_data.get("monitoring_repository")
    return repo if isinstance(repo, MonitoringRepository) else None


def _consume_rate_limit(
    context: ContextTypes.DEFAULT_TYPE, user_id: int
) -> tuple[bool, int, int]:
    limiter = context.application.bot_data.get("user_rate_limiter")
    if isinstance(limiter, SlidingWindowRateLimiter):
        decision = limiter.check_and_consume(user_id)
        return decision.allowed, decision.limit, decision.retry_after_seconds
    return True, 0, 0


async def monitor_add_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args:
        await _reply(update, "Usage:\n\n/monitor_add <target> [basic|standard|advanced]")
        return
    target = context.args[0].strip()
    profile = context.args[1].strip() if len(context.args) > 1 else "standard"

    user = update.effective_user
    if user is None:
        await _reply(update, "Unable to identify your Telegram user.")
        return
    svc = _get_service(context)
    if svc is None or not svc.is_enabled:
        await _reply(update, "Continuous monitoring service is unavailable.")
        return

    try:
        asset = await svc.register_asset(
            raw_target=target,
            profile_id=profile,
            telegram_user_id=user.id,
        )
    except (DuplicateMonitoredAssetError, TenantLimitError, ValueError) as exc:
        await _reply(update, str(exc))
        return
    except DatabaseError:
        await _reply(update, "Monitoring storage is temporarily unavailable.")
        return

    await _reply(
        update,
        f"<b>Monitored Asset Registered</b>\n"
        f"<b>ID:</b> <code>{html_escape(asset.asset_id)}</code>\n"
        f"<b>Target:</b> <code>{html_escape(asset.normalized_identifier)}</code> ({html_escape(asset.asset_type)})\n"
        f"<b>Profile:</b> {html_escape(asset.profile_id)} (every {asset.interval_hours}h)\n"
        f"<b>Ownership:</b> {html_escape(asset.ownership_status)} — run <code>/monitor_scan {html_escape(asset.asset_id)}</code> to collect initial baseline.",
        parse_mode="HTML",
    )


async def monitor_remove_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, "Usage:\n\n/monitor_remove <asset_id>")
        return
    asset_id = context.args[0].strip()
    user = update.effective_user
    repo = _get_repo(context)
    if user is None or repo is None:
        await _reply(update, "Monitoring storage unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    deleted = await asyncio.to_thread(repo.delete_asset, asset_id, tenant_scope=scope)
    if not deleted:
        await _reply(update, "No monitored asset with that ID belongs to your account.")
        return
    await _reply(update, f"Removed monitored asset {asset_id}.")


async def monitor_list_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    user = update.effective_user
    repo = _get_repo(context)
    if user is None or repo is None:
        await _reply(update, "Monitoring storage unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    assets, total = await asyncio.to_thread(repo.list_assets, tenant_scope=scope, limit=15)
    if not assets:
        await _reply(update, "You have no monitored assets yet. Use /monitor_add <target>.")
        return
    lines = [f"<b>Monitored Assets ({total} total)</b>"]
    for a in assets:
        lines.append(
            f"- <code>{html_escape(a.asset_id)}</code> | {html_escape(a.normalized_identifier)} "
            f"({html_escape(a.asset_type)}, {html_escape(a.monitoring_status)}, {html_escape(a.last_status)})"
        )
    await _reply(update, "\n".join(lines), parse_mode="HTML")


async def monitor_status_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, "Usage:\n\n/monitor_status <asset_id>")
        return
    asset_id = context.args[0].strip()
    user = update.effective_user
    repo = _get_repo(context)
    if user is None or repo is None:
        await _reply(update, "Monitoring storage unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    asset = await asyncio.to_thread(repo.get_asset, asset_id, tenant_scope=scope)
    if asset is None:
        await _reply(update, "No monitored asset with that ID belongs to your account.")
        return
    base = await asyncio.to_thread(repo.get_current_baseline, asset_id, tenant_scope=scope)
    next_run = asset.next_run_at.isoformat()[:19] if asset.next_run_at else "not scheduled"
    await _reply(
        update,
        f"<b>Asset Status</b> — <code>{html_escape(asset.display_name)}</code>\n"
        f"<b>ID:</b> <code>{html_escape(asset.asset_id)}</code>\n"
        f"<b>Monitoring:</b> {html_escape(asset.monitoring_status)} | <b>Last Run:</b> {html_escape(asset.last_status)}\n"
        f"<b>Risk Band:</b> {html_escape(asset.last_risk_category)} | <b>Baseline:</b> v{base.version if base else 0}\n"
        f"<b>Profile:</b> {html_escape(asset.profile_id)} (every {asset.interval_hours}h) | <b>Next:</b> {html_escape(next_run)}",
        parse_mode="HTML",
    )


async def monitor_scan_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, "Usage:\n\n/monitor_scan <asset_id>")
        return
    asset_id = context.args[0].strip()
    user = update.effective_user
    svc = _get_service(context)
    if user is None or svc is None or not svc.is_enabled:
        await _reply(update, "Continuous monitoring service is unavailable.")
        return

    allowed, limit, retry_after = _consume_rate_limit(context, user.id)
    if not allowed:
        await _reply(
            update,
            f"Rate limit exceeded ({limit} requests/min). Retry in {retry_after}s.",
        )
        return

    scope = make_tenant_scope(telegram_user_id=user.id)
    message = update.effective_message
    if message is None:
        return
    progress = await message.reply_text(f"Running M14 monitoring cycle for {asset_id}...")
    try:
        outcome = await svc.enqueue_and_run_asset(
            asset_id=asset_id,
            tenant_scope=scope,
            telegram_user_id=user.id,
            trigger_type="manual",
            execute_now=True,
        )
    except LookupError:
        await progress.edit_text("No monitored asset with that ID belongs to your account.")
        return
    except (DuplicateMonitoringJobError, TenantLimitError, ValueError) as exc:
        await progress.edit_text(str(exc))
        return
    except Exception as exc:  # noqa: BLE001
        logger.warning("Telegram monitor_scan failed (%s).", type(exc).__name__)
        await progress.edit_text("Monitoring scan failed safely. Please try again later.")
        return

    from core.monitoring.models import MonitoringRunOutcome

    if isinstance(outcome, MonitoringRunOutcome):
        text = (
            f"<b>Monitoring Execution Complete</b> (<code>{html_escape(outcome.execution.status)}</code>)\n"
            f"<b>Job ID:</b> <code>{html_escape(outcome.job.job_id)}</code>\n"
            f"<b>Changes:</b> {len(outcome.changes)} | <b>Detections:</b> {len(outcome.detections)} | <b>Anomalies:</b> {len(outcome.anomalies)} | <b>Alerts:</b> {len(outcome.alerts)}"
        )
        if outcome.investigation_id:
            text += f"\n<b>Escalated M13 Case:</b> <code>{html_escape(outcome.investigation_id)}</code>"
        await progress.edit_text(text, parse_mode="HTML")


async def monitor_history_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, "Usage:\n\n/monitor_history <asset_id>")
        return
    asset_id = context.args[0].strip()
    user = update.effective_user
    repo = _get_repo(context)
    if user is None or repo is None:
        await _reply(update, "Monitoring storage unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    asset = await asyncio.to_thread(repo.get_asset, asset_id, tenant_scope=scope)
    if asset is None:
        await _reply(update, "No monitored asset with that ID belongs to your account.")
        return
    execs, total = await asyncio.to_thread(
        repo.list_executions, tenant_scope=scope, asset_id=asset_id, limit=10
    )
    if not execs:
        await _reply(update, "No execution history recorded yet for this asset.")
        return
    lines = [f"<b>Monitoring History ({total} runs)</b> — <code>{html_escape(asset.display_name)}</code>"]
    for ex in execs:
        lines.append(
            f"- [{html_escape(ex.completed_at.isoformat()[:19])}] <b>{html_escape(ex.status)}</b> | "
            f"chg={ex.changes_detected}, det={ex.detections_triggered}, alrt={ex.alerts_created} ({ex.duration_ms}ms)"
        )
    await _reply(update, "\n".join(lines), parse_mode="HTML")


async def monitor_alerts_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    user = update.effective_user
    repo = _get_repo(context)
    if user is None or repo is None:
        await _reply(update, "Monitoring storage unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    alerts, total = await asyncio.to_thread(repo.list_alerts, tenant_scope=scope, limit=15)
    if not alerts:
        await _reply(update, "No monitoring alerts found.")
        return
    lines = [f"<b>Monitoring Alerts ({total} total)</b>"]
    for al in alerts:
        lines.append(
            f"- [{html_escape(al.severity)} P{al.priority_score}] <code>{html_escape(al.alert_id)}</code> "
            f"{html_escape(al.title[:90])} ({html_escape(al.status)}, x{al.occurrence_count})"
        )
    await _reply(update, "\n".join(lines), parse_mode="HTML")


async def monitor_ack_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, "Usage:\n\n/monitor_ack <alert_id>")
        return
    alert_id = context.args[0].strip()
    user = update.effective_user
    repo = _get_repo(context)
    if user is None or repo is None:
        await _reply(update, "Monitoring storage unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    upd = await asyncio.to_thread(
        repo.update_alert_status,
        alert_id=alert_id,
        tenant_scope=scope,
        new_status="ACKNOWLEDGED",
        actor_label=f"tg:{user.id}",
    )
    if upd is None:
        await _reply(update, "No alert with that ID belongs to your account.")
        return
    await _reply(
        update,
        f"Alert {upd.alert_id} acknowledged ({upd.severity}, priority P{upd.priority_score}).",
    )


async def monitor_profiles_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    user = update.effective_user
    repo = _get_repo(context)
    if user is None or repo is None:
        await _reply(update, "Monitoring storage unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    profiles = await asyncio.to_thread(repo.list_profiles, tenant_scope=scope)
    lines = [f"<b>Monitoring Profiles ({len(profiles)})</b>"]
    for p in profiles:
        lines.append(
            f"- <b>{html_escape(p.name)}</b> (<code>{html_escape(p.profile_id)}</code>, {html_escape(p.tier)}): "
            f"every {p.interval_hours}h, threshold={html_escape(p.alert_threshold)}, modules={len(p.modules)}"
        )
    await _reply(update, "\n".join(lines), parse_mode="HTML")


async def monitor_report_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args or len(context.args) != 1:
        await _reply(update, "Usage:\n\n/monitor_report <asset_id>")
        return
    asset_id = context.args[0].strip()
    user = update.effective_user
    repo = _get_repo(context)
    if user is None or repo is None:
        await _reply(update, "Monitoring storage unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    asset = await asyncio.to_thread(repo.get_asset, asset_id, tenant_scope=scope)
    if asset is None:
        await _reply(update, "No monitored asset with that ID belongs to your account.")
        return
    base = await asyncio.to_thread(repo.get_current_baseline, asset_id, tenant_scope=scope)
    changes, _ = await asyncio.to_thread(repo.list_changes, tenant_scope=scope, asset_id=asset_id, limit=10)
    alerts, _ = await asyncio.to_thread(repo.list_alerts, tenant_scope=scope, asset_id=asset_id, limit=10)
    await _reply(
        update,
        format_telegram_monitoring_report(
            asset=asset,
            baseline=base,
            changes=changes,
            alerts=alerts,
        ),
        parse_mode="HTML",
    )


async def hunt_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    if not context.args:
        await _reply(update, "Usage:\n\n/hunt <target>")
        return
    target = " ".join(context.args).strip()
    user = update.effective_user
    svc = _get_service(context)
    if user is None or svc is None or not svc.is_enabled:
        await _reply(update, "Threat hunting service is unavailable.")
        return

    allowed, limit, retry_after = _consume_rate_limit(context, user.id)
    if not allowed:
        await _reply(
            update,
            f"Rate limit exceeded ({limit} requests/min). Retry in {retry_after}s.",
        )
        return

    scope = make_tenant_scope(telegram_user_id=user.id)
    message = update.effective_message
    if message is None:
        return
    progress = await message.reply_text(f"Running deterministic M14 threat hunt for {target[:120]}...")
    try:
        res = await svc.run_threat_hunt(
            target=target,
            tenant_scope=scope,
            telegram_user_id=user.id,
        )
    except ValueError as exc:
        await progress.edit_text(str(exc))
        return
    except Exception as exc:  # noqa: BLE001
        logger.warning("Telegram hunt failed (%s).", type(exc).__name__)
        await progress.edit_text("Threat hunt failed safely. Please try again later.")
        return

    lines = [
        f"<b>Threat Hunt Complete</b> — <code>{html_escape(res.target)}</code>",
        f"<b>Hunt ID:</b> <code>{html_escape(res.hunt_id)}</code> | <b>Status:</b> {html_escape(res.status)}",
        f"<b>Rules Evaluated:</b> {res.rules_evaluated} | <b>Rule Matches:</b> {len(res.detections)} | <b>Anomalies:</b> {len(res.anomalies)}",
    ]
    for det in res.detections[:5]:
        lines.append(
            f"- [{html_escape(det.severity)}] <b>{html_escape(det.rule_id)}</b>: {html_escape(det.title[:80])}"
        )
    for anom in res.anomalies[:3]:
        lines.append(
            f"- [ANOMALY {html_escape(anom.severity)}] <b>{html_escape(anom.rule_id)}</b>: {html_escape(anom.title[:80])}"
        )
    if res.investigation_id:
        lines.append(f"<b>Escalated Investigation:</b> <code>{html_escape(res.investigation_id)}</code>")
    await progress.edit_text("\n".join(lines), parse_mode="HTML")


async def hunt_status_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    user = update.effective_user
    repo = _get_repo(context)
    if user is None or repo is None:
        await _reply(update, "Monitoring storage unavailable.")
        return
    scope = make_tenant_scope(telegram_user_id=user.id)
    if context.args:
        hunt_id = context.args[0].strip()
        hunt = await asyncio.to_thread(repo.get_hunt_result, hunt_id, tenant_scope=scope)
        if hunt is None:
            await _reply(update, "No threat hunt with that ID belongs to your account.")
            return
        await _reply(
            update,
            f"<b>Hunt Status</b> — <code>{html_escape(hunt.hunt_id)}</code>\n"
            f"<b>Target:</b> <code>{html_escape(hunt.target)}</code> | <b>Status:</b> {html_escape(hunt.status)}\n"
            f"<b>Rule Matches:</b> {len(hunt.detections)} | <b>Anomalies:</b> {len(hunt.anomalies)} | <b>Alerts:</b> {len(hunt.alerts_created)}",
            parse_mode="HTML",
        )
        return

    recent = await asyncio.to_thread(repo.list_recent_hunts, tenant_scope=scope, limit=8)
    if not recent:
        await _reply(update, "No threat hunts recorded yet. Use /hunt <target>.")
        return
    lines = ["<b>Recent Threat Hunts</b>"]
    for h in recent:
        lines.append(
            f"- <code>{html_escape(h.hunt_id)}</code> | {html_escape(h.target)} "
            f"(det={len(h.detections)}, anom={len(h.anomalies)}, status={html_escape(h.status)})"
        )
    await _reply(update, "\n".join(lines), parse_mode="HTML")
