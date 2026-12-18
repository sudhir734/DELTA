import logging

from telegram import BotCommand, Update
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from bot.config import Settings
from bot.dependency_intel import (
    deps_command,
    deps_report_command,
    deps_secrets_command,
    deps_status_command,
    deps_vulns_command,
    supplychain_command,
)
from bot.detector import detect_target
from bot.discovery import discover_command
from bot.history import (
    history_clear_callback,
    history_command,
    history_page_callback,
    save_scan_history,
)
from bot.intel import intel_command
from bot.investigations import (
    investigate_command,
    investigation_add_command,
    investigation_detail_command,
    investigation_graph_command,
    investigation_report_command,
    investigation_risk_command,
    investigation_timeline_command,
    investigations_list_command,
)
from bot.monitoring import (
    hunt_command,
    hunt_status_command,
    monitor_ack_command,
    monitor_add_command,
    monitor_alerts_command,
    monitor_history_command,
    monitor_list_command,
    monitor_profiles_command,
    monitor_remove_command,
    monitor_report_command,
    monitor_scan_command,
    monitor_status_command,
)
from bot.repo_scanner import repo_command, repo_report_command, repo_status_command
from bot.reports import report_command
from bot.vulnerabilities import cve_command, vulnreport_command, vulns_command
from core.analyzer import AnalysisService
from core.rate_limiter import SlidingWindowRateLimiter
from core.report_generator import split_telegram_message
from core.runtime import build_runtime

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)

logger = logging.getLogger(__name__)


async def post_init(application: Application) -> None:
    await application.bot.set_my_commands(
        [
            BotCommand("start", "Start DELTA"),
            BotCommand("help", "Show available commands"),
            BotCommand("id", "Show your Telegram ID"),
            BotCommand("scan", "Analyze a URL, domain or IP"),
            BotCommand("url", "Analyze a URL"),
            BotCommand("domain", "Analyze a domain"),
            BotCommand("ip", "Analyze an IP address"),
            BotCommand("history", "View or clear your scan history"),
            BotCommand("report", "Generate or export scan reports"),
            BotCommand("intel", "Run Domain & IP intelligence"),
            BotCommand("discover", "Discover subdomains, URLs, and endpoints"),
            BotCommand("cve", "Look up a CVE across NVD, CVE.org, KEV, and EPSS"),
            BotCommand("vulns", "Assess target vulnerability intelligence"),
            BotCommand("vulnreport", "Retrieve a saved vulnerability report"),
            BotCommand("repo", "Deep scan a GitHub repository safely"),
            BotCommand("repo_status", "Check status of a repository scan"),
            BotCommand("repo_report", "Retrieve a saved repository security report"),
            BotCommand("deps", "Run M12 dependency, CVE & secret intelligence"),
            BotCommand("deps_status", "Check status of a dependency scan"),
            BotCommand("deps_report", "Retrieve a dependency intelligence report"),
            BotCommand("deps_vulns", "View CVEs matched in a dependency scan"),
            BotCommand("deps_secrets", "View masked secret exposures in a scan"),
            BotCommand("supplychain", "Run supply-chain anomaly analysis on a repo"),
            BotCommand("investigate", "Correlate M8-M12 intelligence into an investigation"),
            BotCommand("investigations", "List your unified investigations"),
            BotCommand("investigation", "Inspect an investigation workspace"),
            BotCommand("investigation_add", "Attach a target entity to an investigation"),
            BotCommand("investigation_report", "Retrieve an investigation report"),
            BotCommand("investigation_graph", "View entity relationship graph"),
            BotCommand("investigation_timeline", "View investigation timeline"),
            BotCommand("investigation_risk", "View unified investigation risk assessment"),
            BotCommand("monitor_add", "Register an asset for continuous monitoring"),
            BotCommand("monitor_remove", "Remove a monitored asset"),
            BotCommand("monitor_list", "List your monitored assets"),
            BotCommand("monitor_status", "Show status of a monitored asset"),
            BotCommand("monitor_scan", "Run an immediate monitoring cycle"),
            BotCommand("monitor_history", "Show monitoring execution history"),
            BotCommand("monitor_alerts", "List monitoring alerts"),
            BotCommand("monitor_ack", "Acknowledge a monitoring alert"),
            BotCommand("monitor_profiles", "List monitoring profiles"),
            BotCommand("monitor_report", "Show a structured monitoring report"),
            BotCommand("hunt", "Run deterministic threat hunting rules on a target"),
            BotCommand("hunt_status", "View threat hunt status and recent hunts"),
        ]
    )


async def _reply(update: Update, text: str) -> None:
    message = update.effective_message
    if message is None:
        logger.warning("Received a Telegram update without a message.")
        return
    await message.reply_text(text)


async def start(update: Update, _context: ContextTypes.DEFAULT_TYPE) -> None:
    await _reply(
        update,
        "Welcome to DELTA - Cybersecurity Intelligence Bot!\n\n"
        "I can help analyze:\n"
        "- URLs\n"
        "- Domains\n"
        "- IP addresses\n\n"
        "Use /scan <target> to begin.\n"
        "Example: /scan google.com"
    )


async def help_command(
    update: Update, _context: ContextTypes.DEFAULT_TYPE
) -> None:
    await _reply(
        update,
        "DELTA Commands\n\n"
        "/start - Start the bot\n"
        "/help - Show help\n"
        "/id - Show your Telegram ID\n"
        "/scan <target> - Identify a URL, domain or IP\n"
        "/url <url> - Identify a URL\n"
        "/domain <domain> - Identify a domain\n"
        "/ip <address> - Identify an IP address\n\n"
        "/history - Show your recent scans\n"
        "/history <scan_id> - Show one of your scan reports\n"
        "/history clear - Clear your history after confirmation\n"
        "/report <scan_id> - Show a detailed report for your scan\n"
        "/report summary [daily|weekly] - Show your security summary\n"
        "/report export [json|csv] - Export your scan history\n"
        "/intel <target> [--tls] - Domain/IP intelligence (DNS, RDAP, ASN, TLS)\n"
        "/discover <domain> [--passive] - Subdomain, URL & JS endpoint discovery\n"
        "/cve <CVE-ID> - Look up CVE, CVSS, EPSS, and CISA KEV status\n"
        "/vulns <target> [--product P --version V] - Vulnerability assessment\n"
        "/vulnreport <assessment_id> - Retrieve a saved vulnerability report\n"
        "/repo <owner/repo|url> - Deep static scan of a GitHub repository\n"
        "/repo_status <scan_id> - Check repository scan status\n"
        "/repo_report <scan_id> - Retrieve a saved repository report\n"
        "/deps <owner/repo|url> - Dependency graph, CVE, secret & supply-chain intel\n"
        "/deps_status <scan_id> - Check dependency intelligence scan status\n"
        "/deps_report <scan_id> - Retrieve full dependency intelligence report\n"
        "/deps_vulns <scan_id> - View matched dependency CVEs, EPSS & KEV status\n"
        "/deps_secrets <scan_id> - View masked credential exposures\n"
        "/supplychain <owner/repo|url> - Analyze supply-chain anomalies & hooks\n"
        "/investigate <target> - Unified M8-M12 correlation investigation\n"
        "/investigations - List your investigations\n"
        "/investigation <id> - Show investigation summary\n"
        "/investigation_add <id> <target> - Correlate additional entity\n"
        "/investigation_report <id> - Show unified investigation report\n"
        "/investigation_graph <id> - Show entity relationship graph\n"
        "/investigation_timeline <id> - Show investigation chronological events\n"
        "/investigation_risk <id> - Show unified dimension risk breakdown\n"
        "/monitor_add <target> [profile] - Register asset for monitoring\n"
        "/monitor_remove <asset_id> - Remove monitored asset\n"
        "/monitor_list - List monitored assets\n"
        "/monitor_status <asset_id> - View monitored asset status\n"
        "/monitor_scan <asset_id> - Trigger immediate monitoring run\n"
        "/monitor_history <asset_id> - View monitoring execution history\n"
        "/monitor_alerts - List monitoring alerts\n"
        "/monitor_ack <alert_id> - Acknowledge monitoring alert\n"
        "/monitor_profiles - List monitoring profiles\n"
        "/monitor_report <asset_id> - View monitoring report\n"
        "/hunt <target> - Run threat hunting rules\n"
        "/hunt_status [hunt_id] - View recent or specific hunt status\n\n"
        "DELTA is publicly accessible."
    )


async def show_id(update: Update, _context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if user is None:
        await _reply(update, "Unable to identify your Telegram user.")
        return
    await _reply(update, f"Your Telegram user ID: {user.id}")


async def _scan_target(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    target: str,
    expected_type: str | None = None,
) -> None:
    result = detect_target(target)
    if not result["valid"] or (
        expected_type is not None and result["type"] != expected_type
    ):
        expected = (
            f" a valid {expected_type.upper()}"
            if expected_type
            else " a valid URL, domain or IP address"
        )
        await _reply(update, f"Invalid target. Please submit{expected}.")
        return

    service = context.application.bot_data.get("analysis_service")
    if not isinstance(service, AnalysisService):
        logger.error("Analysis service is not available in application state.")
        await _reply(update, "Analysis service is unavailable.")
        return

    rate_limiter = context.application.bot_data.get("user_rate_limiter")
    if isinstance(rate_limiter, SlidingWindowRateLimiter):
        user = update.effective_user
        if user is None:
            await _reply(update, "Unable to identify your Telegram user.")
            return
        decision = rate_limiter.check_and_consume(user.id)
        if not decision.allowed:
            await _reply(
                update,
                f"Rate limit exceeded. You can submit up to {decision.limit} "
                "scan requests per minute. Please try again in "
                f"{decision.retry_after_seconds} second(s).",
            )
            return

    message = update.effective_message
    if message is None:
        logger.warning("Received a Telegram update without a message.")
        return

    progress = await message.reply_text("Checking the target with VirusTotal...")
    analysis = await service.analyze(result)
    history_status = await save_scan_history(
        update,
        context,
        analysis.analysis,
    )
    chunks = split_telegram_message(
        f"{analysis.telegram_report}\n\n{history_status}"
    )
    await progress.edit_text(chunks[0])
    for chunk in chunks[1:]:
        await message.reply_text(chunk)


async def error_handler(
    update: object, context: ContextTypes.DEFAULT_TYPE
) -> None:
    logger.error(
        "Unhandled Telegram handler error (%s).",
        type(context.error).__name__,
    )
    if isinstance(update, Update):
        await _reply(
            update,
            "Analysis could not be completed because of an internal error.",
        )


async def scan(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args:
        await _reply(
            update,
            "Usage:\n\n"
            "/scan https://example.com\n"
            "/scan example.com\n"
            "/scan 8.8.8.8"
        )
        return

    await _scan_target(update, context, " ".join(context.args))


async def scan_specific_type(
    update: Update, context: ContextTypes.DEFAULT_TYPE, target_type: str
) -> None:
    if not context.args:
        await _reply(update, f"Usage: /{target_type} <{target_type}>")
        return

    await _scan_target(
        update, context, " ".join(context.args), target_type
    )


async def scan_url(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await scan_specific_type(update, context, "url")


async def scan_domain(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    await scan_specific_type(update, context, "domain")


async def scan_ip(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await scan_specific_type(update, context, "ip")


async def handle_text(
    update: Update, _context: ContextTypes.DEFAULT_TYPE
) -> None:
    await _reply(
        update,
        "To analyze a target, use:\n\n"
        "/scan example.com\n\n"
        "Use /help for available commands."
    )


def build_application(settings: Settings) -> Application:
    if not settings.telegram_bot_token:
        raise ValueError("TELEGRAM_BOT_TOKEN is not configured.")
    application = (
        Application.builder()
        .token(settings.telegram_bot_token)
        .post_init(post_init)
        .build()
    )
    runtime = build_runtime(settings)
    application.bot_data["n8n_client"] = runtime.n8n_client
    application.bot_data["scan_repository"] = runtime.scan_repository
    application.bot_data["provider_cache_repository"] = runtime.cache_repository
    application.bot_data["user_rate_limiter"] = runtime.rate_limiter
    application.bot_data["quota_manager"] = runtime.quota_manager
    application.bot_data["analysis_service"] = runtime.analysis_service
    application.bot_data["reporting_service"] = runtime.reporting_service
    application.bot_data["report_storage"] = runtime.report_storage
    application.bot_data["intel_repository"] = runtime.intel_repository
    application.bot_data["domain_intel_service"] = runtime.domain_intel_service
    application.bot_data["discovery_repository"] = runtime.discovery_repository
    application.bot_data["discovery_service"] = runtime.discovery_service
    application.bot_data["vulnerability_repository"] = runtime.vulnerability_repository
    application.bot_data["vulnerability_service"] = runtime.vulnerability_service
    application.bot_data["repo_scanner_repository"] = runtime.repo_scanner_repository
    application.bot_data["repo_scanner_service"] = runtime.repo_scanner_service
    application.bot_data["dependency_repository"] = runtime.dependency_repository
    application.bot_data["dependency_intel_service"] = runtime.dependency_intel_service
    application.bot_data["investigation_repository"] = runtime.investigation_repository
    application.bot_data["unified_investigation_service"] = runtime.unified_investigation_service
    application.bot_data["monitoring_repository"] = runtime.monitoring_repository
    application.bot_data["monitoring_service"] = runtime.monitoring_service

    application.add_handler(CommandHandler("start", start))
    application.add_handler(CommandHandler("help", help_command))
    application.add_handler(CommandHandler("id", show_id))
    application.add_handler(CommandHandler("scan", scan))
    application.add_handler(CommandHandler("url", scan_url))
    application.add_handler(CommandHandler("domain", scan_domain))
    application.add_handler(CommandHandler("ip", scan_ip))
    application.add_handler(CommandHandler("history", history_command))
    application.add_handler(CommandHandler("report", report_command))
    application.add_handler(CommandHandler("intel", intel_command))
    application.add_handler(CommandHandler("discover", discover_command))
    application.add_handler(CommandHandler("cve", cve_command))
    application.add_handler(CommandHandler("vulns", vulns_command))
    application.add_handler(CommandHandler("vulnreport", vulnreport_command))
    application.add_handler(CommandHandler("repo", repo_command))
    application.add_handler(CommandHandler("repo_status", repo_status_command))
    application.add_handler(CommandHandler("repo_report", repo_report_command))
    application.add_handler(CommandHandler("deps", deps_command))
    application.add_handler(CommandHandler("deps_status", deps_status_command))
    application.add_handler(CommandHandler("deps_report", deps_report_command))
    application.add_handler(CommandHandler("deps_vulns", deps_vulns_command))
    application.add_handler(CommandHandler("deps_secrets", deps_secrets_command))
    application.add_handler(CommandHandler("supplychain", supplychain_command))
    application.add_handler(CommandHandler("investigate", investigate_command))
    application.add_handler(CommandHandler("investigations", investigations_list_command))
    application.add_handler(CommandHandler("investigation", investigation_detail_command))
    application.add_handler(CommandHandler("investigation_add", investigation_add_command))
    application.add_handler(CommandHandler("investigation_report", investigation_report_command))
    application.add_handler(CommandHandler("investigation_graph", investigation_graph_command))
    application.add_handler(CommandHandler("investigation_timeline", investigation_timeline_command))
    application.add_handler(CommandHandler("investigation_risk", investigation_risk_command))
    application.add_handler(CommandHandler("monitor_add", monitor_add_command))
    application.add_handler(CommandHandler("monitor_remove", monitor_remove_command))
    application.add_handler(CommandHandler("monitor_list", monitor_list_command))
    application.add_handler(CommandHandler("monitor_status", monitor_status_command))
    application.add_handler(CommandHandler("monitor_scan", monitor_scan_command))
    application.add_handler(CommandHandler("monitor_history", monitor_history_command))
    application.add_handler(CommandHandler("monitor_alerts", monitor_alerts_command))
    application.add_handler(CommandHandler("monitor_ack", monitor_ack_command))
    application.add_handler(CommandHandler("monitor_profiles", monitor_profiles_command))
    application.add_handler(CommandHandler("monitor_report", monitor_report_command))
    application.add_handler(CommandHandler("hunt", hunt_command))
    application.add_handler(CommandHandler("hunt_status", hunt_status_command))
    application.add_handler(
        CallbackQueryHandler(
            history_page_callback,
            pattern=r"^history_page:\d+:\d+$",
        )
    )
    application.add_handler(
        CallbackQueryHandler(
            history_clear_callback,
            pattern=r"^history_clear:\d+:(confirm|cancel)$",
        )
    )

    application.add_handler(
        MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text)
    )
    application.add_error_handler(error_handler)
    return application


def main() -> None:
    settings = Settings.from_env()
    application = build_application(settings)
    logger.info("DELTA bot is starting...")
    application.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
