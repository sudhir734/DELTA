"""Generate an n8n-Cloud-ready import copy of DELTA_MASTER_WORKFLOW.json.

Targets n8n Cloud workspaces (e.g. https://sudhirgunnam.app.n8n.cloud) where custom
`$env` variables are disabled or `$vars` is unavailable on Starter plans.
Never embeds API keys, webhook secrets, or Telegram bot tokens; keeps `active: false`.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = PROJECT_ROOT / "n8n" / "workflows" / "DELTA_MASTER_WORKFLOW.json"
DEFAULT_OUTPUT = PROJECT_ROOT / "deploy" / "generated" / "DELTA_MASTER_WORKFLOW.cloud.json"


def validate_public_https_url(raw_url: str) -> str:
    """Validate that the DELTA Cloud Run URL is public HTTPS (no localhost/private IPs)."""
    cleaned = raw_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("DELTA API base URL must be a valid https:// URL.")
    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "0.0.0.0", "::1"} or host.endswith(
        (".local", ".internal")
    ):
        raise ValueError("DELTA API base URL cannot point to localhost or internal hosts.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    ):
        raise ValueError("DELTA API base URL cannot use a private or loopback IP address.")
    return cleaned


def prepare_cloud_workflow(
    api_base_url: str,
    *,
    admin_chat_id: str | None = None,
    allowed_telegram_ids: str | None = None,
    report_period: str = "daily",
    source_path: Path = DEFAULT_SOURCE,
    output_path: Path = DEFAULT_OUTPUT,
) -> Path:
    """Produce a secret-free, inactive n8n Cloud workflow JSON configured for Cloud Run."""
    base_url = validate_public_https_url(api_base_url)
    period = report_period.strip().lower()
    if period not in {"daily", "weekly"}:
        raise ValueError("report_period must be 'daily' or 'weekly'.")

    wf: dict[str, Any] = json.loads(source_path.read_text(encoding="utf-8"))
    wf["active"] = False

    admin_id = (admin_chat_id or "").strip()
    allowed_csv = (allowed_telegram_ids or "").strip()

    old_base_expr = "($vars?.DELTA_API_BASE_URL || $env?.DELTA_API_BASE_URL || '')"
    new_base_expr = f"'{base_url}'"
    old_admin_expr = (
        "$vars?.DELTA_ADMIN_TELEGRAM_CHAT_ID || "
        "$env?.DELTA_ADMIN_TELEGRAM_CHAT_ID || $env?.TELEGRAM_ADMIN_CHAT_ID"
    )

    for node in wf.get("nodes", []):
        params = node.get("parameters") or {}
        url = params.get("url")
        if isinstance(url, str) and old_base_expr in url:
            params["url"] = url.replace(old_base_expr, new_base_expr)

        if admin_id:
            chat_id = params.get("chatId")
            if isinstance(chat_id, str) and old_admin_expr in chat_id:
                params["chatId"] = f"={admin_id}" if admin_id.lstrip("-").isdigit() else admin_id

        if node.get("name") == "Authorize & Route Telegram Command":
            js_code = params.get("jsCode", "")
            js_code = js_code.replace(
                "_readCfg('DELTA_API_BASE_URL', '')",
                f"'{base_url}'",
            )
            if allowed_csv:
                js_code = js_code.replace(
                    "_readCfg('DELTA_ALLOWED_TELEGRAM_IDS', '')",
                    f"'{allowed_csv}'",
                )
            else:
                js_code = js_code.replace(
                    "_readCfg('DELTA_ALLOWED_TELEGRAM_IDS', '')",
                    "''",
                )
            params["jsCode"] = js_code

        elif node.get("name") == "Build Report Request":
            js_code = params.get("jsCode", "")
            params["jsCode"] = js_code.replace(
                "_readCfg('DELTA_REPORT_PERIOD', 'daily')",
                f"'{period}'",
            )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(wf, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return output_path


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build an n8n Cloud importable copy of DELTA_MASTER_WORKFLOW.json."
    )
    parser.add_argument(
        "--api-base-url",
        required=True,
        help="Public HTTPS URL of deployed DELTA Cloud Run service.",
    )
    parser.add_argument(
        "--admin-chat-id",
        default="",
        help="Numeric Telegram administrator chat ID (optional).",
    )
    parser.add_argument(
        "--allowed-telegram-ids",
        default="",
        help="Comma-separated Telegram user/chat ID allowlist (optional).",
    )
    parser.add_argument(
        "--report-period",
        choices=["daily", "weekly"],
        default="daily",
    )
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    try:
        out = prepare_cloud_workflow(
            args.api_base_url,
            admin_chat_id=args.admin_chat_id,
            allowed_telegram_ids=args.allowed_telegram_ids,
            report_period=args.report_period,
            source_path=args.source,
            output_path=args.output,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"Generated inactive n8n Cloud workflow: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
