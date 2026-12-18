import asyncio
import csv
import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from bot.config import Settings
from bot.reports import report_command
from core.models import (
    AnalysisResult,
    ConfidenceLevel,
    ProviderResult,
    ProviderStatus,
    RiskAssessment,
    RiskCategory,
)
from core.report_storage import ReportStorage, sanitize_filename
from core.reporting import ReportingService
from core.runtime import build_runtime
from database.connection import Database
from database.models import ScanRecord, ScanStatus
from database.repository import ScanRepository


def _make_record(
    *,
    scan_id: str | None = None,
    target: str = "example.com",
    target_type: str = "DOMAIN",
    malicious: int | None = 0,
    suspicious: int | None = 0,
    provider_status: ProviderStatus = ProviderStatus.SUCCESS,
    risk_score: int | None = 10,
    risk_category: RiskCategory = RiskCategory.LOW,
    confidence: ConfidenceLevel | None = ConfidenceLevel.LOW,
    scan_status: ScanStatus = ScanStatus.COMPLETED,
    created_at: datetime | None = None,
    telegram_user_id: int | None = 111,
    api_identity: str | None = None,
) -> ScanRecord:
    return ScanRecord(
        id=scan_id or str(uuid4()),
        telegram_user_id=telegram_user_id,
        api_identity=api_identity,
        target=target,
        target_type=target_type,
        risk_score=risk_score,
        risk_category=risk_category,
        confidence=confidence,
        provider_results=[
            ProviderResult(
                provider_name="VirusTotal",
                target=target,
                target_type=target_type.lower(),
                provider_status=provider_status,
                malicious=malicious,
                suspicious=suspicious,
            )
        ],
        scan_status=scan_status,
        created_at=created_at or datetime(2026, 12, 17, 10, 0, tzinfo=UTC),
    )


def _make_analysis(
    *,
    target: str = "example.com",
    malicious: int | None = 2,
    status: ProviderStatus = ProviderStatus.SUCCESS,
    created_at: datetime | None = None,
) -> AnalysisResult:
    is_ok = status == ProviderStatus.SUCCESS
    return AnalysisResult(
        scan_id=str(uuid4()),
        scan_time=created_at or datetime(2026, 12, 17, 10, 0, tzinfo=UTC),
        target=target,
        target_type="domain",
        provider_results=[
            ProviderResult(
                provider_name="VirusTotal",
                target=target,
                target_type="domain",
                provider_status=status,
                malicious=malicious if is_ok else None,
                suspicious=0 if is_ok else None,
            )
        ],
        assessment=RiskAssessment(
            risk_score=85 if (is_ok and malicious) else (10 if is_ok else None),
            category=(
                RiskCategory.HIGH
                if (is_ok and malicious)
                else (RiskCategory.LOW if is_ok else RiskCategory.UNKNOWN)
            ),
            confidence=ConfidenceLevel.LOW,
            reasons=["Mock evidence."],
            evidence_summary="Mock summary.",
            missing_sources=[] if is_ok else ["VirusTotal"],
        ),
    )


def test_individual_report_preserves_unavailable_findings_without_treating_as_safe():
    service = ReportingService()
    record = _make_record(
        provider_status=ProviderStatus.NOT_FOUND,
        malicious=None,
        suspicious=None,
        risk_score=None,
        risk_category=RiskCategory.UNKNOWN,
        scan_status=ScanStatus.FAILED,
    )

    report = service.build_individual_report(record)
    text = service.format_individual_text(report)

    assert report.scan_id == record.id
    assert report.risk_score is None
    assert report.risk_category == RiskCategory.UNKNOWN
    assert "must not be treated as safe" in report.explanation
    assert "Risk Score: Unavailable" in text
    assert "malicious=Unavailable" in text


def test_json_and_csv_export_generation_including_empty_history():
    service = ReportingService()
    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    records = [
        _make_record(
            target="bad.example",
            malicious=3,
            risk_score=90,
            risk_category=RiskCategory.CRITICAL,
            created_at=now - timedelta(hours=2),
        ),
        _make_record(
            target="missing.example",
            provider_status=ProviderStatus.TIMEOUT,
            malicious=None,
            suspicious=None,
            risk_score=None,
            risk_category=RiskCategory.UNKNOWN,
            scan_status=ScanStatus.FAILED,
            created_at=now - timedelta(hours=1),
        ),
    ]

    exported_json = json.loads(service.export_json(records, now=now))
    assert exported_json["report_type"] == "scan_export"
    assert exported_json["exported_records"] == 2
    assert exported_json["scans"][0]["target"] == "bad.example"
    assert exported_json["scans"][1]["risk_score"] is None
    assert "telegram_user_id" not in exported_json["scans"][0]

    csv_text = service.export_csv(records)
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == 2
    assert rows[0]["target"] == "bad.example"
    assert rows[0]["risk_category"] == "CRITICAL"
    assert rows[1]["risk_score"] == "Unavailable"

    empty_json = json.loads(service.export_json([], now=now))
    assert empty_json["total_records"] == 0
    assert empty_json["scans"] == []

    empty_csv_rows = list(csv.DictReader(io.StringIO(service.export_csv([]))))
    assert empty_csv_rows == []


def test_daily_and_weekly_summaries_aggregate_and_handle_empty_records():
    service = ReportingService()
    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    records = [
        _make_record(
            target="crit.example",
            malicious=4,
            risk_score=95,
            risk_category=RiskCategory.CRITICAL,
            created_at=now - timedelta(hours=3),
        ),
        _make_record(
            target="unknown.example",
            provider_status=ProviderStatus.ERROR,
            malicious=None,
            suspicious=None,
            risk_score=None,
            risk_category=RiskCategory.UNKNOWN,
            scan_status=ScanStatus.FAILED,
            created_at=now - timedelta(days=3),
        ),
    ]

    _, daily_start, daily_end = service.resolve_summary_window("daily", now=now)
    daily_records = [r for r in records if daily_start <= r.created_at <= daily_end]
    daily = service.build_summary(
        daily_records,
        period="daily",
        period_start=daily_start,
        period_end=daily_end,
        now=now,
    )
    assert daily.total_scans == 1
    assert daily.high_or_critical_count == 1
    assert daily.top_flagged_targets[0].target == "crit.example"

    _, weekly_start, weekly_end = service.resolve_summary_window("weekly", now=now)
    weekly = service.build_summary(
        records,
        period="weekly",
        period_start=weekly_start,
        period_end=weekly_end,
        now=now,
    )
    assert weekly.total_scans == 2
    assert weekly.unavailable_or_failed_count == 1
    assert weekly.by_risk_category["CRITICAL"] == 1
    assert weekly.by_risk_category["UNKNOWN"] == 1

    empty = service.build_summary(
        [],
        period="daily",
        period_start=daily_start,
        period_end=daily_end,
        now=now,
    )
    assert empty.total_scans == 0
    assert "No scans were recorded" in empty.explanation


@pytest.mark.parametrize(
    "bad_name",
    [
        "../secret.json",
        "..\\secret.json",
        "subdir/report.json",
        "subdir\\report.json",
        "report\x00.json",
        ".",
        "..",
        "bad name?.json",
    ],
)
def test_report_storage_blocks_unsafe_filenames_and_enforces_dedup_and_retention(
    tmp_path, bad_name
):
    with pytest.raises(ValueError):
        sanitize_filename(bad_name)

    storage = ReportStorage(tmp_path / "reports", retention_hours=2)
    t0 = datetime(2026, 12, 17, 10, 0, tzinfo=UTC)
    first = storage.store_export(
        '{"ok":true}',
        prefix="export",
        owner_tag="api_123",
        extension="json",
        now=t0,
    )
    second = storage.store_export(
        '{"ok":true}',
        prefix="export",
        owner_tag="api_123",
        extension="json",
        now=t0 + timedelta(minutes=30),
    )
    assert first == second
    assert len(list((tmp_path / "reports").iterdir())) == 1

    # Expired file gets purged on subsequent store
    third = storage.store_export(
        '{"ok":false}',
        prefix="export",
        owner_tag="api_123",
        extension="json",
        now=t0 + timedelta(hours=3),
    )
    assert third != first
    assert not first.exists()
    assert third.exists()


def test_api_reports_endpoints_auth_ownership_date_filtering_and_validation(
    tmp_path,
):
    async def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"attributes": {}}}, request=request)

    settings = Settings(
        telegram_bot_token=None,
        max_requests_per_minute=20,
        virustotal_api_key="vt-secret-key",
        virustotal_timeout_seconds=10.0,
        database_path=tmp_path / "delta.sqlite3",
        n8n_webhook_url=None,
        n8n_webhook_secret=None,
        delta_api_keys=("alpha-key-111", "beta-key-222"),
        reports_dir=tmp_path / "reports",
        report_retention_hours=24.0,
    )
    runtime = build_runtime(settings, vt_transport=httpx.MockTransport(vt_handler))
    app = create_app(settings, runtime=runtime)
    client = TestClient(app)

    # Unauthenticated requests rejected
    assert client.get("/reports/summary").status_code == 401
    assert client.get("/reports/export?format=json").status_code == 401

    # Seed scans across two API keys and one Telegram user
    repo = ScanRepository(Database(settings.database_path))
    alpha_id = app.state.authenticator.authenticate("alpha-key-111").identity_id
    beta_id = app.state.authenticator.authenticate("beta-key-222").identity_id

    alpha_old = repo.save_api_scan(
        alpha_id,
        _make_analysis(
            target="old.alpha.example",
            malicious=0,
            created_at=datetime(2026, 12, 10, 12, 0, tzinfo=UTC),
        ),
    )
    alpha_recent = repo.save_api_scan(
        alpha_id,
        _make_analysis(
            target="recent.alpha.example",
            malicious=2,
            created_at=datetime(2026, 12, 17, 11, 0, tzinfo=UTC),
        ),
    )
    beta_only = repo.save_api_scan(
        beta_id,
        _make_analysis(target="beta.example", malicious=3),
    )
    tg_only = repo.save_scan(
        999,
        _make_analysis(target="tg.example", malicious=1),
    )

    # Individual report ownership checks
    ok_individual = client.get(
        f"/reports/{alpha_recent.id}",
        headers={"X-API-Key": "alpha-key-111"},
    )
    assert ok_individual.status_code == 200
    assert ok_individual.json()["target"] == "recent.alpha.example"
    assert (
        client.get(
            f"/reports/{beta_only.id}",
            headers={"X-API-Key": "alpha-key-111"},
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/reports/{tg_only.id}",
            headers={"X-API-Key": "alpha-key-111"},
        ).status_code
        == 404
    )

    # JSON export with date filtering
    json_export = client.get(
        "/reports/export?format=json&start_date=2026-12-16&end_date=2026-12-17",
        headers={"X-API-Key": "alpha-key-111"},
    )
    assert json_export.status_code == 200
    assert "application/json" in json_export.headers["content-type"]
    assert "attachment; filename=" in json_export.headers["content-disposition"]
    exported_data = json_export.json()
    assert exported_data["exported_records"] == 1
    assert exported_data["scans"][0]["scan_id"] == alpha_recent.id
    assert alpha_old.id not in json_export.text
    assert "beta.example" not in json_export.text

    # CSV export
    csv_export = client.get(
        "/reports/export?format=csv",
        headers={"X-API-Key": "alpha-key-111"},
    )
    assert csv_export.status_code == 200
    assert "text/csv" in csv_export.headers["content-type"]
    csv_rows = list(csv.DictReader(io.StringIO(csv_export.text)))
    assert len(csv_rows) == 2

    # Invalid format rejected
    bad_fmt = client.get(
        "/reports/export?format=xml",
        headers={"X-API-Key": "alpha-key-111"},
    )
    assert bad_fmt.status_code == 400

    # Summary endpoint
    summary = client.get(
        "/reports/summary?period=weekly&start_date=2026-12-10&end_date=2026-12-17",
        headers={"X-API-Key": "alpha-key-111"},
    )
    assert summary.status_code == 200
    assert summary.json()["total_scans"] == 2
    assert summary.json()["high_or_critical_count"] == 1

    # Stored report files are not exposed as unrestricted static files
    stored_files = list((tmp_path / "reports").iterdir())
    assert stored_files
    assert (
        client.get(f"/reports/{stored_files[0].name}").status_code == 401
    )


def test_telegram_report_commands_enforce_ownership_and_export(tmp_path):
    repository = ScanRepository(Database(tmp_path / "tg.sqlite3"))
    repository.initialize()
    storage = ReportStorage(tmp_path / "reports", retention_hours=24.0)
    reporting = ReportingService()

    user_scan = repository.save_scan(
        111,
        _make_analysis(
            target="owned.example",
            malicious=2,
            created_at=datetime.now(UTC) - timedelta(hours=1),
        ),
    )
    other_scan = repository.save_scan(
        222,
        _make_analysis(target="secret-other.example", malicious=3),
    )

    def _ctx(args, uid):
        msg = SimpleNamespace(
            reply_text=AsyncMock(),
            reply_document=AsyncMock(),
        )
        upd = SimpleNamespace(
            effective_message=msg,
            effective_user=SimpleNamespace(id=uid),
        )
        ctx = SimpleNamespace(
            args=args,
            application=SimpleNamespace(
                bot_data={
                    "scan_repository": repository,
                    "reporting_service": reporting,
                    "report_storage": storage,
                }
            ),
        )
        return upd, ctx, msg

    # Individual report owned by user 111
    u1, c1, m1 = _ctx([user_scan.id], 111)
    asyncio.run(report_command(u1, c1))
    assert "owned.example" in m1.reply_text.await_args.args[0]

    # User 111 cannot access user 222's scan report
    u2, c2, m2 = _ctx([other_scan.id], 111)
    asyncio.run(report_command(u2, c2))
    assert "No scan with that ID" in m2.reply_text.await_args.args[0]
    assert "secret-other.example" not in m2.reply_text.await_args.args[0]

    # Daily summary for user 111
    u3, c3, m3 = _ctx(["summary", "daily"], 111)
    asyncio.run(report_command(u3, c3))
    summary_text = m3.reply_text.await_args.args[0]
    assert "DAILY SECURITY SUMMARY" in summary_text
    assert "Total Scans: 1" in summary_text

    # CSV export for user 111
    u4, c4, m4 = _ctx(["export", "csv"], 111)
    asyncio.run(report_command(u4, c4))
    m4.reply_document.assert_awaited_once()
    doc_kwargs = m4.reply_document.await_args.kwargs
    assert doc_kwargs["filename"].endswith(".csv")
    exported_csv = doc_kwargs["document"].getvalue().decode("utf-8")
    assert "owned.example" in exported_csv
    assert "secret-other.example" not in exported_csv


def test_m6_n8n_workflow_json_is_valid_inactive_and_has_placeholders():
    workflow_path = (
        Path(__file__).resolve().parents[1]
        / "n8n"
        / "workflows"
        / "DELTA_MASTER_WORKFLOW.json"
    )
    workflow = json.loads(workflow_path.read_text(encoding="utf-8"))

    assert workflow["active"] is False

    nodes = {node["name"]: node for node in workflow["nodes"]}
    assert {
        "M6 Scheduled Report Trigger",
        "Build Report Request",
        "Fetch DELTA Summary",
        "Validate and Format Report",
        "Should Send Scheduled Report?",
        "Skip Duplicate Report",
        "Notify Admin (Scheduled Report)",
        "Record Scheduled Report Sent",
        "Handle Scheduled Report Error",
    } <= set(nodes)
    assert (
        nodes["Fetch DELTA Summary"]["credentials"]["httpHeaderAuth"]["id"]
        == "REPLACE_AFTER_IMPORT"
    )
    assert (
        nodes["Notify Admin (Scheduled Report)"]["credentials"]["telegramApi"]["id"]
        == "REPLACE_AFTER_IMPORT"
    )
    assert (
        "REPLACE_WITH_ADMIN_TELEGRAM_CHAT_ID"
        in nodes["Notify Admin (Scheduled Report)"]["parameters"]["chatId"]
    )
    assert "sqlite" not in json.dumps(workflow).lower()
    for source, mapping in workflow["connections"].items():
        assert source in nodes
        for branch in mapping["main"]:
            for link in branch:
                assert link["node"] in nodes
