import csv
import io
import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from core.models import (
    ConfidenceLevel,
    ProviderResult,
    ProviderStatus,
    RiskCategory,
)
from core.risk_engine import assess_risk
from database.models import ScanRecord, ScanStatus, ScanTargetType

ExportFormat = Literal["json", "csv"]
SummaryPeriod = Literal["daily", "weekly"]

_LIMITATIONS_TEXT = (
    "Only configured provider evidence is assessed. Missing, expired, or "
    "unavailable provider findings are never converted to zero detections and "
    "do not prove that a target is safe."
)
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _normalize_utc(value: datetime | None = None) -> datetime:
    current = value or datetime.now(UTC)
    if current.tzinfo is None:
        return current.replace(tzinfo=UTC)
    return current.astimezone(UTC)


def _csv_safe_cell(value: str) -> str:
    if value.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{value}"
    return value


def _summarize_providers(results: Sequence[ProviderResult]) -> str:
    if not results:
        return "No provider results recorded"
    parts = []
    for item in results:
        if item.provider_status == ProviderStatus.SUCCESS:
            malicious = (
                str(item.malicious) if item.malicious is not None else "Unavailable"
            )
            suspicious = (
                str(item.suspicious)
                if item.suspicious is not None
                else "Unavailable"
            )
            parts.append(
                f"{item.provider_name}: SUCCESS "
                f"(malicious={malicious}, suspicious={suspicious})"
            )
        else:
            parts.append(f"{item.provider_name}: {item.provider_status.value}")
    return "; ".join(parts)


class IndividualScanReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    target: str
    target_type: ScanTargetType
    risk_score: int | None = Field(default=None, ge=0, le=100)
    risk_category: RiskCategory
    confidence: ConfidenceLevel | None = None
    provider_results: list[ProviderResult]
    scan_status: ScanStatus
    created_at: datetime
    generated_at: datetime
    reasons: list[str]
    evidence_summary: str
    missing_sources: list[str]
    explanation: str
    limitations: str


class FlaggedTargetSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    target: str
    target_type: ScanTargetType
    risk_category: RiskCategory
    risk_score: int | None = Field(default=None, ge=0, le=100)
    created_at: datetime


class ScanSummaryReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    period: Literal["daily", "weekly", "custom"]
    period_start: datetime
    period_end: datetime
    generated_at: datetime
    total_scans: int = Field(ge=0)
    by_risk_category: dict[str, int]
    by_scan_status: dict[str, int]
    by_target_type: dict[str, int]
    high_or_critical_count: int = Field(ge=0)
    unavailable_or_failed_count: int = Field(ge=0)
    top_flagged_targets: list[FlaggedTargetSummary]
    explanation: str
    limitations: str


class ReportingService:
    """Reusable M6 reporting and export service built on M1-M5 scan records."""

    @staticmethod
    def resolve_summary_window(
        period: SummaryPeriod,
        *,
        start_at: datetime | None = None,
        end_at: datetime | None = None,
        now: datetime | None = None,
    ) -> tuple[Literal["daily", "weekly", "custom"], datetime, datetime]:
        current = _normalize_utc(now)
        if start_at is not None or end_at is not None:
            resolved_end = _normalize_utc(end_at) if end_at else current
            delta = timedelta(days=1 if period == "daily" else 7)
            resolved_start = (
                _normalize_utc(start_at) if start_at else resolved_end - delta
            )
            if resolved_start > resolved_end:
                raise ValueError("start_date must not be after end_date.")
            effective_period: Literal["daily", "weekly", "custom"] = (
                "custom" if (start_at is not None and end_at is not None) else period
            )
            return effective_period, resolved_start, resolved_end

        delta = timedelta(days=1 if period == "daily" else 7)
        return period, current - delta, current

    def build_individual_report(
        self,
        record: ScanRecord,
        *,
        now: datetime | None = None,
    ) -> IndividualScanReport:
        generated_at = _normalize_utc(now)
        created_at = _normalize_utc(record.created_at)
        assessment = assess_risk(record.provider_results, now=created_at)

        score_text = (
            f"{record.risk_score}/100"
            if record.risk_score is not None
            else "Unavailable"
        )
        confidence_text = (
            record.confidence.value if record.confidence is not None else "Unavailable"
        )
        if record.risk_category in (RiskCategory.CRITICAL, RiskCategory.HIGH):
            category_note = (
                f"Classified as {record.risk_category.value} ({score_text}, "
                f"confidence {confidence_text}) based on available provider detections."
            )
        elif record.risk_category == RiskCategory.MEDIUM:
            category_note = (
                f"Classified as MEDIUM ({score_text}, confidence {confidence_text}); "
                "moderate warning signals were observed."
            )
        elif record.risk_category == RiskCategory.LOW:
            category_note = (
                f"Classified as LOW ({score_text}, confidence {confidence_text}); "
                "no malicious detections were reported, which does not prove safety."
            )
        else:
            category_note = (
                "Classified as UNKNOWN because no usable provider risk evidence "
                "was available; unavailable intelligence must not be treated as safe."
            )

        reasons_text = " ".join(assessment.reasons)
        explanation = f"{category_note} {reasons_text}".strip()

        return IndividualScanReport(
            scan_id=record.id,
            target=record.target,
            target_type=record.target_type,
            risk_score=record.risk_score,
            risk_category=record.risk_category,
            confidence=record.confidence,
            provider_results=record.provider_results,
            scan_status=record.scan_status,
            created_at=created_at,
            generated_at=generated_at,
            reasons=assessment.reasons,
            evidence_summary=assessment.evidence_summary,
            missing_sources=assessment.missing_sources,
            explanation=explanation,
            limitations=_LIMITATIONS_TEXT,
        )

    @staticmethod
    def format_individual_text(report: IndividualScanReport) -> str:
        score = (
            f"{report.risk_score}/100"
            if report.risk_score is not None
            else "Unavailable"
        )
        confidence = (
            report.confidence.value if report.confidence is not None else "Unavailable"
        )
        lines = [
            "DELTA — INDIVIDUAL SCAN REPORT",
            f"Scan ID: {report.scan_id}",
            f"Target: {report.target} ({report.target_type})",
            f"Scan Status: {report.scan_status.value}",
            f"Risk Category: {report.risk_category.value}",
            f"Risk Score: {score}",
            f"Confidence: {confidence}",
            f"Scan Time (UTC): {report.created_at.isoformat()}",
            "",
            "Provider Findings:",
        ]
        if not report.provider_results:
            lines.append("- No provider results recorded.")
        for result in report.provider_results:
            malicious = (
                str(result.malicious)
                if result.malicious is not None
                else "Unavailable"
            )
            suspicious = (
                str(result.suspicious)
                if result.suspicious is not None
                else "Unavailable"
            )
            harmless = (
                str(result.harmless)
                if result.harmless is not None
                else "Unavailable"
            )
            undetected = (
                str(result.undetected)
                if result.undetected is not None
                else "Unavailable"
            )
            lines.append(
                f"- {result.provider_name} [{result.provider_status.value}]: "
                f"malicious={malicious}, suspicious={suspicious}, "
                f"harmless={harmless}, undetected={undetected}"
            )
        lines.extend(
            [
                "",
                "Explanation:",
                report.explanation,
                "",
                f"Limitations: {report.limitations}",
            ]
        )
        return "\n".join(lines)

    def export_json(
        self,
        records: Sequence[ScanRecord],
        *,
        total_records: int | None = None,
        start_at: datetime | None = None,
        end_at: datetime | None = None,
        now: datetime | None = None,
    ) -> str:
        generated_at = _normalize_utc(now)
        reports = [
            self.build_individual_report(record, now=generated_at).model_dump(
                mode="json"
            )
            for record in records
        ]
        payload = {
            "report_type": "scan_export",
            "generated_at": generated_at.isoformat(),
            "period_start": _normalize_utc(start_at).isoformat()
            if start_at is not None
            else None,
            "period_end": _normalize_utc(end_at).isoformat()
            if end_at is not None
            else None,
            "total_records": total_records
            if total_records is not None
            else len(reports),
            "exported_records": len(reports),
            "limitations": _LIMITATIONS_TEXT,
            "scans": reports,
        }
        return json.dumps(payload, indent=2, ensure_ascii=False)

    def export_csv(self, records: Sequence[ScanRecord]) -> str:
        buffer = io.StringIO()
        fieldnames = [
            "scan_id",
            "target",
            "target_type",
            "risk_score",
            "risk_category",
            "confidence",
            "scan_status",
            "created_at",
            "providers_summary",
            "explanation",
        ]
        writer = csv.DictWriter(buffer, fieldnames=fieldnames)
        writer.writeheader()
        for record in records:
            report = self.build_individual_report(record)
            writer.writerow(
                {
                    "scan_id": report.scan_id,
                    "target": _csv_safe_cell(report.target),
                    "target_type": report.target_type,
                    "risk_score": (
                        str(report.risk_score)
                        if report.risk_score is not None
                        else "Unavailable"
                    ),
                    "risk_category": report.risk_category.value,
                    "confidence": (
                        report.confidence.value
                        if report.confidence is not None
                        else "Unavailable"
                    ),
                    "scan_status": report.scan_status.value,
                    "created_at": report.created_at.isoformat(),
                    "providers_summary": _csv_safe_cell(
                        _summarize_providers(report.provider_results)
                    ),
                    "explanation": _csv_safe_cell(report.explanation),
                }
            )
        return buffer.getvalue()

    def build_summary(
        self,
        records: Sequence[ScanRecord],
        *,
        period: Literal["daily", "weekly", "custom"],
        period_start: datetime,
        period_end: datetime,
        now: datetime | None = None,
    ) -> ScanSummaryReport:
        generated_at = _normalize_utc(now)
        start_utc = _normalize_utc(period_start)
        end_utc = _normalize_utc(period_end)

        by_risk: dict[str, int] = {cat.value: 0 for cat in RiskCategory}
        by_status: dict[str, int] = {status.value: 0 for status in ScanStatus}
        by_type: dict[str, int] = {"URL": 0, "DOMAIN": 0, "IP": 0}
        flagged: list[FlaggedTargetSummary] = []

        for record in records:
            by_risk[record.risk_category.value] = (
                by_risk.get(record.risk_category.value, 0) + 1
            )
            by_status[record.scan_status.value] = (
                by_status.get(record.scan_status.value, 0) + 1
            )
            by_type[record.target_type] = by_type.get(record.target_type, 0) + 1
            if record.risk_category in (
                RiskCategory.CRITICAL,
                RiskCategory.HIGH,
            ):
                flagged.append(
                    FlaggedTargetSummary(
                        scan_id=record.id,
                        target=record.target,
                        target_type=record.target_type,
                        risk_category=record.risk_category,
                        risk_score=record.risk_score,
                        created_at=_normalize_utc(record.created_at),
                    )
                )

        flagged.sort(
            key=lambda item: (
                1 if item.risk_category == RiskCategory.CRITICAL else 0,
                item.risk_score if item.risk_score is not None else -1,
                item.created_at,
            ),
            reverse=True,
        )
        top_flagged = flagged[:5]

        total = len(records)
        high_or_critical = (
            by_risk[RiskCategory.HIGH.value] + by_risk[RiskCategory.CRITICAL.value]
        )
        unavailable_or_failed = (
            by_risk[RiskCategory.UNKNOWN.value]
            + by_status[ScanStatus.FAILED.value]
            + by_status[ScanStatus.PARTIAL.value]
        )
        # Keep bounded by total scans if UNKNOWN and FAILED overlap on the same scan.
        unavailable_records = sum(
            1
            for record in records
            if record.risk_category == RiskCategory.UNKNOWN
            or record.scan_status in (ScanStatus.FAILED, ScanStatus.PARTIAL)
        )

        if total == 0:
            explanation = (
                f"No scans were recorded during this {period} window "
                f"({start_utc.isoformat()} to {end_utc.isoformat()})."
            )
        else:
            explanation = (
                f"Recorded {total} scan(s) during the {period} window: "
                f"{by_risk['CRITICAL']} CRITICAL, {by_risk['HIGH']} HIGH, "
                f"{by_risk['MEDIUM']} MEDIUM, {by_risk['LOW']} LOW, and "
                f"{by_risk['UNKNOWN']} UNKNOWN. "
                f"{unavailable_records} scan(s) had missing, partial, or failed "
                "provider intelligence and were not treated as safe."
            )
            _ = unavailable_or_failed  # clarity; exact unique record count used above

        return ScanSummaryReport(
            period=period,
            period_start=start_utc,
            period_end=end_utc,
            generated_at=generated_at,
            total_scans=total,
            by_risk_category=by_risk,
            by_scan_status=by_status,
            by_target_type=by_type,
            high_or_critical_count=high_or_critical,
            unavailable_or_failed_count=unavailable_records,
            top_flagged_targets=top_flagged,
            explanation=explanation,
            limitations=_LIMITATIONS_TEXT,
        )

    @staticmethod
    def format_summary_text(summary: ScanSummaryReport) -> str:
        lines = [
            f"DELTA — {summary.period.upper()} SECURITY SUMMARY",
            f"Window: {summary.period_start.isoformat()} to {summary.period_end.isoformat()}",
            f"Total Scans: {summary.total_scans}",
            (
                "Risk Breakdown: "
                f"CRITICAL={summary.by_risk_category.get('CRITICAL', 0)}, "
                f"HIGH={summary.by_risk_category.get('HIGH', 0)}, "
                f"MEDIUM={summary.by_risk_category.get('MEDIUM', 0)}, "
                f"LOW={summary.by_risk_category.get('LOW', 0)}, "
                f"UNKNOWN={summary.by_risk_category.get('UNKNOWN', 0)}"
            ),
            (
                "Scan Statuses: "
                f"completed={summary.by_scan_status.get('completed', 0)}, "
                f"partial={summary.by_scan_status.get('partial', 0)}, "
                f"failed={summary.by_scan_status.get('failed', 0)}"
            ),
            f"Summary: {summary.explanation}",
        ]
        if summary.top_flagged_targets:
            lines.append("")
            lines.append("Top Flagged Targets:")
            for item in summary.top_flagged_targets:
                score = (
                    f"{item.risk_score}/100"
                    if item.risk_score is not None
                    else "Unavailable"
                )
                lines.append(
                    f"- {item.target} ({item.target_type}) — "
                    f"{item.risk_category.value} ({score})"
                )
        lines.extend(["", f"Limitations: {summary.limitations}"])
        return "\n".join(lines)
