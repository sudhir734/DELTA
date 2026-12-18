from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from html import escape as html_escape
from uuid import uuid4

from core.models import (
    ConfidenceLevel,
    RepoScanEvent,
    RiskCategory,
)
from core.repo_scanner.analyzers import (
    analyze_file_content,
    parse_dependency_manifest,
)
from core.repo_scanner.github_client import (
    GitHubRepoClient,
    classify_repo_file_priority,
    select_eligible_repo_files,
)
from core.repo_scanner.models import (
    RepoDependencyObservation,
    RepoFileAnalysis,
    RepoFileHashResult,
    RepoFinding,
    RepoIdentifier,
    RepoProviderStatus,
    RepoRiskSummary,
    RepoScanReport,
    RepoScanStatus,
    parse_github_repo_target,
)
from core.repo_scanner.reputation import (
    FileHashReputationChecker,
    compute_sha256_hex,
)
from database.connection import DatabaseError
from database.repo_scanner_repository import RepoScannerRepository
from integrations.n8n_client import N8nClient

logger = logging.getLogger(__name__)

_SEV_WEIGHT = {
    "CRITICAL": 30.0,
    "HIGH": 18.0,
    "MEDIUM": 8.0,
    "LOW": 3.0,
    "INFO": 0.0,
}
_SECRET_WEIGHT = {
    "CRITICAL": 15.0,
    "HIGH": 10.0,
    "MEDIUM": 6.0,
    "LOW": 3.0,
    "INFO": 0.0,
}
_CONF_MULT = {
    ConfidenceLevel.HIGH: 1.0,
    ConfidenceLevel.MEDIUM: 0.75,
    ConfidenceLevel.LOW: 0.50,
}


def _safe_text(raw: str | None, max_len: int = 240) -> str:
    if not raw:
        return "unknown"
    return "".join(ch if ch.isprintable() else " " for ch in raw).strip()[:max_len] or "unknown"


def compute_repo_risk_summary(
    *,
    findings: Sequence[RepoFinding],
    secrets: Sequence[RepoFinding],
    file_hashes: Sequence[RepoFileHashResult],
    files_analyzed: int,
) -> RepoRiskSummary:
    """Compute explainable DELTA repository risk score aligned with core RiskCategory bands."""
    all_findings = list(findings) + list(secrets)
    sev_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in all_findings:
        sev_dist[f.severity] = sev_dist.get(f.severity, 0) + 1

    if files_analyzed == 0 and not all_findings:
        return RepoRiskSummary(
            risk_score=None,
            risk_category=RiskCategory.UNKNOWN,
            confidence=ConfidenceLevel.LOW,
            severity_distribution=sev_dist,
            contributing_factors=["No eligible source or configuration files were analyzed."],
            explanation="No files could be analyzed; UNKNOWN status never implies the repository is safe.",
        )

    code_raw = sum(
        _SEV_WEIGHT.get(f.severity, 0.0) * _CONF_MULT.get(f.confidence, 0.5)
        for f in findings
    )
    finding_comp = min(70, round(code_raw))

    secret_raw = sum(
        _SECRET_WEIGHT.get(s.severity, 0.0) * _CONF_MULT.get(s.confidence, 0.5)
        for s in secrets
    )
    secret_comp = min(20, round(secret_raw))

    has_malicious = any(h.reputation_status == "malicious" for h in file_hashes)
    has_suspicious = any(h.reputation_status == "suspicious" for h in file_hashes)
    rep_comp = 10 if has_malicious else (5 if has_suspicious else 0)

    total = min(100, finding_comp + secret_comp + rep_comp)
    category = (
        RiskCategory.CRITICAL
        if total >= 90
        else RiskCategory.HIGH
        if total >= 70
        else RiskCategory.MEDIUM
        if total >= 40
        else RiskCategory.LOW
    )

    high_conf_count = sum(1 for f in all_findings if f.confidence == ConfidenceLevel.HIGH)
    overall_conf = (
        ConfidenceLevel.HIGH
        if files_analyzed >= 5 or high_conf_count > 0
        else ConfidenceLevel.MEDIUM
        if files_analyzed >= 1
        else ConfidenceLevel.LOW
    )

    factors: list[str] = []
    if finding_comp > 0:
        factors.append(
            f"Static/Workflow/Config findings contributed {finding_comp}/70 points ({len(findings)} finding(s))."
        )
    if secret_comp > 0:
        factors.append(
            f"Masked secret detections contributed {secret_comp}/20 points ({len(secrets)} potential secret(s))."
        )
    if rep_comp > 0:
        factors.append(
            f"File SHA-256 reputation contributed {rep_comp}/10 points."
        )
    if total == 0:
        factors.append(
            "Zero rule matches detected across inspected files; static rules are non-exhaustive and never prove repository safety."
        )

    explanation = (
        f"Score={total}/100 ({category.value}) | Code/Workflow/Config={finding_comp}/70 | "
        f"Secrets={secret_comp}/20 | FileReputation={rep_comp}/10"
    )
    return RepoRiskSummary(
        risk_score=total,
        risk_category=category,
        confidence=overall_conf,
        severity_distribution=sev_dist,
        finding_score_component=finding_comp,
        secret_score_component=secret_comp,
        reputation_score_component=rep_comp,
        contributing_factors=factors,
        explanation=explanation,
    )


class RepoScannerService:
    """Orchestrates M11 GitHub repository static analysis, masked secrets, SHA-256 rep, and deps."""

    def __init__(
        self,
        *,
        github_client: GitHubRepoClient,
        hash_checker: FileHashReputationChecker,
        repo_storage: RepoScannerRepository | None = None,
        n8n_client: N8nClient | None = None,
        enabled: bool = True,
        max_files: int = 40,
        max_file_bytes: int = 131072,
        max_total_bytes: int = 2097152,
        max_repo_size_kb: int = 102400,
        max_concurrency: int = 4,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._github = github_client
        self._hash_checker = hash_checker
        self._storage = repo_storage
        self._n8n = n8n_client
        self._enabled = enabled
        self._max_files = max(1, min(max_files, 100))
        self._max_file_bytes = max(1024, max_file_bytes)
        self._max_total_bytes = max(4096, max_total_bytes)
        self._max_repo_size_kb = max(100, max_repo_size_kb)
        self._max_concurrency = max(1, min(max_concurrency, 10))
        self._wall_clock = wall_clock

    async def scan_repository(
        self,
        raw_target: str,
        *,
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
    ) -> RepoScanReport:
        started_at = self._wall_clock()
        scan_id = str(uuid4())
        repo_id: RepoIdentifier = parse_github_repo_target(raw_target)

        if not self._enabled:
            completed = self._wall_clock()
            report = self._failed_report(
                scan_id=scan_id,
                raw_target=raw_target,
                repo=repo_id,
                statuses=[
                    RepoProviderStatus(
                        provider_name="repo_scanner",
                        status="DISABLED",
                        retrieved_at=completed,
                        error_message="GitHub repository scanner module is disabled.",
                    )
                ],
                recommendation="Enable REPO_SCANNER_ENABLED=true in environment settings.",
                started_at=started_at,
                completed_at=completed,
            )
            await self._persist_and_notify(
                report, telegram_user_id=telegram_user_id, api_identity=api_identity
            )
            return report

        statuses: list[RepoProviderStatus] = []
        metadata, meta_status = await self._github.get_metadata(repo_id)
        statuses.append(meta_status)

        if metadata is None:
            completed = self._wall_clock()
            report = self._failed_report(
                scan_id=scan_id,
                raw_target=raw_target,
                repo=repo_id,
                statuses=statuses,
                recommendation=meta_status.error_message
                or "Verify the repository exists, is public (or GITHUB_TOKEN is authorized), and try again.",
                started_at=started_at,
                completed_at=completed,
            )
            await self._persist_and_notify(
                report, telegram_user_id=telegram_user_id, api_identity=api_identity
            )
            return report

        if metadata.size_kb is not None and metadata.size_kb > self._max_repo_size_kb:
            completed = self._wall_clock()
            statuses.append(
                RepoProviderStatus(
                    provider_name="repo_bounds",
                    status="OVERSIZED",
                    retrieved_at=completed,
                    error_message=(
                        f"Repository reported size {metadata.size_kb} KB exceeds configured safety cap "
                        f"({self._max_repo_size_kb} KB)."
                    ),
                )
            )
            report = RepoScanReport(
                scan_id=scan_id,
                submitted_target=raw_target.strip(),
                owner=repo_id.owner,
                repo_name=repo_id.repo,
                full_name=repo_id.full_name,
                canonical_url=repo_id.canonical_url,
                scan_status="failed",
                metadata=metadata,
                risk_summary=compute_repo_risk_summary(
                    findings=[], secrets=[], file_hashes=[], files_analyzed=0
                ),
                provider_statuses=statuses,
                recommendations=[
                    "Repository exceeds configured maximum size ceiling; adjust REPO_MAX_REPO_SIZE_KB only for trusted audits."
                ],
                started_at=started_at,
                completed_at=completed,
            )
            await self._persist_and_notify(
                report, telegram_user_id=telegram_user_id, api_identity=api_identity
            )
            return report

        ref = repo_id.submitted_ref or metadata.default_branch
        blobs, truncated, tree_status = await self._github.get_tree_entries(repo_id, ref)
        statuses.append(tree_status)
        metadata = metadata.model_copy(update={"file_count": len(blobs)})

        if tree_status.status != "SUCCESS":
            completed = self._wall_clock()
            report = RepoScanReport(
                scan_id=scan_id,
                submitted_target=raw_target.strip(),
                owner=repo_id.owner,
                repo_name=repo_id.repo,
                full_name=repo_id.full_name,
                canonical_url=repo_id.canonical_url,
                scan_status="partial",
                metadata=metadata,
                risk_summary=compute_repo_risk_summary(
                    findings=[], secrets=[], file_hashes=[], files_analyzed=0
                ),
                provider_statuses=statuses,
                recommendations=[
                    "Repository metadata was retrieved, but file tree enumeration failed; re-run later."
                ],
                started_at=started_at,
                completed_at=completed,
            )
            await self._persist_and_notify(
                report, telegram_user_id=telegram_user_id, api_identity=api_identity
            )
            return report

        selected, skipped_pre = select_eligible_repo_files(
            blobs,
            max_files=self._max_files,
            max_file_bytes=self._max_file_bytes,
            max_total_bytes=self._max_total_bytes,
        )

        # Concurrently fetch & statically inspect selected files under bounded semaphore
        fetch_sem = asyncio.Semaphore(self._max_concurrency)

        async def _inspect_one(blob: dict[str, object]) -> tuple[
            RepoFileAnalysis,
            str | None,
            list[RepoFinding],
            list[RepoFinding],
            list[RepoDependencyObservation],
        ]:
            path = str(blob["path"])
            language = str(blob.get("language") or "") or None
            size = int(blob.get("size", 0))  # type: ignore[arg-type]
            async with fetch_sem:
                raw_bytes, err_msg = await self._github.get_file_bytes(
                    repo_id, path, ref, max_bytes=self._max_file_bytes
                )
            if raw_bytes is None:
                return (
                    RepoFileAnalysis(
                        file_path=path,
                        language=language,
                        file_size=size,
                        analyzed=False,
                        skip_reason=err_msg or "File fetch failed.",
                    ),
                    None,
                    [],
                    [],
                    [],
                )

            digest = compute_sha256_hex(raw_bytes)
            text = raw_bytes.decode("utf-8", errors="replace")
            analyzed_ts = self._wall_clock()
            code_f, sec_f = analyze_file_content(
                file_path=path,
                content_text=text,
                language=language,
                analyzed_at=analyzed_ts,
            )
            _rank, lang_hint = classify_repo_file_priority(path)
            deps = (
                parse_dependency_manifest(path, text)
                if lang_hint == "manifest"
                else []
            )
            return (
                RepoFileAnalysis(
                    file_path=path,
                    language=language,
                    file_size=len(raw_bytes),
                    sha256=digest,
                    analyzed=True,
                ),
                digest,
                code_f,
                sec_f,
                deps,
            )

        inspected_results = await asyncio.gather(
            *[_inspect_one(b) for b in selected], return_exceptions=False
        )

        file_analyses: list[RepoFileAnalysis] = []
        hashes_to_check: list[tuple[str, str]] = []
        code_findings: list[RepoFinding] = []
        secret_findings: list[RepoFinding] = []
        dependencies: list[RepoDependencyObservation] = []

        for fa, digest, cf, sf, df in inspected_results:
            file_analyses.append(fa)
            if digest is not None:
                hashes_to_check.append((fa.file_path, digest))
            code_findings.extend(cf)
            secret_findings.extend(sf)
            dependencies.extend(df)

        for skipped_item in skipped_pre:
            file_analyses.append(
                RepoFileAnalysis(
                    file_path=str(skipped_item["file_path"]),
                    language=skipped_item.get("language"),
                    file_size=skipped_item.get("file_size"),
                    analyzed=False,
                    skip_reason=str(skipped_item.get("skip_reason") or "Skipped."),
                )
            )

        hash_results, hash_status = await self._hash_checker.check_hashes(hashes_to_check)
        statuses.append(hash_status)
        rep_by_path = {h.file_path: h.reputation_status for h in hash_results}
        file_analyses = [
            fa.model_copy(
                update={
                    "reputation_status": rep_by_path.get(
                        fa.file_path, fa.reputation_status
                    )
                }
            )
            for fa in file_analyses
        ]

        files_analyzed_count = sum(1 for fa in file_analyses if fa.analyzed)
        risk_summary = compute_repo_risk_summary(
            findings=code_findings,
            secrets=secret_findings,
            file_hashes=hash_results,
            files_analyzed=files_analyzed_count,
        )

        capped_by_limits = any(
            not fa.analyzed
            and fa.skip_reason
            and (
                "max inspected files cap" in fa.skip_reason.lower()
                or "max total bytes cap" in fa.skip_reason.lower()
                or "exceeds max file size" in fa.skip_reason.lower()
            )
            for fa in file_analyses
        )
        partial_fetch_failures = any(
            not fa.analyzed
            and fa.skip_reason
            and "exceeds" not in fa.skip_reason.lower()
            and "unsupported" not in fa.skip_reason.lower()
            and "cap" not in fa.skip_reason.lower()
            and "binary" not in fa.skip_reason.lower()
            for fa in file_analyses
        )
        scan_status: RepoScanStatus = (
            "partial"
            if (
                truncated
                or capped_by_limits
                or partial_fetch_failures
                or files_analyzed_count == 0
            )
            else "completed"
        )

        recommendations = self._build_recommendations(
            code_findings=code_findings,
            secret_findings=secret_findings,
            hash_results=hash_results,
            dependencies=dependencies,
            truncated=truncated,
            capped_by_limits=capped_by_limits,
            partial_fetch_failures=partial_fetch_failures,
            files_analyzed_count=files_analyzed_count,
        )
        completed_at = self._wall_clock()
        report = RepoScanReport(
            scan_id=scan_id,
            submitted_target=raw_target.strip(),
            owner=repo_id.owner,
            repo_name=repo_id.repo,
            full_name=repo_id.full_name,
            canonical_url=repo_id.canonical_url,
            scan_status=scan_status,
            metadata=metadata,
            risk_summary=risk_summary,
            files_inspected=file_analyses,
            findings=code_findings,
            secret_summary=secret_findings,
            file_hashes=hash_results,
            dependencies=dependencies,
            provider_statuses=statuses,
            recommendations=recommendations,
            started_at=started_at,
            completed_at=completed_at,
        )
        await self._persist_and_notify(
            report, telegram_user_id=telegram_user_id, api_identity=api_identity
        )
        return report

    @staticmethod
    def _failed_report(
        *,
        scan_id: str,
        raw_target: str,
        repo: RepoIdentifier,
        statuses: list[RepoProviderStatus],
        recommendation: str,
        started_at: datetime,
        completed_at: datetime,
    ) -> RepoScanReport:
        return RepoScanReport(
            scan_id=scan_id,
            submitted_target=raw_target.strip(),
            owner=repo.owner,
            repo_name=repo.repo,
            full_name=repo.full_name,
            canonical_url=repo.canonical_url,
            scan_status="failed",
            metadata=None,
            risk_summary=compute_repo_risk_summary(
                findings=[], secrets=[], file_hashes=[], files_analyzed=0
            ),
            provider_statuses=statuses,
            recommendations=[recommendation],
            started_at=started_at,
            completed_at=completed_at,
        )

    @staticmethod
    def _build_recommendations(
        *,
        code_findings: Sequence[RepoFinding],
        secret_findings: Sequence[RepoFinding],
        hash_results: Sequence[RepoFileHashResult],
        dependencies: Sequence[RepoDependencyObservation],
        truncated: bool,
        capped_by_limits: bool = False,
        partial_fetch_failures: bool = False,
        files_analyzed_count: int = 0,
    ) -> list[str]:
        recs: list[str] = []
        if secret_findings:
            recs.append(
                f"Rotate and revoke {len(secret_findings)} potential credential exposure(s) immediately and purge from Git history."
            )
        crit_high = sum(
            1 for f in code_findings if f.severity in {"CRITICAL", "HIGH"}
        )
        if crit_high:
            recs.append(
                f"Review {crit_high} CRITICAL/HIGH static code or GitHub Actions workflow indicator(s) before trusting or running this repository."
            )
        if any(h.reputation_status in {"malicious", "suspicious"} for h in hash_results):
            recs.append(
                "Quarantine files whose SHA-256 hashes were flagged malicious/suspicious by VirusTotal."
            )
        if dependencies:
            recs.append(
                f"Correlate {len(dependencies)} parsed manifest dependency observation(s) with DELTA M10 /vulns vulnerability intelligence."
            )
        if truncated:
            recs.append(
                "Partial scan: GitHub file tree response was truncated; uninspected paths were not evaluated."
            )
        if capped_by_limits:
            recs.append(
                "Partial scan: one or more eligible files were skipped because repository file-count or byte-size scan limits were reached."
            )
        if partial_fetch_failures:
            recs.append(
                "Partial scan: one or more selected files failed content retrieval or decoding; re-run or inspect skipped entries."
            )
        if files_analyzed_count == 0:
            recs.append(
                "Partial scan: zero eligible text files were analyzed; risk remains UNKNOWN until supported source or configuration files are inspected."
            )
        if not recs:
            recs.append(
                "No rule matches observed across inspected files; treat static clean status cautiously and verify maintainer provenance."
            )
        return recs

    async def _persist_and_notify(
        self,
        report: RepoScanReport,
        *,
        telegram_user_id: int | None,
        api_identity: str | None,
    ) -> None:
        files_analyzed = sum(1 for fa in report.files_inspected if fa.analyzed)
        all_findings = list(report.findings) + list(report.secret_summary)

        if self._storage is not None and (
            telegram_user_id is not None or api_identity is not None
        ):
            try:
                self._storage.save_repo_scan(
                    scan_id=report.scan_id,
                    telegram_user_id=telegram_user_id,
                    api_identity=api_identity,
                    submitted_target=report.submitted_target,
                    owner=report.owner,
                    repo_name=report.repo_name,
                    full_name=report.full_name,
                    scan_status=report.scan_status,
                    risk_score=report.risk_summary.risk_score,
                    risk_category=report.risk_summary.risk_category.value,
                    confidence=report.risk_summary.confidence.value,
                    finding_count=len(all_findings),
                    secret_count=len(report.secret_summary),
                    dependency_count=len(report.dependencies),
                    files_analyzed=files_analyzed,
                    report_payload=report.model_dump(mode="json"),
                    metadata_payload=(
                        report.metadata.model_dump(mode="json")
                        if report.metadata
                        else None
                    ),
                    file_rows=[fa.model_dump(mode="json") for fa in report.files_inspected],
                    finding_rows=[
                        {
                            "finding_category": item.finding_category,
                            "rule_id": item.rule_id,
                            "title": item.title,
                            "severity": item.severity,
                            "confidence": item.confidence.value,
                            "file_path": item.file_path,
                            "line_number": item.line_number,
                            "masked_evidence": item.masked_evidence,
                            "payload": item.model_dump(mode="json"),
                        }
                        for item in all_findings
                    ],
                    dependency_rows=[
                        {
                            "manifest_path": dep.manifest_path,
                            "ecosystem": dep.ecosystem,
                            "package_name": dep.package_name,
                            "declared_version": dep.declared_version,
                            "normalized_version": dep.normalized_version,
                            "payload": dep.model_dump(mode="json"),
                        }
                        for dep in report.dependencies
                    ],
                    created_at=report.completed_at,
                )
            except DatabaseError as exc:
                logger.warning(
                    "Failed persisting repo scan %s (%s).",
                    report.scan_id,
                    type(exc).__name__,
                )

        if self._n8n is not None:
            failed_provs = [
                s.provider_name
                for s in report.provider_statuses
                if s.status in {"UNAVAILABLE", "TIMEOUT", "RATE_LIMITED", "BLOCKED_SSRF", "UNAUTHORIZED", "FORBIDDEN", "NOT_FOUND", "OVERSIZED"}
            ]
            event = RepoScanEvent(
                scan_id=report.scan_id,
                repository=report.full_name,
                scan_status=report.scan_status,
                risk_score=report.risk_summary.risk_score,
                risk_category=report.risk_summary.risk_category,
                finding_count=len(all_findings),
                secret_count=len(report.secret_summary),
                dependency_count=len(report.dependencies),
                failed_providers=failed_provs,
                correlation_id=report.scan_id,
                occurred_at=report.completed_at,
            )
            try:
                await self._n8n.send_repo_scan_event(event)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Failed sending repository scan n8n event (%s).",
                    type(exc).__name__,
                )


def export_repo_report_json(report: RepoScanReport) -> bytes:
    return json.dumps(
        report.model_dump(mode="json"),
        indent=2,
        ensure_ascii=False,
    ).encode("utf-8")


def export_repo_report_csv(report: RepoScanReport) -> bytes:
    """Render findings CSV with strict formula-injection mitigation & masked secrets."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "scan_id",
            "repository",
            "category",
            "rule_id",
            "severity",
            "confidence",
            "file_path",
            "line_number",
            "title",
            "masked_evidence",
            "analyzed_at",
        ]
    )

    def _safe_csv(val: object) -> str:
        s = str(val or "")
        if s.startswith(("=", "+", "-", "@", "\t", "\r")):
            return f"'{s}"
        return s

    for f in list(report.findings) + list(report.secret_summary):
        writer.writerow(
            [
                _safe_csv(report.scan_id),
                _safe_csv(report.full_name),
                _safe_csv(f.finding_category),
                _safe_csv(f.rule_id),
                _safe_csv(f.severity),
                _safe_csv(f.confidence.value),
                _safe_csv(f.file_path),
                f.line_number if f.line_number is not None else "",
                _safe_csv(f.title),
                _safe_csv(f.masked_evidence),
                _safe_csv(f.analyzed_at.isoformat()),
            ]
        )
    return buf.getvalue().encode("utf-8")


def format_telegram_repo_report(report: RepoScanReport) -> str:
    """Format a safe HTML Telegram summary for /repo and /repo_report (secrets masked)."""
    score_text = (
        f"{report.risk_summary.risk_score}/100 ({report.risk_summary.risk_category.value})"
        if report.risk_summary.risk_score is not None
        else f"N/A ({report.risk_summary.risk_category.value})"
    )
    analyzed_count = sum(1 for fa in report.files_inspected if fa.analyzed)
    lines = [
        "<b>DELTA GitHub Repository Security Scan</b>",
        f"Scan ID: <code>{html_escape(report.scan_id)}</code>",
        f"Repository: <code>{html_escape(_safe_text(report.full_name, 160))}</code>",
        f"Status: {html_escape(report.scan_status.upper())}",
        f"Risk Score: {html_escape(score_text)} | Confidence: {html_escape(report.risk_summary.confidence.value)}",
        f"Files Analyzed: {analyzed_count} | Findings: {len(report.findings)} | Masked Secrets: {len(report.secret_summary)} | Dependencies: {len(report.dependencies)}",
    ]
    if report.metadata is not None:
        lines.append(
            f"Meta: {html_escape(report.metadata.visibility)} | branch <code>{html_escape(_safe_text(report.metadata.default_branch, 64))}</code> | lang {html_escape(_safe_text(report.metadata.primary_language, 40))} | stars {report.metadata.stars_count if report.metadata.stars_count is not None else 'N/A'}"
        )

    combined = list(report.secret_summary) + list(report.findings)
    if combined:
        lines.append("\n<b>Top Findings (Secrets Masked):</b>")
        for f in combined[:6]:
            loc = f"{f.file_path}:{f.line_number}" if f.line_number else f.file_path
            lines.append(
                f"• [{html_escape(f.severity)}] <code>{html_escape(_safe_text(loc, 90))}</code> — "
                f"{html_escape(_safe_text(f.title, 100))} ({html_escape(f.rule_id)})"
            )
    if report.recommendations:
        lines.append("\n<b>Recommendations:</b>")
        for rec in report.recommendations[:3]:
            lines.append(f"• {html_escape(_safe_text(rec, 200))}")
    lines.append(
        f"\nUse <code>/repo_status {html_escape(report.scan_id)}</code> or "
        f"<code>/repo_report {html_escape(report.scan_id)}</code>."
    )
    return "\n".join(lines)
