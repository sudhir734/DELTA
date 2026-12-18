from __future__ import annotations

import hashlib
import posixpath
import re
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.models import ConfidenceLevel, RiskCategory

_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

FindingSeverity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
FindingCategory = Literal["code", "workflow", "config", "secret"]
RepoScanStatus = Literal["completed", "partial", "failed"]
HashReputationStatus = Literal[
    "clean",
    "suspicious",
    "malicious",
    "unknown",
    "unavailable",
    "skipped",
]


def _utc_required(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _utc_optional(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return _utc_required(value)


class RepoIdentifier(BaseModel):
    model_config = ConfigDict(extra="forbid")

    owner: str = Field(min_length=1, max_length=100)
    repo: str = Field(min_length=1, max_length=128)
    full_name: str = Field(min_length=3, max_length=256)
    canonical_url: str
    submitted_ref: str | None = None


def parse_github_repo_target(raw: str) -> RepoIdentifier:
    """Validate and canonicalize an `owner/repo` or `https://github.com/owner/repo` target."""
    if not isinstance(raw, str):
        raise TypeError("Repository target must be a string.")
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > 2048 or any(ch.isspace() for ch in cleaned):
        raise ValueError("Invalid GitHub repository target.")

    ref_hint: str | None = None
    if "://" in cleaned:
        parsed = urlsplit(cleaned)
        if parsed.scheme.lower() != "https":
            raise ValueError("Only HTTPS GitHub repository URLs are supported.")
        if parsed.username or parsed.password:
            raise ValueError("Embedded URL credentials are not permitted.")
        host = (parsed.hostname or "").lower()
        if host not in {"github.com", "www.github.com"}:
            raise ValueError("Unsupported repository host; only github.com is supported.")
        segments = [seg for seg in parsed.path.split("/") if seg]
        if len(segments) < 2:
            raise ValueError("GitHub URL must include both owner and repository name.")
        owner, repo_part = segments[0], segments[1]
        if len(segments) >= 4 and segments[2] in {"tree", "blob"}:
            ref_hint = segments[3].strip() or None
    else:
        if cleaned.startswith(("/", "\\", ".")) or ":" in cleaned or "\\" in cleaned:
            raise ValueError("Invalid repository format. Expected owner/repo or GitHub URL.")
        parts = cleaned.split("/")
        if len(parts) != 2:
            raise ValueError("Expected repository format 'owner/repo' or full GitHub URL.")
        owner, repo_part = parts[0], parts[1]

    repo_part = repo_part.removesuffix(".git")

    if not owner or not repo_part or repo_part in {".", ".."}:
        raise ValueError("Invalid GitHub owner or repository name.")
    if not _OWNER_RE.fullmatch(owner):
        raise ValueError("Invalid GitHub owner identifier.")
    if not _REPO_RE.fullmatch(repo_part) or ".." in repo_part:
        raise ValueError("Invalid GitHub repository identifier.")

    owner_norm = owner.strip()
    repo_norm = repo_part.strip()
    full_name = f"{owner_norm}/{repo_norm}"
    return RepoIdentifier(
        owner=owner_norm,
        repo=repo_norm,
        full_name=full_name,
        canonical_url=f"https://github.com/{full_name}",
        submitted_ref=ref_hint,
    )


def validate_safe_repo_path(path: str) -> str:
    """Ensure a repository relative path cannot perform directory traversal."""
    if not isinstance(path, str):
        raise TypeError("Repository file path must be a string.")
    if "\x00" in path or "\\" in path:
        raise ValueError("Unsafe characters in repository file path.")
    stripped = path.lstrip("/")
    normalized = posixpath.normpath(stripped)
    if (
        not normalized
        or normalized in {".", ".."}
        or normalized.startswith("../")
        or "/../" in normalized
    ):
        raise ValueError("Unsafe path traversal in repository file path.")
    return normalized


def mask_secret_value(raw: str) -> tuple[str, str]:
    """Return (masked_preview, sha256_prefix_fingerprint) without storing raw secret material."""
    cleaned = "".join(ch if ch.isprintable() else "" for ch in raw).strip()
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:12]
    if len(cleaned) <= 8:
        masked = f"**** (sha256:{digest})"
    elif len(cleaned) <= 14:
        masked = f"{cleaned[:2]}****{cleaned[-2:]} (sha256:{digest})"
    else:
        masked = f"{cleaned[:4]}****{cleaned[-4:]} (sha256:{digest})"
    return masked, digest


class RepoMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full_name: str
    owner: str
    name: str
    description: str | None = None
    visibility: str = "public"
    default_branch: str = "main"
    created_at: datetime | None = None
    updated_at: datetime | None = None
    pushed_at: datetime | None = None
    primary_language: str | None = None
    topics: list[str] = Field(default_factory=list)
    stars_count: int | None = Field(default=None, ge=0)
    forks_count: int | None = Field(default=None, ge=0)
    license_name: str | None = None
    size_kb: int | None = Field(default=None, ge=0)
    file_count: int = Field(default=0, ge=0)
    archived: bool = False
    html_url: str | None = None
    source: str = "GitHub-API"
    retrieved_at: datetime

    @field_validator("created_at", "updated_at", "pushed_at")
    @classmethod
    def _opt_dt(cls, value: datetime | None) -> datetime | None:
        return _utc_optional(value)

    @field_validator("retrieved_at")
    @classmethod
    def _req_dt(cls, value: datetime) -> datetime:
        return _utc_required(value)


class RepoFileAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str
    language: str | None = None
    file_size: int | None = Field(default=None, ge=0)
    sha256: str | None = None
    analyzed: bool
    skip_reason: str | None = None
    reputation_status: HashReputationStatus = "skipped"


class RepoFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=128)
    finding_category: FindingCategory
    title: str = Field(min_length=1, max_length=256)
    severity: FindingSeverity
    confidence: ConfidenceLevel
    file_path: str = Field(min_length=1, max_length=1024)
    line_number: int | None = Field(default=None, ge=1)
    masked_evidence: str = Field(min_length=1, max_length=512)
    explanation: str = Field(min_length=1, max_length=1000)
    recommendation: str = Field(min_length=1, max_length=1000)
    secret_fingerprint: str | None = None
    analyzed_at: datetime

    @field_validator("analyzed_at")
    @classmethod
    def _norm_analyzed(cls, value: datetime) -> datetime:
        return _utc_required(value)


class RepoFileHashResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str
    sha256: str
    provider_name: str = "VirusTotal"
    reputation_status: HashReputationStatus
    malicious_count: int | None = Field(default=None, ge=0)
    suspicious_count: int | None = Field(default=None, ge=0)
    cached: bool = False
    checked_at: datetime
    detail: str | None = None

    @field_validator("sha256")
    @classmethod
    def _val_sha256(cls, value: str) -> str:
        low = value.strip().lower()
        if not _SHA256_RE.fullmatch(low):
            raise ValueError("Invalid SHA-256 hex digest.")
        return low

    @field_validator("checked_at")
    @classmethod
    def _norm_checked(cls, value: datetime) -> datetime:
        return _utc_required(value)


class RepoDependencyObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manifest_path: str
    ecosystem: str
    package_name: str
    declared_version: str | None = None
    normalized_version: str | None = None
    parse_confidence: ConfidenceLevel = "MEDIUM"
    vuln_observation_ready: bool = False


class RepoProviderStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider_name: str
    status: str
    cached: bool = False
    retrieved_at: datetime | None = None
    error_message: str | None = None

    @field_validator("retrieved_at")
    @classmethod
    def _norm_prov(cls, value: datetime | None) -> datetime | None:
        return _utc_optional(value)


class RepoRiskSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk_score: int | None = Field(default=None, ge=0, le=100)
    risk_category: RiskCategory
    confidence: ConfidenceLevel
    severity_distribution: dict[str, int] = Field(default_factory=dict)
    finding_score_component: int = Field(default=0, ge=0, le=70)
    secret_score_component: int = Field(default=0, ge=0, le=20)
    reputation_score_component: int = Field(default=0, ge=0, le=10)
    contributing_factors: list[str] = Field(default_factory=list)
    explanation: str


class RepoScanReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(min_length=1)
    submitted_target: str
    owner: str
    repo_name: str
    full_name: str
    canonical_url: str
    scan_status: RepoScanStatus
    metadata: RepoMetadata | None = None
    risk_summary: RepoRiskSummary
    files_inspected: list[RepoFileAnalysis] = Field(default_factory=list)
    findings: list[RepoFinding] = Field(default_factory=list)
    secret_summary: list[RepoFinding] = Field(default_factory=list)
    file_hashes: list[RepoFileHashResult] = Field(default_factory=list)
    dependencies: list[RepoDependencyObservation] = Field(default_factory=list)
    provider_statuses: list[RepoProviderStatus] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    started_at: datetime
    completed_at: datetime
    limitations: str = (
        "Static pattern analysis and masked secret scanning detect risk indicators "
        "without executing code; findings require human review and zero findings never prove safety."
    )

    @field_validator("started_at", "completed_at")
    @classmethod
    def _norm_bounds(cls, value: datetime) -> datetime:
        return _utc_required(value)
