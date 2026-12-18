from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from core.dependency_intel.models import (
    DuplicateStatus,
    FindingSeverity,
    SecretIntelFinding,
)
from core.models import ConfidenceLevel
from core.repo_scanner.analyzers import _is_likely_placeholder, mask_secret_value


@dataclass(frozen=True)
class _M12SecretPattern:
    rule_id: str
    secret_type: str
    provider: str
    severity: FindingSeverity
    confidence: ConfidenceLevel
    pattern: re.Pattern[str]
    group_index: int
    remediation: str


_M12_SECRET_PATTERNS: tuple[_M12SecretPattern, ...] = (
    _M12SecretPattern(
        rule_id="M12-SEC-PRIVATE-KEY",
        secret_type="private_key",
        provider="Cryptographic Key",
        severity="CRITICAL",
        confidence="HIGH",
        pattern=re.compile(
            r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"
        ),
        group_index=1,
        remediation="Remove private key material from source control, revoke compromised keys/certificates, and rotate immediately.",
    ),
    _M12SecretPattern(
        rule_id="M12-SEC-GITHUB-PAT",
        secret_type="github_token",
        provider="GitHub",
        severity="CRITICAL",
        confidence="HIGH",
        pattern=re.compile(
            r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b"
        ),
        group_index=1,
        remediation="Revoke the exposed GitHub PAT in Developer Settings, purge from Git history, and store secrets in encrypted CI variables.",
    ),
    _M12SecretPattern(
        rule_id="M12-SEC-GITLAB-TOKEN",
        secret_type="gitlab_token",
        provider="GitLab",
        severity="CRITICAL",
        confidence="HIGH",
        pattern=re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})\b"),
        group_index=1,
        remediation="Revoke the exposed GitLab personal/project access token immediately and move credentials to protected CI/CD variables.",
    ),
    _M12SecretPattern(
        rule_id="M12-SEC-AWS-KEY",
        secret_type="aws_credential",
        provider="AWS",
        severity="HIGH",
        confidence="HIGH",
        pattern=re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        group_index=1,
        remediation="Deactivate and rotate the AWS IAM access key, audit CloudTrail for unauthorized usage, and migrate to IAM roles.",
    ),
    _M12SecretPattern(
        rule_id="M12-SEC-AZURE-CONN",
        secret_type="azure_credential",
        provider="Azure",
        severity="HIGH",
        confidence="HIGH",
        pattern=re.compile(
            r"(DefaultEndpointsProtocol=https?;AccountName=[A-Za-z0-9_-]{3,};AccountKey=[A-Za-z0-9+/=]{24,})"
        ),
        group_index=1,
        remediation="Rotate the Azure Storage account key or migrate to Managed Identity / Entra ID RBAC authentication.",
    ),
    _M12SecretPattern(
        rule_id="M12-SEC-GOOGLE-API-KEY",
        secret_type="google_api_key",
        provider="Google Cloud",
        severity="HIGH",
        confidence="HIGH",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        group_index=1,
        remediation="Restrict and rotate the Google API key in Google Cloud Console and restrict referrers/APIs.",
    ),
    _M12SecretPattern(
        rule_id="M12-SEC-JWT",
        secret_type="jwt_token",
        provider="JWT",
        severity="MEDIUM",
        confidence="MEDIUM",
        pattern=re.compile(
            r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
        ),
        group_index=1,
        remediation="Remove hardcoded bearer JWTs from source files and inspect token claims/expiry for unauthorized replay risk.",
    ),
    _M12SecretPattern(
        rule_id="M12-SEC-WEBHOOK-SECRET",
        secret_type="webhook_secret",
        provider="Webhook",
        severity="HIGH",
        confidence="MEDIUM",
        pattern=re.compile(
            r"\b(whsec_[A-Za-z0-9_-]{16,})\b"
        ),
        group_index=1,
        remediation="Roll the webhook signing secret in the upstream provider dashboard and update environment configuration.",
    ),
    _M12SecretPattern(
        rule_id="M12-SEC-OAUTH-OR-PAYMENT",
        secret_type="oauth_or_api_token",
        provider="Third-Party API",
        severity="HIGH",
        confidence="HIGH",
        pattern=re.compile(
            r"\b(sk_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,})\b"
        ),
        group_index=1,
        remediation="Revoke the exposed API/OAuth token and replace with runtime secret injection.",
    ),
    _M12SecretPattern(
        rule_id="M12-SEC-DB-URI",
        secret_type="database_uri_password",
        provider="Database",
        severity="HIGH",
        confidence="HIGH",
        pattern=re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[A-Za-z0-9._-]+:[^@\s'\"`]{4,}@[^\s'\"`]+)"
        ),
        group_index=1,
        remediation="Rotate the database password immediately and supply database credentials via runtime secrets.",
    ),
    _M12SecretPattern(
        rule_id="M12-SEC-HARDCODED-CONFIG",
        secret_type="config_password",
        provider="Generic Config",
        severity="MEDIUM",
        confidence="MEDIUM",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|api_secret|secret_key|client_secret|azure_client_secret|auth_token|webhook_secret)\b\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"
        ),
        group_index=1,
        remediation="Replace embedded credential literals with environment variables or a secret manager.",
    ),
)


def compute_hmac_fingerprint(raw_secret: str, hmac_key: bytes) -> str:
    """Compute a privacy-preserving keyed HMAC-SHA256 digest without storing plaintext."""
    digest = hmac.new(hmac_key, raw_secret.encode("utf-8"), hashlib.sha256).hexdigest()
    return digest[:24]


def _classify_exposure_context(file_path: str) -> str:
    low = file_path.lower()
    if "/.github/workflows/" in f"/{low}" or low.endswith((".yml", ".yaml")):
        return "ci_or_config_yaml"
    base = low.rsplit("/", 1)[-1]
    if base.startswith(".env") or low.endswith((".ini", ".cfg", ".conf", ".toml")):
        return "env_or_config_file"
    if any(tok in low for tok in ("/test", "/tests/", "fixture", "mock", ".test.", "_test.")):
        return "test_fixture"
    if base in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "composer.lock"}:
        return "lockfile_or_manifest"
    return "source_code"


def _local_format_check(secret_type: str, raw_val: str) -> tuple[str, ConfidenceLevel | None]:
    """Perform safe, purely local format verification (never contacts external endpoints)."""
    if secret_type == "jwt_token":
        parts = raw_val.split(".")
        if len(parts) == 3:
            try:
                padded = parts[0] + "=" * ((4 - len(parts[0]) % 4) % 4)
                hdr = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
                if isinstance(hdr, dict) and ("alg" in hdr or "typ" in hdr):
                    return "local_jwt_header_valid", ConfidenceLevel.HIGH
            except Exception:  # noqa: BLE001
                return "local_jwt_structure_unverified", ConfidenceLevel.LOW
        return "local_jwt_structure_unverified", ConfidenceLevel.LOW
    if secret_type == "aws_credential":
        return (
            ("local_aws_key_format_valid", ConfidenceLevel.HIGH)
            if len(raw_val) == 20 and raw_val[:4] in {"AKIA", "ASIA"}
            else ("local_pattern_match", None)
        )
    if secret_type == "private_key":
        return "local_pem_header_valid", ConfidenceLevel.HIGH
    if secret_type in {"github_token", "gitlab_token", "google_api_key", "azure_credential"}:
        return "local_provider_prefix_valid", ConfidenceLevel.HIGH
    if secret_type == "database_uri_password":
        return "local_uri_credentials_detected", ConfidenceLevel.HIGH
    return "local_pattern_match", None


def analyze_secret_intelligence(
    files: Sequence[tuple[str, str]],
    *,
    hmac_key: bytes,
    prior_fingerprints: dict[str, datetime] | None = None,
    detected_at: datetime | None = None,
) -> list[SecretIntelFinding]:
    """Analyze repository files with chunked line scanning, HMAC fingerprinting, and zero raw leaks."""
    now = detected_at or datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    else:
        now = now.astimezone(UTC)

    prior = prior_fingerprints or {}
    raw_findings: list[tuple[SecretIntelFinding, str]] = []
    seen_in_file: set[tuple[str, int, str]] = set()
    chunk_step = 4096
    chunk_overlap = 256
    max_per_file = 100

    for file_path, content_text in files:
        context = _classify_exposure_context(file_path)
        file_count = 0
        for line_no, raw_line in enumerate(content_text.splitlines(), start=1):
            if not raw_line.strip() or file_count >= max_per_file:
                continue
            line_len = len(raw_line)
            slices = (
                [raw_line]
                if line_len <= chunk_step + chunk_overlap
                else [
                    raw_line[s : s + chunk_step + chunk_overlap]
                    for s in range(0, line_len, chunk_step)
                ]
            )
            for chunk in slices:
                if file_count >= max_per_file:
                    break
                for rule in _M12_SECRET_PATTERNS:
                    for match in rule.pattern.finditer(chunk):
                        secret_val = match.group(rule.group_index)
                        if _is_likely_placeholder(secret_val):
                            continue
                        hmac_fp = compute_hmac_fingerprint(secret_val, hmac_key)
                        dedup_key = (file_path, line_no, hmac_fp)
                        if dedup_key in seen_in_file:
                            continue
                        seen_in_file.add(dedup_key)

                        masked, _ = mask_secret_value(secret_val)
                        val_note, override_conf = _local_format_check(
                            rule.secret_type, secret_val
                        )
                        conf = override_conf or rule.confidence
                        sev = rule.severity
                        if context == "test_fixture" and rule.secret_type != "private_key":
                            conf = ConfidenceLevel.LOW
                            if sev in {"CRITICAL", "HIGH"}:
                                sev = "MEDIUM"

                        first_seen = prior.get(hmac_fp, now)
                        raw_findings.append(
                            (
                                SecretIntelFinding(
                                    secret_type=rule.secret_type,
                                    provider=rule.provider,
                                    file_path=file_path,
                                    line_number=line_no,
                                    rule_id=rule.rule_id,
                                    severity=sev,
                                    confidence=conf,
                                    masked_evidence=masked,
                                    hmac_fingerprint=hmac_fp,
                                    exposure_context=context,
                                    first_seen_at=first_seen,
                                    duplicate_status="unique",
                                    duplicate_count=1,
                                    local_validation=val_note,
                                    remediation=rule.remediation,
                                ),
                                hmac_fp,
                            )
                        )
                        file_count += 1
                        if file_count >= max_per_file:
                            break
                    if file_count >= max_per_file:
                        break

    # Resolve within-scan and cross-scan duplicate statuses using HMAC fingerprints ONLY
    fp_totals = Counter(fp for _finding, fp in raw_findings)
    final_findings: list[SecretIntelFinding] = []
    for finding, hmac_fp in raw_findings:
        in_scan_cnt = fp_totals[hmac_fp]
        if hmac_fp in prior:
            dup_status: DuplicateStatus = "duplicate_across_scans"
        elif in_scan_cnt > 1:
            dup_status = "duplicate_in_scan"
        else:
            dup_status = "unique"
        final_findings.append(
            finding.model_copy(
                update={
                    "duplicate_status": dup_status,
                    "duplicate_count": in_scan_cnt + (1 if hmac_fp in prior else 0),
                }
            )
        )
    return final_findings
