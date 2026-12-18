from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from collections.abc import Sequence
from urllib.parse import urlsplit

from core.dependency_intel.models import (
    DependencyGraphStats,
    DependencyNode,
    Ecosystem,
    LifecycleScriptEntry,
    PackageMetadataResult,
    SupplyChainFinding,
)
from core.dependency_intel.registry_client import ALLOWED_REGISTRY_HOSTS
from core.models import ConfidenceLevel

_POPULAR_PACKAGES: dict[Ecosystem, tuple[str, ...]] = {
    "python": (
        "requests",
        "urllib3",
        "numpy",
        "pandas",
        "django",
        "flask",
        "fastapi",
        "pydantic",
        "pytest",
        "cryptography",
        "boto3",
        "botocore",
        "pyyaml",
        "pillow",
        "sqlalchemy",
        "httpx",
        "setuptools",
        "jinja2",
    ),
    "npm": (
        "lodash",
        "express",
        "react",
        "axios",
        "typescript",
        "webpack",
        "chalk",
        "commander",
        "moment",
        "debug",
        "eslint",
        "prettier",
        "next",
        "dotenv",
        "jsonwebtoken",
        "minimist",
    ),
    "go": (
        "github.com/gin-gonic/gin",
        "github.com/gorilla/mux",
        "github.com/stretchr/testify",
        "golang.org/x/crypto",
        "golang.org/x/sys",
        "golang.org/x/net",
    ),
    "rust": (
        "serde",
        "tokio",
        "reqwest",
        "clap",
        "rand",
        "anyhow",
        "hyper",
        "openssl",
    ),
    "php": (
        "symfony/http-foundation",
        "laravel/framework",
        "guzzlehttp/guzzle",
        "monolog/monolog",
        "phpunit/phpunit",
    ),
    "java": (
        "org.springframework.boot:spring-boot-starter",
        "com.fasterxml.jackson.core:jackson-databind",
        "org.apache.logging.log4j:log4j-core",
        "com.google.guava:guava",
    ),
    "dotnet": (
        "newtonsoft.json",
        "serilog",
        "automapper",
        "dapper",
        "microsoft.entityframeworkcore",
    ),
}

_SUSPICIOUS_SCRIPT_PATTERNS: tuple[tuple[str, str, str], ...] = (
    (
        "SCRIPT-DOWNLOAD-EXEC",
        r"(?:curl|wget|Invoke-WebRequest|iwr)\b[^\n|]*\|\s*(?:sh|bash|zsh|pwsh|powershell)",
        "Lifecycle script downloads remote content and pipes directly to a shell interpreter.",
    ),
    (
        "SCRIPT-OBFUSCATED-EXEC",
        r"(?:base64\s+-d|FromBase64String|powershell(?:\.exe)?\s+[^\n]*-(?:e|en|enc|encodedcommand)\b|eval\s*\()",
        "Lifecycle script contains encoded or dynamic execution constructs.",
    ),
    (
        "SCRIPT-CREDENTIAL-ACCESS",
        r"(?:/etc/passwd|~/\.ssh|~/\.aws|id_rsa|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN)",
        "Lifecycle script references sensitive local credential paths or environment tokens.",
    ),
    (
        "SCRIPT-NET-OUTBOUND",
        r"(?:https?://[^\s'\"]+|nc\s+-e|/dev/tcp/)",
        "Lifecycle script references external network destinations during installation.",
    ),
)

_OFFICIAL_DOWNLOAD_HOSTS: frozenset[str] = ALLOWED_REGISTRY_HOSTS | frozenset(
    {
        "files.pythonhosted.org",
        "github.com",
        "codeload.github.com",
        "objects.githubusercontent.com",
        "static.crates.io",
        "globalcdn.nuget.org",
    }
)


def _levenshtein(a: str, b: str, max_dist: int = 2) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > max_dist:
        return max_dist + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        row_min = i
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            val = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
            curr.append(val)
            row_min = min(row_min, val)
        if row_min > max_dist:
            return max_dist + 1
        prev = curr
    return prev[-1]


def _fid(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


def analyze_supply_chain_risks(
    *,
    repo_full_name: str,
    nodes: Sequence[DependencyNode],
    graph_stats: DependencyGraphStats,
    lifecycle_scripts: Sequence[LifecycleScriptEntry],
    package_metadata: Sequence[PackageMetadataResult],
) -> list[SupplyChainFinding]:
    """Perform static, rule-based supply-chain risk analysis (never executes scripts)."""
    findings: list[SupplyChainFinding] = []
    seen_ids: set[str] = set()

    def _add(item: SupplyChainFinding) -> None:
        if item.finding_id not in seen_ids:
            seen_ids.add(item.finding_id)
            findings.append(item)

    meta_by_key: dict[tuple[Ecosystem, str], PackageMetadataResult] = {
        (m.ecosystem, m.normalized_name): m for m in package_metadata
    }

    # Group lockfile integrity presence by source manifest to catch selective missing hashes
    manifest_has_hashes: dict[str, bool] = defaultdict(bool)
    for n in nodes:
        if n.integrity_hash:
            manifest_has_hashes[n.source_manifest] = True

    for node in nodes:
        # 1. Typosquatting indicator against popular packages (never definitive proof)
        popular = _POPULAR_PACKAGES.get(node.ecosystem, ())
        short_pkg = node.normalized_name.split("/")[-1].split(":")[-1]
        if len(short_pkg) >= 5:
            for ref_pkg in popular:
                ref_short = ref_pkg.split("/")[-1].split(":")[-1]
                if short_pkg == ref_short:
                    continue
                dist = _levenshtein(short_pkg, ref_short, max_dist=2)
                if 1 <= dist <= 2 and (len(short_pkg) >= 6 or dist == 1):
                    _add(
                        SupplyChainFinding(
                            finding_id=f"sc-typo-{_fid(f'{node.ecosystem}:{node.normalized_name}:{ref_pkg}')}",
                            indicator_type="typosquatting_indicator",
                            package_name=node.package_name,
                            ecosystem=node.ecosystem,
                            manifest_path=node.source_manifest,
                            severity="MEDIUM",
                            confidence=ConfidenceLevel.LOW,
                            title=f"Possible typosquatting indicator: '{node.package_name}' resembles '{ref_pkg}'",
                            evidence=f"Normalized name '{node.normalized_name}' is edit-distance {dist} from popular package '{ref_pkg}'.",
                            explanation="Naming similarity can indicate typosquatting or benign fork naming; verify maintainer provenance and package purpose.",
                            recommendation=f"Verify whether '{node.package_name}' was intentionally selected instead of '{ref_pkg}'.",
                        )
                    )
                    break

        # 2. Untrusted registry or direct URL / insecure HTTP references
        if node.registry_url_reference:
            ref_low = node.registry_url_reference.lower()
            host = (urlsplit(node.registry_url_reference).hostname or "").lower()
            if ref_low.startswith("http://"):
                _add(
                    SupplyChainFinding(
                        finding_id=f"sc-http-{_fid(node.node_id)}",
                        indicator_type="insecure_registry_url",
                        package_name=node.package_name,
                        ecosystem=node.ecosystem,
                        manifest_path=node.source_manifest,
                        severity="HIGH",
                        confidence=ConfidenceLevel.HIGH,
                        title=f"Unencrypted HTTP package source reference for '{node.package_name}'",
                        evidence=f"{node.source_manifest}: {node.registry_url_reference[:160]}",
                        explanation="Downloading packages over plaintext HTTP allows MITM tampering without TLS transport guarantees.",
                        recommendation="Switch the package reference to HTTPS over an official registry with locked integrity hashes.",
                    )
                )
            elif host and host not in _OFFICIAL_DOWNLOAD_HOSTS:
                _add(
                    SupplyChainFinding(
                        finding_id=f"sc-extreg-{_fid(node.node_id)}",
                        indicator_type="untrusted_registry_reference",
                        package_name=node.package_name,
                        ecosystem=node.ecosystem,
                        manifest_path=node.source_manifest,
                        severity="MEDIUM",
                        confidence=ConfidenceLevel.MEDIUM,
                        title=f"Non-standard registry/source host '{host}' for '{node.package_name}'",
                        evidence=f"{node.source_manifest}: resolved URL host '{host}'.",
                        explanation="Third-party or git-hosted package sources bypass standard registry audit trails and retention guarantees.",
                        recommendation="Confirm that the custom registry host is an authorized internal mirror and enforce checksums.",
                    )
                )

        # 3. Lockfile integrity anomaly (missing hash in a hash-protected lockfile)
        if manifest_has_hashes.get(node.source_manifest) and not node.integrity_hash:
            _add(
                SupplyChainFinding(
                    finding_id=f"sc-nohash-{_fid(node.node_id)}",
                    indicator_type="lockfile_integrity_anomaly",
                    package_name=node.package_name,
                    ecosystem=node.ecosystem,
                    manifest_path=node.source_manifest,
                    severity="MEDIUM",
                    confidence=ConfidenceLevel.MEDIUM,
                    title=f"Missing integrity checksum for locked dependency '{node.package_name}'",
                    evidence=f"{node.source_manifest}: sibling dependencies carry cryptographic hashes, but '{node.package_name}' lacks one.",
                    explanation="Missing integrity digests in lockfiles prevent verification against tampered tarballs or mirrors.",
                    recommendation="Regenerate the lockfile with modern tooling to pin SHA-256/SHA-512 integrity hashes.",
                )
            )

        # 4. Version conflict indicator
        if node.has_version_conflict:
            _add(
                SupplyChainFinding(
                    finding_id=f"sc-conflict-{_fid(f'{node.ecosystem}:{node.normalized_name}')}",
                    indicator_type="version_conflict",
                    package_name=node.package_name,
                    ecosystem=node.ecosystem,
                    manifest_path=node.source_manifest,
                    severity="LOW",
                    confidence=ConfidenceLevel.HIGH,
                    title=f"Multiple distinct versions resolved for '{node.package_name}'",
                    evidence=f"Conflicting versions found across dependency tree / manifests (e.g., {node.resolved_version or node.declared_version}).",
                    explanation="Coexisting versions widen attack surface and make remediation patching ambiguous.",
                    recommendation="Audit lockfile resolutions and align dependency constraints to a single patched version where feasible.",
                )
            )

        # 5. Registry metadata indicators (deprecated, missing on public registry -> confusion hint, repo mismatch)
        meta = meta_by_key.get((node.ecosystem, node.normalized_name))
        if meta is not None:
            if meta.exists is False:
                _add(
                    SupplyChainFinding(
                        finding_id=f"sc-depconf-{_fid(f'{node.ecosystem}:{node.normalized_name}')}",
                        indicator_type="dependency_confusion_indicator",
                        package_name=node.package_name,
                        ecosystem=node.ecosystem,
                        manifest_path=node.source_manifest,
                        severity="HIGH" if node.ecosystem == "npm" and not node.package_name.startswith("@") else "MEDIUM",
                        confidence=ConfidenceLevel.MEDIUM,
                        title=f"Unclaimed or missing public registry package: '{node.package_name}'",
                        evidence=f"{meta.source_registry} returned 404 NOT_FOUND for '{node.package_name}'.",
                        explanation="If an internal/private package name is not registered or scoped on public registries, an attacker could register that name for dependency confusion.",
                        recommendation="Reserve internal namespaces/scopes and configure explicit registry scoping rules.",
                    )
                )
            if meta.deprecated:
                _add(
                    SupplyChainFinding(
                        finding_id=f"sc-depr-{_fid(f'{node.ecosystem}:{node.normalized_name}')}",
                        indicator_type="deprecated_package",
                        package_name=node.package_name,
                        ecosystem=node.ecosystem,
                        manifest_path=node.source_manifest,
                        severity="MEDIUM",
                        confidence=ConfidenceLevel.HIGH,
                        title=f"Deprecated or yanked package: '{node.package_name}'",
                        evidence=meta.deprecation_reason or f"{meta.source_registry} marks package deprecated/yanked.",
                        explanation="Deprecated packages no longer receive security maintenance updates.",
                        recommendation="Migrate to the maintainer-recommended replacement package.",
                    )
                )
            if meta.anomalies and not meta.deprecated and meta.exists is True:
                _add(
                    SupplyChainFinding(
                        finding_id=f"sc-meta-{_fid(f'{node.ecosystem}:{node.normalized_name}')}",
                        indicator_type="metadata_inconsistency",
                        package_name=node.package_name,
                        ecosystem=node.ecosystem,
                        manifest_path=node.source_manifest,
                        severity="LOW",
                        confidence=ConfidenceLevel.MEDIUM,
                        title=f"Incomplete package provenance metadata for '{node.package_name}'",
                        evidence="; ".join(meta.anomalies)[:380],
                        explanation="Public packages without linked source repositories complicate auditability of published artifacts vs source code.",
                        recommendation="Review package tarball contents and maintainer history before upgrading blindly.",
                    )
                )
            if meta.repository_url and node.registry_url_reference:
                reg_host = (urlsplit(node.registry_url_reference).hostname or "").lower()
                src_host = (urlsplit(meta.repository_url).hostname or "").lower()
                if reg_host and src_host and reg_host not in _OFFICIAL_DOWNLOAD_HOSTS and reg_host != src_host:
                    _add(
                        SupplyChainFinding(
                            finding_id=f"sc-srcmismatch-{_fid(node.node_id)}",
                            indicator_type="source_repository_mismatch",
                            package_name=node.package_name,
                            ecosystem=node.ecosystem,
                            manifest_path=node.source_manifest,
                            severity="MEDIUM",
                            confidence=ConfidenceLevel.MEDIUM,
                            title=f"Source repository vs resolved download host mismatch for '{node.package_name}'",
                            evidence=f"Registry repo='{src_host}' vs manifest resolved host='{reg_host}'.",
                            explanation="Download URL diverges from both official registries and the package's declared source repository.",
                            recommendation="Verify artifact integrity and remove unexpected redirect/mirror overrides.",
                        )
                    )

    # 6. Static install script / lifecycle hook inspection (NEVER executes scripts)
    for script in lifecycle_scripts:
        matched_suspicious = False
        for rule_id, pat, expl in _SUSPICIOUS_SCRIPT_PATTERNS:
            if re.search(pat, script.script_preview, re.IGNORECASE):
                matched_suspicious = True
                _add(
                    SupplyChainFinding(
                        finding_id=f"sc-hook-{_fid(f'{script.manifest_path}:{script.hook_name}:{rule_id}')}",
                        indicator_type="risky_install_script",
                        package_name=repo_full_name,
                        ecosystem=script.ecosystem,
                        manifest_path=script.manifest_path,
                        severity="HIGH" if rule_id != "SCRIPT-NET-OUTBOUND" else "MEDIUM",
                        confidence=ConfidenceLevel.MEDIUM,
                        title=f"Suspicious install lifecycle hook '{script.hook_name}' in {script.manifest_path}",
                        evidence=script.script_preview[:240],
                        explanation=expl + " Detected via static inspection only without script execution.",
                        recommendation="Review lifecycle script behavior manually and run package managers with --ignore-scripts until audited.",
                    )
                )
        if not matched_suspicious and script.hook_name in {"preinstall", "install", "postinstall"}:
            _add(
                SupplyChainFinding(
                    finding_id=f"sc-hookinfo-{_fid(f'{script.manifest_path}:{script.hook_name}')}",
                    indicator_type="lifecycle_hook_present",
                    package_name=repo_full_name,
                    ecosystem=script.ecosystem,
                    manifest_path=script.manifest_path,
                    severity="LOW",
                    confidence=ConfidenceLevel.HIGH,
                    title=f"Automatic install lifecycle hook '{script.hook_name}' declared in {script.manifest_path}",
                    evidence=script.script_preview[:240],
                    explanation="Install hooks execute commands automatically during dependency installation and warrant review.",
                    recommendation="Confirm lifecycle hook commands are strictly required for builds.",
                )
            )

    if graph_stats.cycles_detected > 0:
        _add(
            SupplyChainFinding(
                finding_id=f"sc-cycle-{_fid(repo_full_name)}",
                indicator_type="graph_cycle_detected",
                package_name=None,
                ecosystem=None,
                manifest_path=None,
                severity="INFO",
                confidence=ConfidenceLevel.HIGH,
                title=f"Circular dependency cycle(s) detected ({graph_stats.cycles_detected})",
                evidence=f"Bounded graph traversal detected and broke {graph_stats.cycles_detected} circular edge(s).",
                explanation="Dependency cycles can complicate resolution ordering cleanly handled by DELTA's cycle guard.",
                recommendation="Review lockfile structure for unexpected cyclic package references.",
            )
        )

    sev_rank = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
    findings.sort(key=lambda f: (-sev_rank[f.severity], f.finding_id))
    return findings
