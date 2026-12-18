from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from core.models import ConfidenceLevel
from core.repo_scanner.models import (
    FindingCategory,
    FindingSeverity,
    RepoDependencyObservation,
    RepoFinding,
    mask_secret_value,
)
from core.vulnerabilities.models import SoftwareObservation


@dataclass(frozen=True)
class StaticRule:
    rule_id: str
    category: FindingCategory
    title: str
    severity: FindingSeverity
    confidence: ConfidenceLevel
    pattern: re.Pattern[str]
    explanation: str
    recommendation: str
    file_scope: str = "code"  # 'code', 'workflow', 'shell', 'dockerfile', 'all'


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    severity: FindingSeverity
    confidence: ConfidenceLevel
    pattern: re.Pattern[str]
    group_index: int = 0
    explanation: str = ""
    recommendation: str = "Revoke or rotate the credential, remove it from version control, and load via secret management."


_STATIC_RULES: tuple[StaticRule, ...] = (
    StaticRule(
        rule_id="CODE-EXEC-DYNAMIC",
        category="code",
        title="Dynamic code execution pattern detected",
        severity="HIGH",
        confidence="MEDIUM",
        pattern=re.compile(
            r"\b(?:eval|exec)\s*\(|new\s+Function\s*\(|\b(?:vm\.runInThisContext|ScriptEngineManager)\b"
        ),
        explanation="Dynamic evaluation of strings can lead to arbitrary code execution if untrusted data reaches the sink.",
        recommendation="Replace eval/exec with explicit safe parsers or structured dispatch maps.",
    ),
    StaticRule(
        rule_id="CODE-SHELL-INJECTION",
        category="code",
        title="Command execution with shell interpolation indicator",
        severity="HIGH",
        confidence="MEDIUM",
        pattern=re.compile(
            r"subprocess\.\w+\([^)]*shell\s*=\s*True|\bos\.system\s*\(|\bos\.popen\s*\(|"
            r"child_process\.(?:exec|execSync)\s*\(|\bshell_exec\s*\(|\bpassthru\s*\(|\bexec\.Command\s*\(\s*[\"'](?:sh|bash|cmd)[\"']"
        ),
        explanation="Invoking an OS shell interpreter can enable command injection if external inputs are interpolated.",
        recommendation="Invoke executables directly with argument arrays (e.g., subprocess.run([...], shell=False)) and strict input validation.",
    ),
    StaticRule(
        rule_id="CODE-UNSAFE-DESER",
        category="code",
        title="Unsafe deserialization API pattern detected",
        severity="HIGH",
        confidence="MEDIUM",
        pattern=re.compile(
            r"\bpickle\.(?:loads|load)\s*\(|\byaml\.unsafe_load\s*\(|"
            r"\bunserialize\s*\(|\bmarshal\.loads\s*\(|\bObjectInputStream\b|\bgob\.NewDecoder\b"
        ),
        explanation="Deserializing untrusted payloads through polymorphic deserializers can lead to remote code execution.",
        recommendation="Use yaml.safe_load, yaml.load(..., Loader=yaml.SafeLoader), JSON, or schema-validated data formats rather than native object deserialization.",
    ),
    StaticRule(
        rule_id="CODE-OBFUSCATION",
        category="code",
        title="Potential code obfuscation or encoded payload execution",
        severity="HIGH",
        confidence="MEDIUM",
        pattern=re.compile(
            r"base64\.b64decode\s*\([^)]+\).*?(?:exec|eval)|atob\s*\([^)]+\).*?(?:eval|Function)|"
            r"String\.fromCharCode\s*\((?:\s*\d+\s*,){5,}|powershell(?:\.exe)?\s+[^\n]*-(?:e|en|enc|encodedcommand)\b",
            re.IGNORECASE,
        ),
        explanation="Encoded payload decoding paired with runtime execution or charcode assembly is commonly associated with obfuscation.",
        recommendation="Review the decoded payload manually and remove obfuscated execution paths.",
    ),
    StaticRule(
        rule_id="SCRIPT-DOWNLOAD-EXEC",
        category="code",
        title="Download-and-execute script pattern",
        severity="CRITICAL",
        confidence="HIGH",
        file_scope="shell",
        pattern=re.compile(
            r"(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python\d?)\b|"
            r"(?:Invoke-WebRequest|iwr|irm)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b|"
            r"certutil(?:\.exe)?\s+-urlcache\b",
            re.IGNORECASE,
        ),
        explanation="Piping remote HTTP responses straight into a shell interpreter executes unverified remote code.",
        recommendation="Download pinned, checksum- or signature-verified artifacts instead of piping remote scripts to a shell.",
    ),
    StaticRule(
        rule_id="PERSISTENCE-MECHANISM",
        category="code",
        title="Potential host persistence mechanism indicator",
        severity="HIGH",
        confidence="MEDIUM",
        pattern=re.compile(
            r"(?:/etc/cron|crontab\s+-|\bsystemctl\s+enable\b|CurrentVersion\\+Run\b|authorized_keys|LaunchAgents|schtasks\s+/create)",
            re.IGNORECASE,
        ),
        explanation="References to cron, systemd enablement, registry Run keys, or SSH authorized_keys indicate persistence behavior that requires verification.",
        recommendation="Confirm whether host startup/persistence modification is strictly intended and documented.",
    ),
    StaticRule(
        rule_id="NET-SUSPICIOUS-COMM",
        category="config",
        title="Suspicious raw IP or plaintext remote endpoint indicator",
        severity="MEDIUM",
        confidence="LOW",
        pattern=re.compile(
            r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|\b)|"
            r"\b(?:nc|ncat|netcat)\s+(?:-e|-c)\b|/dev/tcp/\d{1,3}\.",
            re.IGNORECASE,
        ),
        explanation="Hardcoded numeric IP URLs or reverse-shell network utilities can indicate unverified C2 beacons or insecure endpoints.",
        recommendation="Inspect referenced network endpoints and remove hardcoded numeric IP destinations or reverse-shell constructs.",
    ),
    StaticRule(
        rule_id="CFG-INSECURE-SETTING",
        category="config",
        title="Insecure configuration flag detected",
        severity="MEDIUM",
        confidence="MEDIUM",
        pattern=re.compile(
            r"verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0[\"']?|DEBUG\s*=\s*True|"
            r"ssl_verify\s*:\s*false|InsecureSkipVerify\s*:\s*true|chmod\s+(?:777|0777)\b",
            re.IGNORECASE,
        ),
        explanation="Disabling TLS certificate validation, enabling debug mode in config, or world-writable permissions weakens security posture.",
        recommendation="Enable strict TLS verification, restrict permissions to least privilege, and disable debug mode in production.",
    ),
    StaticRule(
        rule_id="DOCKER-PRIVILEGED",
        category="config",
        title="Privileged or root container configuration indicator",
        severity="MEDIUM",
        confidence="MEDIUM",
        file_scope="dockerfile",
        pattern=re.compile(r"--privileged\b|USER\s+root\b|chmod\s+777\b", re.IGNORECASE),
        explanation="Running container workloads with root privileges or privileged flags expands host breakout blast radius.",
        recommendation="Drop privileges and specify a dedicated non-root USER in container builds.",
    ),
    StaticRule(
        rule_id="GHA-PERMISSIONS-WRITE-ALL",
        category="workflow",
        title="Overly permissive GitHub Actions write-all permissions",
        severity="HIGH",
        confidence="HIGH",
        file_scope="workflow",
        pattern=re.compile(r"^\s*permissions\s*:\s*write-all\s*$", re.IGNORECASE),
        explanation="Granting write-all to GITHUB_TOKEN exposes repository contents, packages, and deployments if any workflow step is compromised.",
        recommendation="Apply minimal scoped permissions (e.g., contents: read) per workflow job.",
    ),
    StaticRule(
        rule_id="GHA-EXPRESSION-INJECTION",
        category="workflow",
        title="Potentially untrusted GitHub event expression inside workflow script",
        severity="CRITICAL",
        confidence="HIGH",
        file_scope="workflow",
        pattern=re.compile(
            r"\$\{\{\s*(?:github\.head_ref|github\.event\.(?:"
            r"(?:issue|pull_request|comment|discussion|review)\.(?:title|body|label(?:\.name)?|head\.ref|user\.login|name)|"
            r"head_commit\.(?:message|author\.(?:name|email))|"
            r"commits(?:\[\d*\])?\.(?:message|name|author\.(?:name|email))|"
            r"inputs\.[A-Za-z0-9_.-]+|"
            r"workflow_run\.(?:head_branch|display_title)|"
            r"pages(?:\[\d*\])?\.page_name"
            r"))\s*\}\}"
        ),
        explanation="Direct interpolation of attacker-controlled pull request/issue fields inside run steps risks CI/CD script injection.",
        recommendation="Pass untrusted fields via intermediate environment variables (env:) rather than direct ${{ ... }} interpolation inside run blocks.",
    ),
    StaticRule(
        rule_id="GHA-UNSAFE-TRIGGER-CHECKOUT",
        category="workflow",
        title="Unsafe pull_request_target workflow trigger indicator",
        severity="HIGH",
        confidence="MEDIUM",
        file_scope="workflow",
        pattern=re.compile(r"^\s*pull_request_target\s*:"),
        explanation="Workflows triggered by pull_request_target run with write tokens and repository secrets even for forked PRs.",
        recommendation="Avoid checking out untrusted fork HEAD refs in pull_request_target workflows; prefer pull_request.",
    ),
)


_SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="SEC-PRIVATE-KEY",
        title="Private key header material detected",
        severity="CRITICAL",
        confidence="HIGH",
        pattern=re.compile(
            r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)"
        ),
        group_index=1,
    ),
    SecretRule(
        rule_id="SEC-GITHUB-TOKEN",
        title="Potential GitHub personal access or OAuth token detected",
        severity="CRITICAL",
        confidence="HIGH",
        pattern=re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b"),
        group_index=1,
    ),
    SecretRule(
        rule_id="SEC-AWS-ACCESS-KEY",
        title="Potential AWS Access Key ID detected",
        severity="HIGH",
        confidence="HIGH",
        pattern=re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        group_index=1,
    ),
    SecretRule(
        rule_id="SEC-GENERIC-TOKEN",
        title="Potential third-party API key or bearer token detected",
        severity="HIGH",
        confidence="MEDIUM",
        pattern=re.compile(
            r"\b(sk_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{35})\b"
        ),
        group_index=1,
    ),
    SecretRule(
        rule_id="SEC-DB-URI-CREDS",
        title="Database connection URI containing embedded credentials detected",
        severity="HIGH",
        confidence="HIGH",
        pattern=re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[A-Za-z0-9._-]+:[^@\s'\"`]{4,}@[^\s'\"`]+)"
        ),
        group_index=1,
    ),
    SecretRule(
        rule_id="SEC-HARDCODED-CREDENTIAL",
        title="Hardcoded password or API secret assignment detected",
        severity="MEDIUM",
        confidence="MEDIUM",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|api_secret|secret_key|client_secret|auth_token|private_key)\b\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"
        ),
        group_index=1,
    ),
)

_PLACEHOLDER_MARKERS = (
    "example",
    "sample",
    "dummy",
    "changeme",
    "replace",
    "your_",
    "placeholder",
    "<your",
    "test_key",
    "test-secret",
    "xxxxxx",
    "12345678",
)


def _is_likely_placeholder(candidate: str) -> bool:
    low = candidate.strip().lower()
    if len(set(low)) <= 2:
        return True
    if low.startswith(("${", "{{", "<")) or low.endswith((">", "}")):
        return True
    return any(marker in low for marker in _PLACEHOLDER_MARKERS)


_YAML_LOAD_CALL_RE = re.compile(r"\byaml\.load\s*\(([^)\n]*)(?:\)|$)")
_SAFE_YAML_LOADER_RE = re.compile(
    r"(?:\bLoader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader)\b|,\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader)\s*(?:,|$))"
)
_GHA_RUN_START_RE = re.compile(r"^(\s*)(?:-\s*)?run\s*:\s*(.*)$")
_YAML_MAPPING_KEY_RE = re.compile(r"^\s*(?:-\s+|[A-Za-z_][A-Za-z0-9_-]*\s*:(?:\s|$))")


def _find_unsafe_yaml_load(text: str) -> str | None:
    """Return matched unsafe yaml.load(...) snippet unless an explicit SafeLoader is used."""
    for match in _YAML_LOAD_CALL_RE.finditer(text):
        args = match.group(1)
        if not _SAFE_YAML_LOADER_RE.search(args):
            return match.group(0)
    return None


def analyze_file_content(
    *,
    file_path: str,
    content_text: str,
    language: str | None,
    analyzed_at: datetime,
    custom_secret_rules: Sequence[SecretRule] | None = None,
) -> tuple[list[RepoFinding], list[RepoFinding]]:
    """Run rule-based static analysis and masked secret detection on a single file."""
    code_findings: list[RepoFinding] = []
    secret_findings: list[RepoFinding] = []
    is_workflow = language == "github_workflow" or "/.github/workflows/" in f"/{file_path.lower()}"
    is_shell = language in {"shell", "powershell"}
    is_dockerfile = language == "dockerfile"

    lines = content_text.splitlines()
    secret_rules = custom_secret_rules if custom_secret_rules is not None else _SECRET_RULES
    seen_secret_fps: set[tuple[int, str]] = set()
    seen_code_rules: set[tuple[int, str]] = set()
    max_secrets_per_file = 100
    chunk_step = 4096
    chunk_overlap = 256

    in_run_block = False
    run_base_indent = 0
    run_key_col = 0

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue

        # Track YAML workflow `run:` context so `env:` mappings are not flagged as script injection
        is_run_context = False
        if is_workflow:
            leading_spaces = len(raw_line) - len(raw_line.lstrip(" "))
            if (
                in_run_block
                and not stripped.startswith("#")
                and (
                    leading_spaces <= run_base_indent
                    or (leading_spaces <= run_key_col and _YAML_MAPPING_KEY_RE.match(raw_line))
                )
            ):
                in_run_block = False

            run_match = _GHA_RUN_START_RE.match(raw_line)
            if run_match:
                rhs = re.sub(r"\s+#.*$", "", run_match.group(2)).strip()
                run_base_indent = len(run_match.group(1))
                run_key_col = raw_line.find("run")
                if rhs in {"|", "|-", "|+", ">", ">-", ">+"}:
                    in_run_block = True
                    is_run_context = True
                else:
                    in_run_block = False
                    is_run_context = True
            elif in_run_block:
                is_run_context = True

        # Slice long lines cleanly with overlap so secrets/patterns past column 2000 are never missed
        line_len = len(raw_line)
        slices: list[str]
        if line_len <= chunk_step + chunk_overlap:
            slices = [raw_line]
        else:
            slices = [
                raw_line[start : start + chunk_step + chunk_overlap]
                for start in range(0, line_len, chunk_step)
            ]

        # 1. Secret detection (scan all rules and all occurrences across the full line)
        line_had_secret = False
        for chunk in slices:
            if len(secret_findings) >= max_secrets_per_file:
                break
            for s_rule in secret_rules:
                for match in s_rule.pattern.finditer(chunk):
                    secret_val = match.group(s_rule.group_index)
                    if _is_likely_placeholder(secret_val):
                        continue
                    masked, fp = mask_secret_value(secret_val)
                    line_had_secret = True
                    dedup_key = (line_no, fp)
                    if dedup_key in seen_secret_fps:
                        continue
                    seen_secret_fps.add(dedup_key)
                    secret_findings.append(
                        RepoFinding(
                            rule_id=s_rule.rule_id,
                            finding_category="secret",
                            title=s_rule.title,
                            severity=s_rule.severity,
                            confidence=s_rule.confidence,
                            file_path=file_path,
                            line_number=line_no,
                            masked_evidence=masked,
                            explanation="Potential credential pattern matched. Masked digest stored; raw value is never persisted or returned.",
                            recommendation=s_rule.recommendation,
                            secret_fingerprint=fp,
                            analyzed_at=analyzed_at,
                        )
                    )
                    if len(secret_findings) >= max_secrets_per_file:
                        break
                if len(secret_findings) >= max_secrets_per_file:
                    break

        # 2. Static code / workflow / config rules
        if len(code_findings) >= 60:
            continue

        for chunk in slices:
            if len(code_findings) >= 60:
                break
            for rule in _STATIC_RULES:
                if rule.file_scope == "workflow" and not is_workflow:
                    continue
                if rule.file_scope == "shell" and not (is_shell or is_workflow or is_dockerfile):
                    continue
                if rule.file_scope == "dockerfile" and not is_dockerfile:
                    continue
                if rule.rule_id == "GHA-EXPRESSION-INJECTION" and not is_run_context:
                    continue
                m = rule.pattern.search(chunk)
                if m is None:
                    continue
                if (line_no, rule.rule_id) in seen_code_rules:
                    continue
                seen_code_rules.add((line_no, rule.rule_id))
                evidence_text = (
                    "[masked line containing credential pattern]"
                    if line_had_secret
                    else "".join(ch if ch.isprintable() else " " for ch in m.group(0))[:200]
                )
                code_findings.append(
                    RepoFinding(
                        rule_id=rule.rule_id,
                        finding_category=rule.category,
                        title=rule.title,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        file_path=file_path,
                        line_number=line_no,
                        masked_evidence=evidence_text or rule.rule_id,
                        explanation=rule.explanation,
                        recommendation=rule.recommendation,
                        analyzed_at=analyzed_at,
                    )
                )
                if len(code_findings) >= 60:
                    break

            if len(code_findings) < 60 and (line_no, "CODE-UNSAFE-DESER") not in seen_code_rules:
                unsafe_yaml = _find_unsafe_yaml_load(chunk)
                if unsafe_yaml is not None:
                    seen_code_rules.add((line_no, "CODE-UNSAFE-DESER"))
                    evidence_text = (
                        "[masked line containing credential pattern]"
                        if line_had_secret
                        else "".join(ch if ch.isprintable() else " " for ch in unsafe_yaml)[:200]
                    )
                    code_findings.append(
                        RepoFinding(
                            rule_id="CODE-UNSAFE-DESER",
                            finding_category="code",
                            title="Unsafe deserialization API pattern detected",
                            severity="HIGH",
                            confidence="MEDIUM",
                            file_path=file_path,
                            line_number=line_no,
                            masked_evidence=evidence_text or "CODE-UNSAFE-DESER",
                            explanation="Deserializing untrusted payloads through polymorphic deserializers can lead to remote code execution.",
                            recommendation="Use yaml.safe_load, yaml.load(..., Loader=yaml.SafeLoader), JSON, or schema-validated data formats rather than native object deserialization.",
                            analyzed_at=analyzed_at,
                        )
                    )

    return code_findings, secret_findings


_VERSION_EXTRACT_RE = re.compile(r"(\d+(?:\.\d+){0,3}(?:[-+a-z0-9.]*)?)", re.IGNORECASE)


def _normalize_declared_version(raw: str | None) -> tuple[str | None, bool]:
    """Extract normalized version when pinned/clear; return (None, False) if unpinned range."""
    if not raw or not isinstance(raw, str):
        return None, False
    cleaned = raw.strip()
    if not cleaned or cleaned in {"*", "latest", "main", "master"}:
        return None, False
    if cleaned.startswith(("git+", "http://", "https://", "file:", "workspace:")):
        return None, False
    if cleaned.startswith(("~", "^", ">=", "<=", ">", "<", "==")):
        # Range specifiers: extract clean version only on exact '=='
        if cleaned.startswith("=="):
            m = _VERSION_EXTRACT_RE.search(cleaned[2:])
            return (m.group(1), True) if m else (None, False)
        return None, False
    m = _VERSION_EXTRACT_RE.fullmatch(cleaned.lstrip("vV"))
    if m:
        return m.group(1), True
    return None, False


_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:([=<>!~]{1,3})\s*([^\s;#]+))?"
)
_POM_DEP_RE = re.compile(
    r"<dependency>\s*.*?<groupId>\s*([^<\s]+)\s*</groupId>\s*.*?<artifactId>\s*([^<\s]+)\s*</artifactId>(?:\s*.*?<version>\s*([^<\s]+)\s*</version>)?",
    re.DOTALL | re.IGNORECASE,
)
_GRADLE_DEP_RE = re.compile(
    r"(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*[\"']([^:\"']+):([^:\"']+)(?::([^\"']+))?[\"']"
)
_GO_REQUIRE_RE = re.compile(r"^\s*(?:require\s+)?([^\s/]+/[^\s]+)\s+(v?[0-9][^\s]*)(?:\s+//.*)?\s*$")
_YARN_ENTRY_RE = re.compile(
    r"^[\"']?(@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)@[^:\n]+:\s*$\n\s+version\s+\"([^\"]+)\"",
    re.MULTILINE,
)
_PNPM_ENTRY_RE = re.compile(
    r"^\s*['\"]?/?(@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)[@/]([0-9][^:\s'\"]+)",
    re.MULTILINE,
)


def parse_dependency_manifest(
    file_path: str, content_text: str
) -> list[RepoDependencyObservation]:
    """Safely parse supported dependency manifests without evaluating scripts or commands."""
    base = file_path.rsplit("/", 1)[-1].lower()
    deps: list[RepoDependencyObservation] = []

    seen_deps: set[tuple[str, str, str]] = set()

    def _add(ecosystem: str, pkg: str, raw_ver: str | None) -> None:
        pkg_clean = pkg.strip()[:256]
        if not pkg_clean:
            return
        declared_clean = raw_ver.strip()[:64] if raw_ver else None
        dedup_key = (ecosystem, pkg_clean, declared_clean or "")
        if dedup_key in seen_deps:
            return
        seen_deps.add(dedup_key)
        norm_ver, ready = _normalize_declared_version(raw_ver)
        deps.append(
            RepoDependencyObservation(
                manifest_path=file_path,
                ecosystem=ecosystem,
                package_name=pkg_clean,
                declared_version=declared_clean,
                normalized_version=norm_ver,
                parse_confidence="HIGH" if ready else "MEDIUM",
                vuln_observation_ready=ready,
            )
        )

    if base == "requirements.txt":
        for line in content_text.splitlines():
            line_clean = line.strip()
            if not line_clean or line_clean.startswith(("#", "-r", "--", "git+", "http")):
                continue
            m = _REQ_LINE_RE.match(line_clean)
            if m:
                pkg = m.group(1)
                op = m.group(2) or ""
                ver = m.group(3)
                _add("pypi", pkg, f"{op}{ver}" if ver else None)
    elif base == "pyproject.toml":
        try:
            data = tomllib.loads(content_text)
        except tomllib.TOMLDecodeError:
            return []
        project = data.get("project") if isinstance(data, dict) else None
        if isinstance(project, dict) and isinstance(project.get("dependencies"), list):
            for entry in project["dependencies"]:
                if isinstance(entry, str):
                    m = _REQ_LINE_RE.match(entry)
                    if m:
                        op = m.group(2) or ""
                        ver = m.group(3)
                        _add("pypi", m.group(1), f"{op}{ver}" if ver else None)
        poetry = (
            data.get("tool", {}).get("poetry", {}).get("dependencies")
            if isinstance(data, dict)
            else None
        )
        if isinstance(poetry, dict):
            for pkg, spec in poetry.items():
                if pkg.lower() == "python":
                    continue
                if isinstance(spec, str):
                    _add("pypi", pkg, spec)
                elif isinstance(spec, dict) and isinstance(spec.get("version"), str):
                    _add("pypi", pkg, spec["version"])
    elif base == "package.json":
        try:
            data = json.loads(content_text)
        except ValueError:
            return []
        if isinstance(data, dict):
            for key in ("dependencies", "devDependencies"):
                section = data.get(key)
                if isinstance(section, dict):
                    for pkg, ver in section.items():
                        if isinstance(pkg, str) and isinstance(ver, str):
                            _add("npm", pkg, ver)
    elif base == "package-lock.json":
        try:
            data = json.loads(content_text)
        except ValueError:
            return []
        if isinstance(data, dict):
            packages = data.get("packages")
            if isinstance(packages, dict):
                for key, info in list(packages.items())[:250]:
                    if not key or not isinstance(info, dict):
                        continue
                    pkg = key.split("node_modules/")[-1]
                    ver = info.get("version")
                    if pkg and isinstance(ver, str):
                        _add("npm", pkg, ver)
            elif isinstance(data.get("dependencies"), dict):
                for pkg, info in list(data["dependencies"].items())[:250]:
                    if isinstance(pkg, str) and isinstance(info, dict) and isinstance(info.get("version"), str):
                        _add("npm", pkg, info["version"])
    elif base == "yarn.lock":
        for m in _YARN_ENTRY_RE.finditer(content_text):
            pkg, ver = m.group(1), m.group(2)
            _add("npm", pkg, ver)
    elif base == "pnpm-lock.yaml":
        for m in _PNPM_ENTRY_RE.finditer(content_text):
            pkg, ver = m.group(1), m.group(2)
            if not pkg.startswith(("lockfileVersion", "importers")):
                _add("npm", pkg, ver)
    elif base == "pom.xml":
        for m in _POM_DEP_RE.finditer(content_text):
            grp, art, ver = m.group(1), m.group(2), m.group(3)
            raw_v = None if (ver and ver.startswith("${")) else ver
            _add("maven", f"{grp}:{art}", raw_v)
    elif base in {"build.gradle", "build.gradle.kts"}:
        for m in _GRADLE_DEP_RE.finditer(content_text):
            _add("maven", f"{m.group(1)}:{m.group(2)}", m.group(3))
    elif base == "go.mod":
        for line in content_text.splitlines():
            m = _GO_REQUIRE_RE.match(line)
            if m:
                _add("go", m.group(1), m.group(2))
    elif base == "cargo.toml":
        try:
            data = tomllib.loads(content_text)
        except tomllib.TOMLDecodeError:
            return []
        if isinstance(data, dict) and isinstance(data.get("dependencies"), dict):
            for pkg, spec in data["dependencies"].items():
                if isinstance(spec, str):
                    _add("cargo", pkg, spec)
                elif isinstance(spec, dict) and isinstance(spec.get("version"), str):
                    _add("cargo", pkg, spec["version"])
    elif base == "composer.json":
        try:
            data = json.loads(content_text)
        except ValueError:
            return []
        if isinstance(data, dict):
            for key in ("require", "require-dev"):
                section = data.get(key)
                if isinstance(section, dict):
                    for pkg, ver in section.items():
                        if pkg == "php" or "/" not in pkg:
                            continue
                        if isinstance(ver, str):
                            _add("composer", pkg, ver)

    return deps[:200]


def to_vulnerability_observations(
    *,
    repo_full_name: str,
    dependencies: Sequence[RepoDependencyObservation],
) -> list[SoftwareObservation]:
    """Convert version-confirmed manifest dependencies into M10 SoftwareObservation objects."""
    observations: list[SoftwareObservation] = []
    for dep in dependencies:
        if not dep.vuln_observation_ready or not dep.normalized_version:
            continue
        observations.append(
            SoftwareObservation(
                asset_identifier=f"{repo_full_name}:{dep.manifest_path}",
                vendor=None,
                product=dep.package_name.split(":")[-1].split("/")[-1],
                version=dep.normalized_version,
                evidence_source=f"m11_manifest:{dep.ecosystem}",
                evidence_detail=f"{dep.manifest_path} -> {dep.package_name} {dep.declared_version}",
                asset_importance="medium",
            )
        )
    return observations
