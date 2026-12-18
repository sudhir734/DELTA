from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from collections import defaultdict, deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from core.dependency_intel.models import (
    DependencyClassification,
    DependencyEdge,
    DependencyGraphStats,
    DependencyNode,
    DependencyScope,
    Ecosystem,
    LifecycleScriptEntry,
)
from core.models import ConfidenceLevel

_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(?:(==|>=|<=|~=|!=|>|<)\s*([^\s;#]+))?"
)
_GO_REQUIRE_RE = re.compile(
    r"^\s*(?:require\s+)?([^\s/]+(?:/[^\s]+)+)\s+(v?[0-9][^\s]*)(?:\s+//\s*(.*))?\s*$"
)
_GO_SUM_RE = re.compile(
    r"^\s*([^\s/]+(?:/[^\s]+)+)\s+(v?[0-9][^\s/]*?)(?:/go\.mod)?\s+(h1:[^\s]+)\s*$"
)
_GRADLE_DEP_RE = re.compile(
    r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|compile)\s*\(?\s*['"]([A-Za-z0-9._-]+):([A-Za-z0-9._-]+):([A-Za-z0-9._+-]+)['"]\s*\)?"""
)
_GRADLE_LOCK_RE = re.compile(
    r"^\s*([A-Za-z0-9._-]+):([A-Za-z0-9._-]+):([A-Za-z0-9._+-]+)=([^\s#]*)\s*$"
)
_CARGO_LOCK_DEP_RE = re.compile(
    r"^([A-Za-z0-9._-]+)(?:\s+([0-9][^\s]*))?(?:\s+\([^)]+\))?$"
)
_YARN_HEADER_RE = re.compile(
    r'^["\']?(@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)@([^:\n"\']+).*?:\s*$'
)
_SETUP_INSTALL_HINT_RE = re.compile(
    r"(?:cmdclass\s*=|subprocess\.|os\.system\(|urllib\.request|requests\.(?:get|post)|install_requires)",
    re.IGNORECASE,
)
_UNSAFE_XML_ENTITY_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_VERSION_PIN_RE = re.compile(r"^v?(\d+(?:\.\d+){0,4}(?:[-+][A-Za-z0-9._-]+)?)$", re.IGNORECASE)

_ECOSYSTEM_DEFAULT_REGISTRY: dict[Ecosystem, str] = {
    "python": "pypi.org",
    "npm": "registry.npmjs.org",
    "java": "repo1.maven.org",
    "go": "proxy.golang.org",
    "rust": "crates.io",
    "php": "repo.packagist.org",
    "dotnet": "api.nuget.org",
}

_LOCKFILE_BASENAMES = frozenset(
    {
        "pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "gradle.lockfile",
        "go.sum",
        "cargo.lock",
        "composer.lock",
        "packages.lock.json",
    }
)


def is_lockfile_path(file_path: str) -> bool:
    base = file_path.rsplit("/", 1)[-1].lower()
    return base in _LOCKFILE_BASENAMES


def is_dependency_manifest_or_lockfile(file_path: str) -> bool:
    """Return True if path is a supported M12 dependency manifest or lockfile."""
    base = file_path.rsplit("/", 1)[-1].lower()
    if base in _LOCKFILE_BASENAMES:
        return True
    if base in {
        "pyproject.toml",
        "pipfile",
        "package.json",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "go.mod",
        "cargo.toml",
        "composer.json",
        "setup.py",
    }:
        return True
    if base.endswith(".csproj"):
        return True
    return bool(base.startswith("requirements") and base.endswith(".txt"))


def normalize_package_name(ecosystem: Ecosystem, raw_name: str) -> str:
    cleaned = raw_name.strip()
    if ecosystem == "python":
        return re.sub(r"[-_.]+", "-", cleaned).lower()
    if ecosystem in {"npm", "rust", "php", "dotnet"}:
        return cleaned.lower()
    return cleaned.lower()


def _extract_pinned_version(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned or cleaned in {"*", "latest", "main", "master"}:
        return None
    if cleaned.startswith(("git+", "http://", "https://", "file:", "workspace:")):
        return None
    if cleaned.startswith("=="):
        candidate = cleaned[2:].strip()
        return candidate if _VERSION_PIN_RE.match(candidate) else None
    if cleaned.startswith(("~", "^", ">=", "<=", ">", "<", "!=")):
        return None
    if _VERSION_PIN_RE.match(cleaned):
        return cleaned.lstrip("vV")
    return None


def _make_node_id(
    ecosystem: Ecosystem,
    normalized_name: str,
    resolved_or_declared: str | None,
    manifest_path: str,
) -> str:
    ver = (resolved_or_declared or "unresolved").strip() or "unresolved"
    # Truncate path cleanly if huge while remaining deterministic
    return f"{ecosystem}:{normalized_name}:{ver}:{manifest_path}"[:512]


@dataclass
class _ParsedManifestBatch:
    ecosystem: Ecosystem
    manifest_path: str
    is_lockfile: bool
    nodes: list[DependencyNode] = field(default_factory=list)
    raw_edges: list[tuple[str, str, str | None]] = field(default_factory=list)  # (parent_id, child_id, constraint)
    lifecycle_scripts: list[LifecycleScriptEntry] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)


def _safe_xml_fromstring(content_text: str) -> ET.Element | None:
    """Parse XML safely by rejecting DOCTYPE and ENTITY declarations."""
    if _UNSAFE_XML_ENTITY_RE.search(content_text):
        return None
    try:
        return ET.fromstring(content_text)
    except ET.ParseError:
        return None


def _parse_python_requirements(
    file_path: str, content_text: str
) -> _ParsedManifestBatch:
    batch = _ParsedManifestBatch(
        ecosystem="python", manifest_path=file_path, is_lockfile=False
    )
    low_path = file_path.lower()
    scope: DependencyScope = (
        "development"
        if any(tok in low_path for tok in ("dev", "test", "lint", "doc"))
        else "production"
    )
    for raw_line in content_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "-r", "--", "-e")):
            continue
        reg_ref = None
        if line.startswith(("http://", "https://", "git+")):
            reg_ref = line.split("#", 1)[0][:512]
            pkg_hint = PurePosixPath(reg_ref.split("/")[-1]).name.removesuffix(".git")
            if not pkg_hint:
                continue
            norm = normalize_package_name("python", pkg_hint)
            nid = _make_node_id("python", norm, "unresolved", file_path)
            batch.nodes.append(
                DependencyNode(
                    node_id=nid,
                    ecosystem="python",
                    package_name=pkg_hint[:256],
                    normalized_name=norm,
                    declared_version=line[:128],
                    resolved_version=None,
                    version_constraint=line[:128],
                    classification="direct",
                    scope=scope,
                    parents=[],
                    dependency_path=[norm],
                    depth=1,
                    source_manifest=file_path,
                    registry="pypi.org",
                    registry_url_reference=reg_ref,
                    resolution_status="unresolved",
                    confidence=ConfidenceLevel.MEDIUM,
                    evidence=f"{file_path}: VCS/URL requirement reference",
                    missing_metadata=["resolved_version"],
                )
            )
            continue

        m = _REQ_LINE_RE.match(line)
        if not m:
            continue
        pkg, op, ver = m.group(1), m.group(2) or "", m.group(3)
        declared = f"{op}{ver}" if ver else None
        resolved = _extract_pinned_version(declared)
        norm = normalize_package_name("python", pkg)
        nid = _make_node_id("python", norm, resolved or declared, file_path)
        batch.nodes.append(
            DependencyNode(
                node_id=nid,
                ecosystem="python",
                package_name=pkg[:256],
                normalized_name=norm,
                declared_version=declared[:128] if declared else None,
                resolved_version=resolved,
                version_constraint=declared[:128] if declared else None,
                classification="direct",
                scope=scope,
                parents=[],
                dependency_path=[norm],
                depth=1,
                source_manifest=file_path,
                registry="pypi.org",
                resolution_status="resolved" if resolved else "unresolved",
                confidence=ConfidenceLevel.HIGH if resolved else ConfidenceLevel.MEDIUM,
                evidence=f"{file_path}: {line[:120]}",
                missing_metadata=[] if resolved else ["resolved_version"],
            )
        )
    return batch


def _parse_pyproject(file_path: str, content_text: str) -> _ParsedManifestBatch:
    batch = _ParsedManifestBatch(
        ecosystem="python", manifest_path=file_path, is_lockfile=False
    )
    try:
        data = tomllib.loads(content_text)
    except tomllib.TOMLDecodeError:
        batch.parse_warnings.append(f"Malformed TOML in {file_path}.")
        return batch
    if not isinstance(data, dict):
        return batch

    def _add_req_str(entry: str, scope: DependencyScope, *, optional: bool = False) -> None:
        m = _REQ_LINE_RE.match(entry.strip())
        if not m:
            return
        pkg, op, ver = m.group(1), m.group(2) or "", m.group(3)
        declared = f"{op}{ver}" if ver else None
        resolved = _extract_pinned_version(declared)
        norm = normalize_package_name("python", pkg)
        nid = _make_node_id("python", norm, resolved or declared, file_path)
        batch.nodes.append(
            DependencyNode(
                node_id=nid,
                ecosystem="python",
                package_name=pkg[:256],
                normalized_name=norm,
                declared_version=declared[:128] if declared else None,
                resolved_version=resolved,
                version_constraint=declared[:128] if declared else None,
                classification="direct",
                scope="optional" if optional else scope,
                optional=optional,
                parents=[],
                dependency_path=[norm],
                depth=1,
                source_manifest=file_path,
                registry="pypi.org",
                resolution_status="resolved" if resolved else "unresolved",
                confidence=ConfidenceLevel.HIGH if resolved else ConfidenceLevel.MEDIUM,
                evidence=f"{file_path}: {entry.strip()[:120]}",
                missing_metadata=[] if resolved else ["resolved_version"],
            )
        )

    project = data.get("project")
    if isinstance(project, dict):
        if isinstance(project.get("dependencies"), list):
            for entry in project["dependencies"]:
                if isinstance(entry, str):
                    _add_req_str(entry, "production")
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for grp, entries in opt_deps.items():
                if isinstance(entries, list):
                    sc: DependencyScope = (
                        "development" if "dev" in str(grp).lower() or "test" in str(grp).lower() else "optional"
                    )
                    for entry in entries:
                        if isinstance(entry, str):
                            _add_req_str(entry, sc, optional=True)

    poetry = data.get("tool", {}).get("poetry") if isinstance(data.get("tool"), dict) else None
    if isinstance(poetry, dict):
        for section, sc in (("dependencies", "production"), ("dev-dependencies", "development")):
            sec = poetry.get(section)
            if isinstance(sec, dict):
                for pkg, spec in sec.items():
                    if pkg.lower() == "python":
                        continue
                    raw_ver = spec if isinstance(spec, str) else (
                        spec.get("version") if isinstance(spec, dict) and isinstance(spec.get("version"), str) else None
                    )
                    is_opt = isinstance(spec, dict) and bool(spec.get("optional"))
                    resolved = _extract_pinned_version(raw_ver)
                    norm = normalize_package_name("python", pkg)
                    nid = _make_node_id("python", norm, resolved or raw_ver, file_path)
                    batch.nodes.append(
                        DependencyNode(
                            node_id=nid,
                            ecosystem="python",
                            package_name=pkg[:256],
                            normalized_name=norm,
                            declared_version=raw_ver[:128] if raw_ver else None,
                            resolved_version=resolved,
                            version_constraint=raw_ver[:128] if raw_ver else None,
                            classification="direct",
                            scope="optional" if is_opt else sc,
                            optional=is_opt,
                            parents=[],
                            dependency_path=[norm],
                            depth=1,
                            source_manifest=file_path,
                            registry="pypi.org",
                            resolution_status="resolved" if resolved else "unresolved",
                            confidence=ConfidenceLevel.HIGH if resolved else ConfidenceLevel.MEDIUM,
                            evidence=f"{file_path}: poetry {section} {pkg}",
                            missing_metadata=[] if resolved else ["resolved_version"],
                        )
                    )
    return batch


def _parse_pipfile(file_path: str, content_text: str) -> _ParsedManifestBatch:
    batch = _ParsedManifestBatch(
        ecosystem="python", manifest_path=file_path, is_lockfile=False
    )
    try:
        data = tomllib.loads(content_text)
    except tomllib.TOMLDecodeError:
        batch.parse_warnings.append(f"Malformed Pipfile in {file_path}.")
        return batch
    if not isinstance(data, dict):
        return batch
    for section, sc in (("packages", "production"), ("dev-packages", "development")):
        sec = data.get(section)
        if isinstance(sec, dict):
            for pkg, spec in sec.items():
                raw_ver = spec if isinstance(spec, str) else (
                    spec.get("version") if isinstance(spec, dict) and isinstance(spec.get("version"), str) else None
                )
                resolved = _extract_pinned_version(raw_ver)
                norm = normalize_package_name("python", pkg)
                nid = _make_node_id("python", norm, resolved or raw_ver, file_path)
                batch.nodes.append(
                    DependencyNode(
                        node_id=nid,
                        ecosystem="python",
                        package_name=pkg[:256],
                        normalized_name=norm,
                        declared_version=raw_ver[:128] if raw_ver else None,
                        resolved_version=resolved,
                        version_constraint=raw_ver[:128] if raw_ver else None,
                        classification="direct",
                        scope=sc,
                        parents=[],
                        dependency_path=[norm],
                        depth=1,
                        source_manifest=file_path,
                        registry="pypi.org",
                        resolution_status="resolved" if resolved else "unresolved",
                        confidence=ConfidenceLevel.HIGH if resolved else ConfidenceLevel.MEDIUM,
                        evidence=f"{file_path}: {section} {pkg}",
                        missing_metadata=[] if resolved else ["resolved_version"],
                    )
                )
    return batch


def _parse_pipfile_lock(file_path: str, content_text: str) -> _ParsedManifestBatch:
    batch = _ParsedManifestBatch(
        ecosystem="python", manifest_path=file_path, is_lockfile=True
    )
    try:
        data = json.loads(content_text)
    except ValueError:
        batch.parse_warnings.append(f"Malformed JSON in {file_path}.")
        return batch
    if not isinstance(data, dict):
        return batch
    for sec_name, sc in (("default", "production"), ("develop", "development")):
        sec = data.get(sec_name)
        if isinstance(sec, dict):
            for pkg, info in sec.items():
                if not isinstance(info, dict):
                    continue
                raw_ver = info.get("version")
                resolved = _extract_pinned_version(raw_ver if isinstance(raw_ver, str) else None)
                hashes = info.get("hashes")
                integrity = (
                    str(hashes[0])[:256]
                    if isinstance(hashes, list) and hashes
                    else None
                )
                norm = normalize_package_name("python", pkg)
                nid = _make_node_id("python", norm, resolved, file_path)
                batch.nodes.append(
                    DependencyNode(
                        node_id=nid,
                        ecosystem="python",
                        package_name=pkg[:256],
                        normalized_name=norm,
                        declared_version=raw_ver if isinstance(raw_ver, str) else None,
                        resolved_version=resolved,
                        version_constraint=raw_ver if isinstance(raw_ver, str) else None,
                        classification="direct" if sec_name == "default" else "unknown",
                        scope=sc,
                        parents=[],
                        dependency_path=[norm],
                        depth=1,
                        source_manifest=file_path,
                        registry="pypi.org",
                        integrity_hash=integrity,
                        resolution_status="resolved" if resolved else "unresolved",
                        confidence=ConfidenceLevel.HIGH if resolved else ConfidenceLevel.MEDIUM,
                        evidence=f"{file_path}: locked in {sec_name}",
                        missing_metadata=[] if integrity else ["integrity_hash"],
                    )
                )
    return batch


def _parse_poetry_or_uv_lock(
    file_path: str, content_text: str
) -> _ParsedManifestBatch:
    batch = _ParsedManifestBatch(
        ecosystem="python", manifest_path=file_path, is_lockfile=True
    )
    try:
        data = tomllib.loads(content_text)
    except tomllib.TOMLDecodeError:
        batch.parse_warnings.append(f"Malformed lockfile TOML in {file_path}.")
        return batch
    packages = data.get("package") if isinstance(data, dict) else None
    if not isinstance(packages, list):
        return batch

    id_by_norm: dict[str, list[str]] = defaultdict(list)
    child_links: list[tuple[str, str]] = []
    manifest_roots: set[str] = set()

    for entry in packages:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        version = entry.get("version")
        if not isinstance(name, str) or not name.strip():
            continue
        norm = normalize_package_name("python", name)
        ver_str = version.strip() if isinstance(version, str) and version.strip() else None
        resolved = _extract_pinned_version(ver_str) or ver_str
        cat = str(entry.get("category") or entry.get("group") or "main").lower()
        # uv.lock virtual root package represents the project itself
        source_info = entry.get("source")
        is_virtual = isinstance(source_info, dict) and source_info.get("virtual") == "."
        if is_virtual:
            deps_list = entry.get("dependencies")
            if isinstance(deps_list, list):
                for d in deps_list:
                    if isinstance(d, dict) and isinstance(d.get("name"), str):
                        manifest_roots.add(normalize_package_name("python", d["name"]))
            continue

        scope: DependencyScope = (
            "development"
            if any(t in cat for t in ("dev", "test", "lint"))
            else ("optional" if entry.get("optional") else "production")
        )
        nid = _make_node_id("python", norm, resolved, file_path)
        id_by_norm[norm].append(nid)

        integrity: str | None = None
        wheels = entry.get("wheels") or entry.get("files")
        if isinstance(wheels, list) and wheels and isinstance(wheels[0], dict):
            h = wheels[0].get("hash")
            if isinstance(h, str):
                integrity = h[:256]

        batch.nodes.append(
            DependencyNode(
                node_id=nid,
                ecosystem="python",
                package_name=name[:256],
                normalized_name=norm,
                declared_version=ver_str,
                resolved_version=resolved,
                classification="transitive",
                scope=scope,
                optional=bool(entry.get("optional")),
                parents=[],
                dependency_path=[norm],
                depth=1,
                source_manifest=file_path,
                registry="pypi.org",
                integrity_hash=integrity,
                resolution_status="resolved" if resolved else "unresolved",
                confidence=ConfidenceLevel.HIGH if resolved else ConfidenceLevel.MEDIUM,
                evidence=f"{file_path}: locked {name}=={resolved or 'unknown'}",
                missing_metadata=[] if integrity else ["integrity_hash"],
            )
        )
        deps_raw = entry.get("dependencies")
        if isinstance(deps_raw, dict):
            for child_name in deps_raw:
                child_links.append((nid, normalize_package_name("python", str(child_name))))
        elif isinstance(deps_raw, list):
            for child_item in deps_raw:
                if isinstance(child_item, dict) and isinstance(child_item.get("name"), str):
                    child_links.append((nid, normalize_package_name("python", child_item["name"])))

    has_incoming: set[str] = set()
    for parent_id, child_norm in child_links:
        for child_id in id_by_norm.get(child_norm, []):
            batch.raw_edges.append((parent_id, child_id, None))
            has_incoming.add(child_id)

    for node in batch.nodes:
        if node.normalized_name in manifest_roots or node.node_id not in has_incoming:
            node.classification = "direct"
    return batch


def _parse_package_json(file_path: str, content_text: str) -> _ParsedManifestBatch:
    batch = _ParsedManifestBatch(
        ecosystem="npm", manifest_path=file_path, is_lockfile=False
    )
    try:
        data = json.loads(content_text)
    except ValueError:
        batch.parse_warnings.append(f"Malformed JSON in {file_path}.")
        return batch
    if not isinstance(data, dict):
        return batch

    for sec_key, scope, is_opt in (
        ("dependencies", "production", False),
        ("devDependencies", "development", False),
        ("optionalDependencies", "optional", True),
    ):
        sec = data.get(sec_key)
        if isinstance(sec, dict):
            for pkg, ver in sec.items():
                if not isinstance(pkg, str) or not isinstance(ver, str):
                    continue
                norm = normalize_package_name("npm", pkg)
                resolved = _extract_pinned_version(ver)
                reg_ref = (
                    ver.strip()[:512]
                    if ver.strip().startswith(("http://", "https://", "git+"))
                    else None
                )
                nid = _make_node_id("npm", norm, resolved or ver, file_path)
                batch.nodes.append(
                    DependencyNode(
                        node_id=nid,
                        ecosystem="npm",
                        package_name=pkg[:256],
                        normalized_name=norm,
                        declared_version=ver.strip()[:128],
                        resolved_version=resolved,
                        version_constraint=ver.strip()[:128],
                        classification="direct",
                        scope=scope,  # type: ignore[arg-type]
                        optional=is_opt,
                        parents=[],
                        dependency_path=[norm],
                        depth=1,
                        source_manifest=file_path,
                        registry="registry.npmjs.org",
                        registry_url_reference=reg_ref,
                        resolution_status="resolved" if resolved else "unresolved",
                        confidence=ConfidenceLevel.HIGH if resolved else ConfidenceLevel.MEDIUM,
                        evidence=f"{file_path}: {sec_key}.{pkg} = {ver[:64]}",
                        missing_metadata=[] if resolved else ["resolved_version"],
                    )
                )

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook_name in ("preinstall", "install", "postinstall", "prepare", "prepublish"):
            cmd = scripts.get(hook_name)
            if isinstance(cmd, str) and cmd.strip():
                batch.lifecycle_scripts.append(
                    LifecycleScriptEntry(
                        manifest_path=file_path,
                        ecosystem="npm",
                        hook_name=hook_name,
                        script_preview=cmd.strip()[:400],
                    )
                )
    return batch


def _parse_package_lock(file_path: str, content_text: str) -> _ParsedManifestBatch:
    batch = _ParsedManifestBatch(
        ecosystem="npm", manifest_path=file_path, is_lockfile=True
    )
    try:
        data = json.loads(content_text)
    except ValueError:
        batch.parse_warnings.append(f"Malformed JSON in {file_path}.")
        return batch
    if not isinstance(data, dict):
        return batch

    packages = data.get("packages")
    if isinstance(packages, dict):
        root_info = packages.get("")
        direct_names: set[str] = set()
        if isinstance(root_info, dict):
            for key in ("dependencies", "devDependencies", "optionalDependencies"):
                if isinstance(root_info.get(key), dict):
                    direct_names.update(
                        normalize_package_name("npm", k) for k in root_info[key]
                    )

        id_by_key: dict[str, str] = {}
        id_by_norm: dict[str, list[str]] = defaultdict(list)

        for key, info in packages.items():
            if not key or not isinstance(info, dict):
                continue
            pkg = key.split("node_modules/")[-1]
            ver = info.get("version")
            if not pkg or not isinstance(ver, str):
                continue
            norm = normalize_package_name("npm", pkg)
            resolved = _extract_pinned_version(ver) or ver.strip()
            nid = _make_node_id("npm", norm, resolved, file_path)
            id_by_key[key] = nid
            id_by_norm[norm].append(nid)

            depth = max(1, key.count("node_modules/"))
            is_dev = bool(info.get("dev"))
            is_opt = bool(info.get("optional"))
            scope: DependencyScope = (
                "development" if is_dev else ("optional" if is_opt else "production")
            )
            classification: DependencyClassification = (
                "direct" if (depth == 1 and (not direct_names or norm in direct_names)) else "transitive"
            )
            integrity = info.get("integrity")
            resolved_url = info.get("resolved")
            batch.nodes.append(
                DependencyNode(
                    node_id=nid,
                    ecosystem="npm",
                    package_name=pkg[:256],
                    normalized_name=norm,
                    declared_version=resolved[:128],
                    resolved_version=resolved[:128],
                    classification=classification,
                    scope=scope,
                    optional=is_opt,
                    parents=[],
                    dependency_path=[norm],
                    depth=depth,
                    source_manifest=file_path,
                    registry="registry.npmjs.org",
                    registry_url_reference=resolved_url[:512] if isinstance(resolved_url, str) else None,
                    integrity_hash=integrity[:256] if isinstance(integrity, str) else None,
                    resolution_status="resolved" if resolved else "unresolved",
                    confidence=ConfidenceLevel.HIGH,
                    evidence=f"{file_path}: {key}@{resolved}",
                    missing_metadata=[] if isinstance(integrity, str) else ["integrity_hash"],
                )
            )
            # Track parent link for nested node_modules/<parent>/node_modules/<child>
            if depth > 1:
                parent_key = key.rsplit("/node_modules/", 1)[0]
                if parent_key in id_by_key:
                    batch.raw_edges.append((id_by_key[parent_key], nid, None))

        # Also wire declared dependency edges across lockfile packages
        for key, info in packages.items():
            if not key or not isinstance(info, dict) or key not in id_by_key:
                continue
            parent_id = id_by_key[key]
            deps_map = info.get("dependencies")
            if isinstance(deps_map, dict):
                for child_pkg, constraint in deps_map.items():
                    nested_key = f"{key}/node_modules/{child_pkg}"
                    if nested_key in id_by_key:
                        batch.raw_edges.append(
                            (parent_id, id_by_key[nested_key], str(constraint)[:128])
                        )
                    else:
                        child_norm = normalize_package_name("npm", child_pkg)
                        for cid in id_by_norm.get(child_norm, []):
                            batch.raw_edges.append((parent_id, cid, str(constraint)[:128]))
        return batch

    # Lockfile v1 fallback
    legacy_deps = data.get("dependencies")
    if isinstance(legacy_deps, dict):
        def _walk_v1(
            mapping: dict[str, object],
            parent_id: str | None,
            depth: int,
        ) -> None:
            for pkg, info in mapping.items():
                if not isinstance(info, dict):
                    continue
                ver = info.get("version")
                if not isinstance(ver, str):
                    continue
                norm = normalize_package_name("npm", pkg)
                resolved = _extract_pinned_version(ver) or ver.strip()
                nid = _make_node_id("npm", norm, resolved, file_path)
                integrity = info.get("integrity")
                batch.nodes.append(
                    DependencyNode(
                        node_id=nid,
                        ecosystem="npm",
                        package_name=pkg[:256],
                        normalized_name=norm,
                        declared_version=resolved[:128],
                        resolved_version=resolved[:128],
                        classification="direct" if depth == 1 else "transitive",
                        scope="development" if info.get("dev") else "production",
                        optional=bool(info.get("optional")),
                        parents=[],
                        dependency_path=[norm],
                        depth=depth,
                        source_manifest=file_path,
                        registry="registry.npmjs.org",
                        registry_url_reference=str(info["resolved"])[:512] if isinstance(info.get("resolved"), str) else None,
                        integrity_hash=integrity[:256] if isinstance(integrity, str) else None,
                        resolution_status="resolved",
                        confidence=ConfidenceLevel.HIGH,
                        evidence=f"{file_path}: {pkg}@{resolved}",
                    )
                )
                if parent_id is not None:
                    batch.raw_edges.append((parent_id, nid, None))
                nested = info.get("dependencies")
                if isinstance(nested, dict) and depth < 20:
                    _walk_v1(nested, nid, depth + 1)

        _walk_v1(legacy_deps, None, 1)
    return batch


def _parse_yarn_lock(file_path: str, content_text: str) -> _ParsedManifestBatch:
    batch = _ParsedManifestBatch(
        ecosystem="npm", manifest_path=file_path, is_lockfile=True
    )
    current_pkg: str | None = None
    current_ver: str | None = None
    current_integrity: str | None = None
    current_resolved_url: str | None = None
    current_deps: list[tuple[str, str]] = []
    in_deps_block = False
    pending_links: list[tuple[str, str, str]] = []
    id_by_norm: dict[str, list[str]] = defaultdict(list)

    def _flush() -> None:
        nonlocal current_pkg, current_ver, current_integrity, current_resolved_url, current_deps
        if current_pkg and current_ver:
            norm = normalize_package_name("npm", current_pkg)
            nid = _make_node_id("npm", norm, current_ver, file_path)
            id_by_norm[norm].append(nid)
            batch.nodes.append(
                DependencyNode(
                    node_id=nid,
                    ecosystem="npm",
                    package_name=current_pkg[:256],
                    normalized_name=norm,
                    declared_version=current_ver[:128],
                    resolved_version=current_ver[:128],
                    classification="unknown",
                    scope="unknown",
                    parents=[],
                    dependency_path=[norm],
                    depth=1,
                    source_manifest=file_path,
                    registry="registry.npmjs.org",
                    registry_url_reference=current_resolved_url,
                    integrity_hash=current_integrity,
                    resolution_status="resolved",
                    confidence=ConfidenceLevel.HIGH,
                    evidence=f"{file_path}: {current_pkg}@{current_ver}",
                    missing_metadata=[] if current_integrity else ["integrity_hash"],
                )
            )
            for c_pkg, c_ver in current_deps:
                pending_links.append((nid, normalize_package_name("npm", c_pkg), c_ver))
        current_pkg = None
        current_ver = None
        current_integrity = None
        current_resolved_url = None
        current_deps = []

    for raw_line in content_text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            if not raw_line.strip():
                in_deps_block = False
            continue
        if not raw_line.startswith(" "):
            _flush()
            in_deps_block = False
            m_hdr = _YARN_HEADER_RE.match(raw_line)
            if m_hdr:
                current_pkg = m_hdr.group(1)
            continue
        stripped = raw_line.strip()
        if stripped.startswith("version "):
            current_ver = stripped.split(" ", 1)[1].strip().strip('"\'')
            in_deps_block = False
        elif stripped.startswith("resolved "):
            current_resolved_url = stripped.split(" ", 1)[1].strip().strip('"\'')[:512]
            in_deps_block = False
        elif stripped.startswith("integrity "):
            current_integrity = stripped.split(" ", 1)[1].strip().strip('"\'')[:256]
            in_deps_block = False
        elif stripped == "dependencies:":
            in_deps_block = True
        elif in_deps_block:
            parts = stripped.split(None, 1)
            if len(parts) == 2:
                current_deps.append((parts[0].strip('"\''), parts[1].strip('"\'')))
    _flush()

    incoming: set[str] = set()
    for p_id, c_norm, c_constraint in pending_links:
        for c_id in id_by_norm.get(c_norm, []):
            batch.raw_edges.append((p_id, c_id, c_constraint))
            incoming.add(c_id)
    for node in batch.nodes:
        node.classification = "transitive" if node.node_id in incoming else "direct"
    return batch


def _parse_pnpm_lock(file_path: str, content_text: str) -> _ParsedManifestBatch:
    batch = _ParsedManifestBatch(
        ecosystem="npm", manifest_path=file_path, is_lockfile=True
    )
    entry_re = re.compile(
        r"^\s*['\"]?/?(@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)[@/]([0-9][^:\s'\"]+)"
    )
    integrity_re = re.compile(r"integrity:\s*([^\s,}]+)")
    last_nid: str | None = None
    for raw_line in content_text.splitlines():
        if raw_line.strip().startswith(("lockfileVersion", "importers:", "packages:")):
            continue
        m = entry_re.match(raw_line)
        if m and raw_line.rstrip().endswith(":"):
            pkg, ver = m.group(1), m.group(2)
            norm = normalize_package_name("npm", pkg)
            nid = _make_node_id("npm", norm, ver, file_path)
            last_nid = nid
            batch.nodes.append(
                DependencyNode(
                    node_id=nid,
                    ecosystem="npm",
                    package_name=pkg[:256],
                    normalized_name=norm,
                    declared_version=ver[:128],
                    resolved_version=ver[:128],
                    classification="unknown",
                    scope="unknown",
                    parents=[],
                    dependency_path=[norm],
                    depth=1,
                    source_manifest=file_path,
                    registry="registry.npmjs.org",
                    resolution_status="resolved",
                    confidence=ConfidenceLevel.HIGH,
                    evidence=f"{file_path}: {pkg}@{ver}",
                )
            )
            continue
        if last_nid is not None and "integrity:" in raw_line:
            im = integrity_re.search(raw_line)
            if im and batch.nodes and batch.nodes[-1].node_id == last_nid:
                batch.nodes[-1].integrity_hash = im.group(1).strip('"\'')[:256]
    return batch


def _parse_java_manifests(file_path: str, content_text: str) -> _ParsedManifestBatch:
    base = file_path.rsplit("/", 1)[-1].lower()
    batch = _ParsedManifestBatch(
        ecosystem="java", manifest_path=file_path, is_lockfile=(base == "gradle.lockfile")
    )
    if base == "pom.xml":
        root = _safe_xml_fromstring(content_text)
        if root is None:
            batch.parse_warnings.append(f"Rejected or malformed XML in {file_path}.")
            return batch
        # Handle optional XML namespace seamlessly
        for dep in root.iter():
            if not dep.tag.endswith("dependency"):
                continue
            grp = None
            art = None
            ver = None
            scope_txt = "production"
            opt_flag = False
            for child in dep:
                tag = child.tag.rsplit("}", 1)[-1]
                txt = (child.text or "").strip()
                if tag == "groupId":
                    grp = txt
                elif tag == "artifactId":
                    art = txt
                elif tag == "version":
                    ver = txt
                elif tag == "scope" and txt.lower() in {"test", "provided"}:
                    scope_txt = "development"
                elif tag == "optional" and txt.lower() == "true":
                    opt_flag = True
            if grp and art:
                coord = f"{grp}:{art}"
                raw_v = None if (not ver or ver.startswith("${")) else ver
                resolved = _extract_pinned_version(raw_v) or raw_v
                norm = normalize_package_name("java", coord)
                nid = _make_node_id("java", norm, resolved, file_path)
                batch.nodes.append(
                    DependencyNode(
                        node_id=nid,
                        ecosystem="java",
                        package_name=coord[:256],
                        normalized_name=norm,
                        declared_version=raw_v[:128] if raw_v else None,
                        resolved_version=resolved[:128] if resolved else None,
                        classification="direct",
                        scope="optional" if opt_flag else scope_txt,  # type: ignore[arg-type]
                        optional=opt_flag,
                        parents=[],
                        dependency_path=[norm],
                        depth=1,
                        source_manifest=file_path,
                        registry="repo1.maven.org",
                        resolution_status="resolved" if resolved else "unresolved",
                        confidence=ConfidenceLevel.HIGH if resolved else ConfidenceLevel.MEDIUM,
                        evidence=f"{file_path}: <dependency> {coord}",
                        missing_metadata=[] if resolved else ["resolved_version"],
                    )
                )
        return batch

    if base == "gradle.lockfile":
        for line in content_text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "empty=")):
                continue
            m = _GRADLE_LOCK_RE.match(stripped)
            if not m:
                continue
            coord = f"{m.group(1)}:{m.group(2)}"
            ver = m.group(3)
            norm = normalize_package_name("java", coord)
            nid = _make_node_id("java", norm, ver, file_path)
            batch.nodes.append(
                DependencyNode(
                    node_id=nid,
                    ecosystem="java",
                    package_name=coord[:256],
                    normalized_name=norm,
                    declared_version=ver[:128],
                    resolved_version=ver[:128],
                    classification="unknown",
                    scope="development" if "test" in m.group(4).lower() else "production",
                    parents=[],
                    dependency_path=[norm],
                    depth=1,
                    source_manifest=file_path,
                    registry="repo1.maven.org",
                    resolution_status="resolved",
                    confidence=ConfidenceLevel.HIGH,
                    evidence=f"{file_path}: locked {coord}:{ver}",
                )
            )
        return batch

    for m in _GRADLE_DEP_RE.finditer(content_text):
        coord = f"{m.group(1)}:{m.group(2)}"
        ver = m.group(3)
        snippet = m.group(0).lower()
        norm = normalize_package_name("java", coord)
        nid = _make_node_id("java", norm, ver, file_path)
        batch.nodes.append(
            DependencyNode(
                node_id=nid,
                ecosystem="java",
                package_name=coord[:256],
                normalized_name=norm,
                declared_version=ver[:128],
                resolved_version=_extract_pinned_version(ver) or ver[:128],
                classification="direct",
                scope="development" if "testimplementation" in snippet else "production",
                parents=[],
                dependency_path=[norm],
                depth=1,
                source_manifest=file_path,
                registry="repo1.maven.org",
                resolution_status="resolved",
                confidence=ConfidenceLevel.HIGH,
                evidence=f"{file_path}: gradle {coord}:{ver}",
            )
        )
    return batch


def _parse_go_manifests(file_path: str, content_text: str) -> _ParsedManifestBatch:
    base = file_path.rsplit("/", 1)[-1].lower()
    batch = _ParsedManifestBatch(
        ecosystem="go", manifest_path=file_path, is_lockfile=(base == "go.sum")
    )
    if base == "go.mod":
        for line in content_text.splitlines():
            m = _GO_REQUIRE_RE.match(line)
            if not m:
                continue
            pkg, raw_ver, comment = m.group(1), m.group(2), (m.group(3) or "").lower()
            is_indirect = "indirect" in comment
            resolved = _extract_pinned_version(raw_ver) or raw_ver.lstrip("vV")
            norm = normalize_package_name("go", pkg)
            nid = _make_node_id("go", norm, resolved, file_path)
            batch.nodes.append(
                DependencyNode(
                    node_id=nid,
                    ecosystem="go",
                    package_name=pkg[:256],
                    normalized_name=norm,
                    declared_version=raw_ver[:128],
                    resolved_version=resolved[:128],
                    classification="transitive" if is_indirect else "direct",
                    scope="production",
                    indirect=is_indirect,
                    parents=[],
                    dependency_path=[norm],
                    depth=2 if is_indirect else 1,
                    source_manifest=file_path,
                    registry="proxy.golang.org",
                    resolution_status="resolved",
                    confidence=ConfidenceLevel.HIGH,
                    evidence=f"{file_path}: {'// indirect' if is_indirect else 'direct'} {pkg} {raw_ver}",
                )
            )
        return batch

    # go.sum
    seen: set[str] = set()
    for line in content_text.splitlines():
        m = _GO_SUM_RE.match(line)
        if not m:
            continue
        pkg, raw_ver, integrity = m.group(1), m.group(2), m.group(3)
        resolved = raw_ver.lstrip("vV")
        norm = normalize_package_name("go", pkg)
        nid = _make_node_id("go", norm, resolved, file_path)
        if nid in seen:
            continue
        seen.add(nid)
        batch.nodes.append(
            DependencyNode(
                node_id=nid,
                ecosystem="go",
                package_name=pkg[:256],
                normalized_name=norm,
                declared_version=raw_ver[:128],
                resolved_version=resolved[:128],
                classification="unknown",
                scope="production",
                parents=[],
                dependency_path=[norm],
                depth=1,
                source_manifest=file_path,
                registry="proxy.golang.org",
                integrity_hash=integrity[:256],
                resolution_status="resolved",
                confidence=ConfidenceLevel.HIGH,
                evidence=f"{file_path}: {pkg} {raw_ver} checksum",
            )
        )
    return batch


def _parse_rust_manifests(file_path: str, content_text: str) -> _ParsedManifestBatch:
    base = file_path.rsplit("/", 1)[-1].lower()
    batch = _ParsedManifestBatch(
        ecosystem="rust", manifest_path=file_path, is_lockfile=(base == "cargo.lock")
    )
    try:
        data = tomllib.loads(content_text)
    except tomllib.TOMLDecodeError:
        batch.parse_warnings.append(f"Malformed TOML in {file_path}.")
        return batch
    if not isinstance(data, dict):
        return batch

    if base == "cargo.toml":
        for section, sc in (
            ("dependencies", "production"),
            ("dev-dependencies", "development"),
            ("build-dependencies", "development"),
        ):
            sec = data.get(section)
            if isinstance(sec, dict):
                for pkg, spec in sec.items():
                    raw_v = spec if isinstance(spec, str) else (
                        spec.get("version") if isinstance(spec, dict) and isinstance(spec.get("version"), str) else None
                    )
                    is_opt = isinstance(spec, dict) and bool(spec.get("optional"))
                    resolved = _extract_pinned_version(raw_v)
                    norm = normalize_package_name("rust", pkg)
                    nid = _make_node_id("rust", norm, resolved or raw_v, file_path)
                    batch.nodes.append(
                        DependencyNode(
                            node_id=nid,
                            ecosystem="rust",
                            package_name=pkg[:256],
                            normalized_name=norm,
                            declared_version=raw_v[:128] if raw_v else None,
                            resolved_version=resolved,
                            version_constraint=raw_v[:128] if raw_v else None,
                            classification="direct",
                            scope="optional" if is_opt else sc,  # type: ignore[arg-type]
                            optional=is_opt,
                            parents=[],
                            dependency_path=[norm],
                            depth=1,
                            source_manifest=file_path,
                            registry="crates.io",
                            resolution_status="resolved" if resolved else "unresolved",
                            confidence=ConfidenceLevel.HIGH if resolved else ConfidenceLevel.MEDIUM,
                            evidence=f"{file_path}: [{section}] {pkg}",
                            missing_metadata=[] if resolved else ["resolved_version"],
                        )
                    )
        return batch

    # Cargo.lock
    packages = data.get("package")
    if not isinstance(packages, list):
        return batch
    id_by_nv: dict[tuple[str, str], str] = {}
    id_by_norm: dict[str, list[str]] = defaultdict(list)
    links: list[tuple[str, str, str | None]] = []

    for entry in packages:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        version = entry.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        norm = normalize_package_name("rust", name)
        ver = version.strip()
        nid = _make_node_id("rust", norm, ver, file_path)
        id_by_nv[(norm, ver)] = nid
        id_by_norm[norm].append(nid)
        checksum = entry.get("checksum")
        src = entry.get("source")
        batch.nodes.append(
            DependencyNode(
                node_id=nid,
                ecosystem="rust",
                package_name=name[:256],
                normalized_name=norm,
                declared_version=ver[:128],
                resolved_version=ver[:128],
                classification="transitive",
                scope="production",
                parents=[],
                dependency_path=[norm],
                depth=1,
                source_manifest=file_path,
                registry="crates.io",
                registry_url_reference=src[:512] if isinstance(src, str) else None,
                integrity_hash=checksum[:256] if isinstance(checksum, str) else None,
                resolution_status="resolved",
                confidence=ConfidenceLevel.HIGH,
                evidence=f"{file_path}: {name} {ver}",
            )
        )
        for dep_spec in entry.get("dependencies") or []:
            if isinstance(dep_spec, str):
                m = _CARGO_LOCK_DEP_RE.match(dep_spec.strip())
                if m:
                    links.append((nid, normalize_package_name("rust", m.group(1)), m.group(2)))

    incoming: set[str] = set()
    for p_id, c_norm, c_ver in links:
        if c_ver and (c_norm, c_ver) in id_by_nv:
            cid = id_by_nv[(c_norm, c_ver)]
            batch.raw_edges.append((p_id, cid, c_ver))
            incoming.add(cid)
        else:
            for cid in id_by_norm.get(c_norm, []):
                batch.raw_edges.append((p_id, cid, c_ver))
                incoming.add(cid)
    for node in batch.nodes:
        if node.node_id not in incoming:
            node.classification = "direct"
    return batch


def _parse_php_manifests(file_path: str, content_text: str) -> _ParsedManifestBatch:
    base = file_path.rsplit("/", 1)[-1].lower()
    batch = _ParsedManifestBatch(
        ecosystem="php", manifest_path=file_path, is_lockfile=(base == "composer.lock")
    )
    try:
        data = json.loads(content_text)
    except ValueError:
        batch.parse_warnings.append(f"Malformed JSON in {file_path}.")
        return batch
    if not isinstance(data, dict):
        return batch

    if base == "composer.json":
        for sec_key, sc in (("require", "production"), ("require-dev", "development")):
            sec = data.get(sec_key)
            if isinstance(sec, dict):
                for pkg, ver in sec.items():
                    if pkg == "php" or "/" not in pkg or not isinstance(ver, str):
                        continue
                    norm = normalize_package_name("php", pkg)
                    resolved = _extract_pinned_version(ver)
                    nid = _make_node_id("php", norm, resolved or ver, file_path)
                    batch.nodes.append(
                        DependencyNode(
                            node_id=nid,
                            ecosystem="php",
                            package_name=pkg[:256],
                            normalized_name=norm,
                            declared_version=ver[:128],
                            resolved_version=resolved,
                            version_constraint=ver[:128],
                            classification="direct",
                            scope=sc,  # type: ignore[arg-type]
                            parents=[],
                            dependency_path=[norm],
                            depth=1,
                            source_manifest=file_path,
                            registry="repo.packagist.org",
                            resolution_status="resolved" if resolved else "unresolved",
                            confidence=ConfidenceLevel.HIGH if resolved else ConfidenceLevel.MEDIUM,
                            evidence=f"{file_path}: {sec_key}.{pkg}",
                            missing_metadata=[] if resolved else ["resolved_version"],
                        )
                    )
        scripts = data.get("scripts")
        if isinstance(scripts, dict):
            for hook_name in ("pre-install-cmd", "post-install-cmd", "post-update-cmd"):
                cmd = scripts.get(hook_name)
                if isinstance(cmd, (str, list)):
                    preview = cmd if isinstance(cmd, str) else " ; ".join(str(x) for x in cmd)
                    if preview.strip():
                        batch.lifecycle_scripts.append(
                            LifecycleScriptEntry(
                                manifest_path=file_path,
                                ecosystem="php",
                                hook_name=hook_name,
                                script_preview=preview.strip()[:400],
                            )
                        )
        return batch

    # composer.lock
    id_by_norm: dict[str, list[str]] = defaultdict(list)
    links: list[tuple[str, str, str]] = []
    for sec_key, sc in (("packages", "production"), ("packages-dev", "development")):
        pkgs = data.get(sec_key)
        if not isinstance(pkgs, list):
            continue
        for entry in pkgs:
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                continue
            pkg = entry["name"]
            raw_v = str(entry.get("version") or "").lstrip("vV")
            norm = normalize_package_name("php", pkg)
            nid = _make_node_id("php", norm, raw_v or None, file_path)
            id_by_norm[norm].append(nid)
            dist = entry.get("dist") if isinstance(entry.get("dist"), dict) else {}
            shasum = dist.get("shasum") if isinstance(dist, dict) else None
            url = dist.get("url") if isinstance(dist, dict) else None
            batch.nodes.append(
                DependencyNode(
                    node_id=nid,
                    ecosystem="php",
                    package_name=pkg[:256],
                    normalized_name=norm,
                    declared_version=raw_v[:128] or None,
                    resolved_version=raw_v[:128] or None,
                    classification="transitive",
                    scope=sc,  # type: ignore[arg-type]
                    parents=[],
                    dependency_path=[norm],
                    depth=1,
                    source_manifest=file_path,
                    registry="repo.packagist.org",
                    registry_url_reference=str(url)[:512] if isinstance(url, str) else None,
                    integrity_hash=str(shasum)[:256] if isinstance(shasum, str) and shasum else None,
                    resolution_status="resolved" if raw_v else "unresolved",
                    confidence=ConfidenceLevel.HIGH,
                    evidence=f"{file_path}: {pkg} {raw_v}",
                )
            )
            req = entry.get("require")
            if isinstance(req, dict):
                for child_pkg, cons in req.items():
                    if child_pkg != "php" and "/" in str(child_pkg):
                        links.append((nid, normalize_package_name("php", str(child_pkg)), str(cons)[:128]))

    incoming: set[str] = set()
    for p_id, c_norm, cons in links:
        for cid in id_by_norm.get(c_norm, []):
            batch.raw_edges.append((p_id, cid, cons))
            incoming.add(cid)
    for node in batch.nodes:
        if node.node_id not in incoming:
            node.classification = "direct"
    return batch


def _parse_dotnet_manifests(file_path: str, content_text: str) -> _ParsedManifestBatch:
    base = file_path.rsplit("/", 1)[-1].lower()
    batch = _ParsedManifestBatch(
        ecosystem="dotnet", manifest_path=file_path, is_lockfile=(base == "packages.lock.json")
    )
    if base.endswith(".csproj"):
        root = _safe_xml_fromstring(content_text)
        if root is None:
            batch.parse_warnings.append(f"Rejected or malformed XML in {file_path}.")
            return batch
        for el in root.iter():
            if not el.tag.endswith("PackageReference"):
                continue
            pkg = el.attrib.get("Include") or el.attrib.get("Update")
            ver = el.attrib.get("Version")
            if not pkg:
                continue
            resolved = _extract_pinned_version(ver)
            norm = normalize_package_name("dotnet", pkg)
            nid = _make_node_id("dotnet", norm, resolved or ver, file_path)
            batch.nodes.append(
                DependencyNode(
                    node_id=nid,
                    ecosystem="dotnet",
                    package_name=pkg[:256],
                    normalized_name=norm,
                    declared_version=ver[:128] if ver else None,
                    resolved_version=resolved or (ver.strip()[:128] if ver else None),
                    version_constraint=ver[:128] if ver else None,
                    classification="direct",
                    scope="production",
                    parents=[],
                    dependency_path=[norm],
                    depth=1,
                    source_manifest=file_path,
                    registry="api.nuget.org",
                    resolution_status="resolved" if (resolved or ver) else "unresolved",
                    confidence=ConfidenceLevel.HIGH if resolved else ConfidenceLevel.MEDIUM,
                    evidence=f"{file_path}: PackageReference {pkg}",
                )
            )
        return batch

    # packages.lock.json
    try:
        data = json.loads(content_text)
    except ValueError:
        batch.parse_warnings.append(f"Malformed JSON in {file_path}.")
        return batch
    deps_by_tfm = data.get("dependencies") if isinstance(data, dict) else None
    if not isinstance(deps_by_tfm, dict):
        return batch
    id_by_norm: dict[str, list[str]] = defaultdict(list)
    links: list[tuple[str, str, str]] = []
    for tfm_deps in deps_by_tfm.values():
        if not isinstance(tfm_deps, dict):
            continue
        for pkg, info in tfm_deps.items():
            if not isinstance(info, dict):
                continue
            resolved = info.get("resolved")
            ver = resolved.strip() if isinstance(resolved, str) and resolved.strip() else None
            norm = normalize_package_name("dotnet", pkg)
            nid = _make_node_id("dotnet", norm, ver, file_path)
            id_by_norm[norm].append(nid)
            dep_type = str(info.get("type") or "").lower()
            classification: DependencyClassification = (
                "direct" if dep_type == "direct" else ("transitive" if dep_type == "transitive" else "unknown")
            )
            content_hash = info.get("contentHash")
            batch.nodes.append(
                DependencyNode(
                    node_id=nid,
                    ecosystem="dotnet",
                    package_name=pkg[:256],
                    normalized_name=norm,
                    declared_version=info.get("requested") if isinstance(info.get("requested"), str) else ver,
                    resolved_version=ver,
                    classification=classification,
                    scope="production",
                    parents=[],
                    dependency_path=[norm],
                    depth=1 if classification == "direct" else 2,
                    source_manifest=file_path,
                    registry="api.nuget.org",
                    integrity_hash=str(content_hash)[:256] if isinstance(content_hash, str) else None,
                    resolution_status="resolved" if ver else "unresolved",
                    confidence=ConfidenceLevel.HIGH if ver else ConfidenceLevel.MEDIUM,
                    evidence=f"{file_path}: {pkg} {ver or 'unresolved'} ({dep_type or 'unknown'})",
                )
            )
            sub = info.get("dependencies")
            if isinstance(sub, dict):
                for c_pkg, c_ver in sub.items():
                    links.append((nid, normalize_package_name("dotnet", str(c_pkg)), str(c_ver)[:128]))

    for p_id, c_norm, cons in links:
        for cid in id_by_norm.get(c_norm, []):
            batch.raw_edges.append((p_id, cid, cons))
    return batch


def parse_manifest_file(file_path: str, content_text: str) -> _ParsedManifestBatch:
    base = file_path.rsplit("/", 1)[-1].lower()
    if base == "setup.py":
        batch = _ParsedManifestBatch(
            ecosystem="python", manifest_path=file_path, is_lockfile=False
        )
        for line_no, raw_line in enumerate(content_text.splitlines(), start=1):
            if _SETUP_INSTALL_HINT_RE.search(raw_line):
                batch.lifecycle_scripts.append(
                    LifecycleScriptEntry(
                        manifest_path=file_path,
                        ecosystem="python",
                        hook_name=f"setup.py:L{line_no}",
                        script_preview=raw_line.strip()[:400],
                    )
                )
        return batch
    if base.startswith("requirements") and base.endswith(".txt"):
        return _parse_python_requirements(file_path, content_text)
    if base == "pyproject.toml":
        return _parse_pyproject(file_path, content_text)
    if base == "pipfile":
        return _parse_pipfile(file_path, content_text)
    if base == "pipfile.lock":
        return _parse_pipfile_lock(file_path, content_text)
    if base in {"poetry.lock", "uv.lock"}:
        return _parse_poetry_or_uv_lock(file_path, content_text)
    if base == "package.json":
        return _parse_package_json(file_path, content_text)
    if base in {"package-lock.json", "npm-shrinkwrap.json"}:
        return _parse_package_lock(file_path, content_text)
    if base == "yarn.lock":
        return _parse_yarn_lock(file_path, content_text)
    if base == "pnpm-lock.yaml":
        return _parse_pnpm_lock(file_path, content_text)
    if base in {"pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile"}:
        return _parse_java_manifests(file_path, content_text)
    if base in {"go.mod", "go.sum"}:
        return _parse_go_manifests(file_path, content_text)
    if base in {"cargo.toml", "cargo.lock"}:
        return _parse_rust_manifests(file_path, content_text)
    if base in {"composer.json", "composer.lock"}:
        return _parse_php_manifests(file_path, content_text)
    if base.endswith(".csproj") or base == "packages.lock.json":
        return _parse_dotnet_manifests(file_path, content_text)
    return _ParsedManifestBatch(
        ecosystem="python", manifest_path=file_path, is_lockfile=False
    )


def build_dependency_graph(
    manifest_files: Sequence[tuple[str, str]],
    *,
    max_depth: int = 20,
    max_nodes: int = 10000,
) -> tuple[
    list[DependencyNode],
    list[DependencyEdge],
    DependencyGraphStats,
    list[LifecycleScriptEntry],
]:
    """Parse all dependency manifests & lockfiles and construct a cycle-safe bounded graph."""
    all_nodes: dict[str, DependencyNode] = {}
    raw_edges: list[tuple[str, str, str | None, str]] = []  # (parent_id, child_id, constraint, manifest)
    scripts: list[LifecycleScriptEntry] = []
    manifests_seen: list[str] = []
    lockfiles_seen: list[str] = []
    ecosystems_with_manifest: set[Ecosystem] = set()
    ecosystems_with_lockfile: set[Ecosystem] = set()
    coverage_notes: list[str] = []
    duplicate_declarations = 0
    node_limit_reached = False
    depth_limit_reached = False
    cycles_detected = 0

    for file_path, content_text in manifest_files:
        batch = parse_manifest_file(file_path, content_text)
        scripts.extend(batch.lifecycle_scripts)
        coverage_notes.extend(batch.parse_warnings)
        if batch.nodes or batch.is_lockfile:
            if batch.is_lockfile:
                lockfiles_seen.append(file_path)
                ecosystems_with_lockfile.add(batch.ecosystem)
            else:
                manifests_seen.append(file_path)
                ecosystems_with_manifest.add(batch.ecosystem)

        for node in batch.nodes:
            if node.node_id in all_nodes:
                node.is_duplicate_declaration = True
                all_nodes[node.node_id].is_duplicate_declaration = True
                duplicate_declarations += 1
                continue
            if len(all_nodes) >= max_nodes:
                node_limit_reached = True
                break
            all_nodes[node.node_id] = node

        for p_id, c_id, constraint in batch.raw_edges:
            raw_edges.append((p_id, c_id, constraint, file_path))

    # Bounded BFS traversal for cycle detection, parent linking, dependency paths, and depths
    adj: dict[str, list[tuple[str, str | None, str]]] = defaultdict(list)
    indegree: dict[str, int] = defaultdict(int)
    seen_edge_keys: set[tuple[str, str, str]] = set()
    for p_id, c_id, constraint, manifest in raw_edges:
        if p_id not in all_nodes or c_id not in all_nodes:
            continue
        if p_id == c_id:
            cycles_detected += 1
            continue
        ekey = (p_id, c_id, manifest)
        if ekey in seen_edge_keys:
            continue
        seen_edge_keys.add(ekey)
        adj[p_id].append((c_id, constraint, manifest))
        indegree[c_id] += 1

    # Seed BFS from direct / root nodes
    roots = [
        nid
        for nid, node in all_nodes.items()
        if indegree[nid] == 0 or node.classification == "direct"
    ]
    queue: deque[tuple[str, int, list[str]]] = deque()
    visited_best_depth: dict[str, int] = {}
    edges_out: list[DependencyEdge] = []

    for r_id in roots:
        node = all_nodes[r_id]
        base_depth = max(1, node.depth)
        visited_best_depth[r_id] = base_depth
        queue.append((r_id, base_depth, [node.normalized_name]))

    max_depth_reached = max((n.depth for n in all_nodes.values()), default=0)

    while queue:
        curr_id, curr_depth, curr_path = queue.popleft()
        curr_node = all_nodes[curr_id]
        max_depth_reached = max(max_depth_reached, curr_depth)

        for child_id, constraint, manifest in adj.get(curr_id, []):
            child_node = all_nodes[child_id]
            next_depth = curr_depth + 1
            if next_depth > max_depth:
                depth_limit_reached = True
                continue
            if child_node.normalized_name in curr_path:
                # Cycle detected along active dependency path
                cycles_detected += 1
                continue

            if curr_node.package_name not in child_node.parents:
                child_node.parents.append(curr_node.package_name)
            edges_out.append(
                DependencyEdge(
                    parent_node_id=curr_id,
                    child_node_id=child_id,
                    parent_package=curr_node.package_name,
                    child_package=child_node.package_name,
                    constraint=constraint,
                    source_manifest=manifest,
                    depth=next_depth,
                )
            )
            if child_id not in visited_best_depth or next_depth < visited_best_depth[child_id]:
                visited_best_depth[child_id] = next_depth
                new_path = [*curr_path, child_node.normalized_name]
                child_node.depth = next_depth
                child_node.dependency_path = new_path[:20]
                if child_node.classification != "direct" or next_depth > 1:
                    child_node.classification = "transitive"
                max_depth_reached = max(max_depth_reached, next_depth)
                queue.append((child_id, next_depth, new_path))

    # Flag cross-manifest duplicates and version conflicts across (ecosystem, normalized_name)
    by_pkg: dict[tuple[Ecosystem, str], list[DependencyNode]] = defaultdict(list)
    for node in all_nodes.values():
        by_pkg[(node.ecosystem, node.normalized_name)].append(node)

    conflict_count = 0
    for group in by_pkg.values():
        if len(group) > 1:
            distinct_versions = {
                n.resolved_version for n in group if n.resolved_version
            }
            if len(distinct_versions) > 1:
                conflict_count += 1
                for n in group:
                    n.has_version_conflict = True
                    if n.resolution_status == "resolved":
                        n.resolution_status = "conflict"
            elif len(group) > 1:
                for n in group:
                    n.is_duplicate_declaration = True

    unresolved_count = sum(
        1 for n in all_nodes.values() if not n.resolved_version
    )
    incomplete_coverage = False

    missing_lock_ecosystems = sorted(ecosystems_with_manifest - ecosystems_with_lockfile)
    if missing_lock_ecosystems:
        incomplete_coverage = True
        coverage_notes.append(
            "Direct manifest(s) without lockfile detected for: "
            + ", ".join(missing_lock_ecosystems)
            + "; transitive graph coverage is incomplete."
        )
    if unresolved_count > 0:
        incomplete_coverage = True
        coverage_notes.append(
            f"{unresolved_count} dependency node(s) have unpinned or unresolved versions."
        )
    if node_limit_reached:
        incomplete_coverage = True
        coverage_notes.append(
            f"Dependency graph capped at max_nodes={max_nodes}; remaining nodes omitted."
        )
    if depth_limit_reached:
        incomplete_coverage = True
        coverage_notes.append(
            f"Dependency traversal stopped at max_depth={max_depth}."
        )
    if cycles_detected > 0:
        coverage_notes.append(
            f"Detected and safely broken {cycles_detected} circular dependency edge(s)."
        )

    nodes_list = list(all_nodes.values())
    stats = DependencyGraphStats(
        total_nodes=len(nodes_list),
        total_edges=len(edges_out),
        direct_count=sum(1 for n in nodes_list if n.classification == "direct"),
        transitive_count=sum(1 for n in nodes_list if n.classification == "transitive"),
        unknown_classification_count=sum(
            1 for n in nodes_list if n.classification == "unknown"
        ),
        dev_count=sum(1 for n in nodes_list if n.scope == "development"),
        prod_count=sum(1 for n in nodes_list if n.scope == "production"),
        unresolved_count=unresolved_count,
        duplicate_declaration_count=duplicate_declarations,
        conflict_count=conflict_count,
        max_depth_reached=max_depth_reached,
        cycles_detected=cycles_detected,
        node_limit_reached=node_limit_reached,
        depth_limit_reached=depth_limit_reached,
        incomplete_coverage=incomplete_coverage,
        coverage_notes=coverage_notes,
        manifests_detected=sorted(set(manifests_seen)),
        lockfiles_detected=sorted(set(lockfiles_seen)),
    )
    return nodes_list, edges_out, stats, scripts
