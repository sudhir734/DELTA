from __future__ import annotations

import asyncio
import base64
import io
import logging
import stat
import zipfile
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from core.domain_intel.network import (
    HostnameValidator,
    resolve_host_ips_safely,
    safe_http_get_json,
)
from core.repo_scanner.models import (
    RepoIdentifier,
    RepoMetadata,
    RepoProviderStatus,
    validate_safe_repo_path,
)

logger = logging.getLogger(__name__)

_PRIORITY_EXTENSIONS = (
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".java",
    ".php",
    ".go",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".psm1",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".xml",
    ".gradle",
)

_MANIFEST_BASENAMES = frozenset(
    {
        "requirements.txt",
        "pyproject.toml",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "go.mod",
        "cargo.toml",
        "composer.json",
        "dockerfile",
    }
)


def classify_repo_file_priority(path: str) -> tuple[int, str | None]:
    """Return (priority_rank, language_hint) where higher rank is scanned first; 0 means ineligible."""
    low = path.lower()
    base = low.rsplit("/", 1)[-1]
    if base.startswith("dockerfile"):
        return 95, "dockerfile"
    if "/.github/workflows/" in f"/{low}" and low.endswith((".yml", ".yaml")):
        return 100, "github_workflow"
    if base in _MANIFEST_BASENAMES:
        return 98, "manifest"

    ext_map = {
        ".py": (90, "python"),
        ".ps1": (90, "powershell"),
        ".psm1": (88, "powershell"),
        ".sh": (90, "shell"),
        ".bash": (88, "shell"),
        ".zsh": (85, "shell"),
        ".js": (85, "javascript"),
        ".mjs": (85, "javascript"),
        ".cjs": (85, "javascript"),
        ".ts": (85, "typescript"),
        ".tsx": (82, "typescript"),
        ".jsx": (82, "javascript"),
        ".php": (84, "php"),
        ".go": (80, "go"),
        ".java": (80, "java"),
        ".c": (75, "c"),
        ".cc": (75, "cpp"),
        ".cpp": (75, "cpp"),
        ".h": (72, "c"),
        ".hpp": (72, "cpp"),
        ".yml": (78, "yaml"),
        ".yaml": (78, "yaml"),
        ".json": (70, "json"),
        ".toml": (70, "toml"),
        ".ini": (68, "config"),
        ".cfg": (68, "config"),
        ".conf": (68, "config"),
        ".env": (86, "config"),
        ".xml": (65, "xml"),
        ".gradle": (75, "gradle"),
    }
    for ext in _PRIORITY_EXTENSIONS:
        if low.endswith(ext):
            return ext_map.get(ext, (60, ext.lstrip(".")))
    return 0, None


def _parse_dt(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def validate_zip_archive_bytes(
    raw_bytes: bytes,
    *,
    max_entries: int = 200,
    max_uncompressed_bytes: int = 5_242_880,
) -> list[str]:
    """Safely validate zip archive headers without writing to disk (blocks zip-slip/bombs/symlinks)."""
    if len(raw_bytes) > max_uncompressed_bytes:
        raise ValueError("Archive exceeds maximum compressed size limit.")
    safe_paths: list[str] = []
    cumulative_size = 0
    with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise ValueError("Archive contains too many entries.")
        for info in infos:
            # Check symlink UNIX mode bits (0o120000)
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                raise ValueError(f"Symlink entry blocked in archive: {info.filename}")
            if info.file_size < 0 or info.file_size > max_uncompressed_bytes:
                raise ValueError("Archive entry exceeds safe size bounds.")
            cumulative_size += info.file_size
            if cumulative_size > max_uncompressed_bytes:
                raise ValueError("Cumulative archive size exceeds zip-bomb protection limit.")
            if info.is_dir():
                continue
            safe_rel = validate_safe_repo_path(info.filename)
            if safe_rel.lower().endswith((".zip", ".tar", ".gz", ".7z", ".rar")):
                raise ValueError(f"Nested archive blocked: {safe_rel}")
            safe_paths.append(safe_rel)
    return safe_paths


class GitHubRepoClient:
    """Async GitHub REST API v3 client using SSRF-pinned transport and strict bounds."""

    provider_name = "GitHub-API"

    def __init__(
        self,
        api_url: str = "https://api.github.com",
        *,
        token: str | None = None,
        timeout: float = 10.0,
        max_concurrency: int = 4,
        transport: httpx.AsyncBaseTransport | None = None,
        hostname_validator: HostnameValidator | None = None,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._api_url = api_url.strip().rstrip("/")
        self._token = token.strip() if token else None
        self._timeout = timeout
        self._semaphore = asyncio.Semaphore(max(1, max_concurrency))
        self._transport = transport
        self._hostname_validator = (
            hostname_validator
            if hostname_validator is not None
            else (resolve_host_ips_safely if transport is None else None)
        )
        self._wall_clock = wall_clock

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "DELTA-Security-Scanner/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    @staticmethod
    def _parse_reset_info(rl_headers: dict[str, str] | None) -> str:
        if not rl_headers:
            return ""
        raw_reset = (rl_headers.get("x-ratelimit-reset") or "").strip()
        if not raw_reset:
            return ""
        try:
            epoch = int(raw_reset)
        except ValueError:
            return ""
        if epoch <= 0 or epoch > 4_102_444_800:  # sanity bound <= year 2100
            return ""
        reset_dt = datetime.fromtimestamp(epoch, UTC).isoformat()
        return f" (resets at {reset_dt})"

    @staticmethod
    def _is_github_rate_limited(res: Any) -> bool:
        if getattr(res, "rate_limited", False):
            return True
        if getattr(res, "status_code", None) == 403:
            rl_headers = getattr(res, "rate_limit_headers", None) or {}
            rem = str(rl_headers.get("x-ratelimit-remaining", "")).strip()
            if rem == "0":
                return True
        return False

    @classmethod
    def _status_from_http(cls, res: Any) -> str:
        if res.blocked_ssrf:
            return "BLOCKED_SSRF"
        if res.timed_out:
            return "TIMEOUT"
        if cls._is_github_rate_limited(res):
            return "RATE_LIMITED"
        if res.status_code == 401:
            return "UNAUTHORIZED"
        if res.status_code == 403:
            return "FORBIDDEN"
        if res.status_code == 404:
            return "NOT_FOUND"
        return "UNAVAILABLE"

    @classmethod
    def _format_http_error(cls, res: Any, *, fallback: str | None = None) -> str | None:
        if cls._is_github_rate_limited(res):
            reset_note = cls._parse_reset_info(getattr(res, "rate_limit_headers", None))
            return f"GitHub API rate limit exceeded{reset_note}."
        if res.status_code == 404 and fallback:
            return fallback
        if res.status_code in {401, 403}:
            return "GitHub access denied (invalid credentials or insufficient repository permissions)."
        return res.error_message

    async def get_metadata(
        self, repo: RepoIdentifier
    ) -> tuple[RepoMetadata | None, RepoProviderStatus]:
        now = self._wall_clock()
        url = f"{self._api_url}/repos/{quote(repo.owner, safe='')}/{quote(repo.repo, safe='')}"
        res = await safe_http_get_json(
            url,
            timeout=self._timeout,
            headers=self._headers(),
            transport=self._transport,
            hostname_validator=self._hostname_validator,
            max_bytes=1_048_576,
            semaphore=self._semaphore,
            max_retries=1,
        )
        if not res.ok:
            return None, RepoProviderStatus(
                provider_name=self.provider_name,
                status=self._status_from_http(res),
                retrieved_at=now,
                error_message=self._format_http_error(
                    res,
                    fallback="Repository not found or inaccessible (may be deleted or private).",
                ),
            )

        data = res.payload
        if not isinstance(data, dict):
            return None, RepoProviderStatus(
                provider_name=self.provider_name,
                status="UNAVAILABLE",
                retrieved_at=now,
                error_message="GitHub metadata response was invalid.",
            )

        license_obj = data.get("license")
        license_name = (
            str(license_obj.get("spdx_id") or license_obj.get("name") or "")
            if isinstance(license_obj, dict)
            else None
        ) or None
        is_private = bool(data.get("private", False))
        visibility = str(data.get("visibility") or ("private" if is_private else "public"))
        default_branch = str(data.get("default_branch") or "main").strip() or "main"
        raw_topics = data.get("topics")
        topics = (
            [str(t)[:64] for t in raw_topics[:20] if isinstance(t, str) and t.strip()]
            if isinstance(raw_topics, list)
            else []
        )
        desc = data.get("description")
        metadata = RepoMetadata(
            full_name=str(data.get("full_name") or repo.full_name),
            owner=repo.owner,
            name=repo.repo,
            description=str(desc)[:1000] if isinstance(desc, str) and desc.strip() else None,
            visibility=visibility,
            default_branch=default_branch,
            created_at=_parse_dt(data.get("created_at")),
            updated_at=_parse_dt(data.get("updated_at")),
            pushed_at=_parse_dt(data.get("pushed_at")),
            primary_language=str(data.get("language")) if data.get("language") else None,
            topics=topics,
            stars_count=int(data["stargazers_count"])
            if isinstance(data.get("stargazers_count"), int) and data["stargazers_count"] >= 0
            else None,
            forks_count=int(data["forks_count"])
            if isinstance(data.get("forks_count"), int) and data["forks_count"] >= 0
            else None,
            license_name=license_name,
            size_kb=int(data["size"])
            if isinstance(data.get("size"), int) and data["size"] >= 0
            else None,
            archived=bool(data.get("archived", False)),
            html_url=repo.canonical_url,
            source=self.provider_name,
            retrieved_at=now,
        )
        return metadata, RepoProviderStatus(
            provider_name=self.provider_name,
            status="SUCCESS",
            retrieved_at=now,
        )

    async def get_tree_entries(
        self, repo: RepoIdentifier, branch: str
    ) -> tuple[list[dict[str, Any]], bool, RepoProviderStatus]:
        """Return (blob_entries, truncated_flag, provider_status)."""
        now = self._wall_clock()
        url = (
            f"{self._api_url}/repos/{quote(repo.owner, safe='')}/"
            f"{quote(repo.repo, safe='')}/git/trees/{quote(branch, safe='')}"
        )
        res = await safe_http_get_json(
            url,
            timeout=self._timeout,
            headers=self._headers(),
            params={"recursive": "1"},
            transport=self._transport,
            hostname_validator=self._hostname_validator,
            max_bytes=4_194_304,
            semaphore=self._semaphore,
            max_retries=1,
        )
        if not res.ok:
            return [], False, RepoProviderStatus(
                provider_name=f"{self.provider_name}:tree",
                status=self._status_from_http(res),
                retrieved_at=now,
                error_message=self._format_http_error(res),
            )

        payload = res.payload
        if not isinstance(payload, dict) or not isinstance(payload.get("tree"), list):
            return [], False, RepoProviderStatus(
                provider_name=f"{self.provider_name}:tree",
                status="UNAVAILABLE",
                retrieved_at=now,
                error_message="GitHub tree response was invalid.",
            )

        blobs: list[dict[str, Any]] = []
        for entry in payload["tree"]:
            if not isinstance(entry, dict) or entry.get("type") != "blob":
                continue
            raw_path = entry.get("path")
            if not isinstance(raw_path, str):
                continue
            try:
                safe_path = validate_safe_repo_path(raw_path)
            except ValueError:
                continue
            size_val = entry.get("size")
            blobs.append(
                {
                    "path": safe_path,
                    "size": int(size_val) if isinstance(size_val, int) and size_val >= 0 else 0,
                }
            )
        truncated = bool(payload.get("truncated", False))
        return blobs, truncated, RepoProviderStatus(
            provider_name=f"{self.provider_name}:tree",
            status="SUCCESS",
            retrieved_at=now,
        )

    async def get_file_bytes(
        self,
        repo: RepoIdentifier,
        safe_path: str,
        ref: str,
        *,
        max_bytes: int,
    ) -> tuple[bytes | None, str | None]:
        """Retrieve a single file's raw bytes safely via GitHub Contents API."""
        encoded_path = "/".join(quote(part, safe="") for part in safe_path.split("/"))
        url = (
            f"{self._api_url}/repos/{quote(repo.owner, safe='')}/"
            f"{quote(repo.repo, safe='')}/contents/{encoded_path}"
        )
        # Allow envelope overhead around base64 (~1.4x) bounded cleanly
        res = await safe_http_get_json(
            url,
            timeout=self._timeout,
            headers=self._headers(),
            params={"ref": ref},
            transport=self._transport,
            hostname_validator=self._hostname_validator,
            max_bytes=max(65_536, int(max_bytes * 1.6) + 16_384),
            semaphore=self._semaphore,
            max_retries=1,
        )
        if not res.ok:
            return None, res.error_message or f"Failed fetching {safe_path}"

        payload = res.payload
        if not isinstance(payload, dict):
            return None, "Invalid GitHub file response payload."
        size_reported = payload.get("size")
        if isinstance(size_reported, int) and size_reported > max_bytes:
            return None, f"Skipped: file exceeds size cap ({max_bytes} bytes)."

        encoding = str(payload.get("encoding") or "").lower()
        raw_content = payload.get("content")
        if encoding != "base64" or not isinstance(raw_content, str):
            return None, "Unsupported or empty file encoding from GitHub API."

        try:
            compact_b64 = "".join(raw_content.split())
            decoded = base64.b64decode(compact_b64.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError):
            return None, "Malformed base64 file content."
        if len(decoded) > max_bytes:
            return None, f"Skipped: decoded file exceeds size cap ({max_bytes} bytes)."
        if b"\x00" in decoded[:4096]:
            return None, "Binary file skipped from text static analysis."
        return decoded, None


def select_eligible_repo_files(
    blobs: Sequence[dict[str, Any]],
    *,
    max_files: int,
    max_file_bytes: int,
    max_total_bytes: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Select prioritized eligible files and track skipped files cleanly."""
    candidates: list[tuple[int, dict[str, Any], str]] = []
    skipped: list[dict[str, Any]] = []

    for blob in blobs:
        path = blob["path"]
        size = int(blob.get("size", 0))
        rank, language = classify_repo_file_priority(path)
        if rank == 0:
            skipped.append(
                {
                    "file_path": path,
                    "language": None,
                    "file_size": size,
                    "skip_reason": "Unsupported file extension or non-priority file.",
                }
            )
            continue
        if size > max_file_bytes:
            skipped.append(
                {
                    "file_path": path,
                    "language": language,
                    "file_size": size,
                    "skip_reason": f"Exceeds max file size ({max_file_bytes} bytes).",
                }
            )
            continue
        candidates.append((rank, {**blob, "language": language}, path))

    candidates.sort(key=lambda item: (-item[0], item[2]))
    selected: list[dict[str, Any]] = []
    running_bytes = 0
    for _rank, blob, _path in candidates:
        size = int(blob.get("size", 0))
        if len(selected) >= max_files:
            skipped.append(
                {
                    "file_path": blob["path"],
                    "language": blob.get("language"),
                    "file_size": size,
                    "skip_reason": f"Max inspected files cap ({max_files}) reached.",
                }
            )
            continue
        if running_bytes + size > max_total_bytes:
            skipped.append(
                {
                    "file_path": blob["path"],
                    "language": blob.get("language"),
                    "file_size": size,
                    "skip_reason": f"Max total bytes cap ({max_total_bytes}) reached.",
                }
            )
            continue
        running_bytes += size
        selected.append(blob)

    return selected, skipped[:100]
