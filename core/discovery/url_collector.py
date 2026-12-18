import asyncio
import logging
import xml.etree.ElementTree as ET
from collections import deque
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from core.discovery.js_extractor import extract_js_endpoints
from core.discovery.models import (
    DiscoveredAsset,
    DiscoveryConfidence,
    DiscoveryProviderStatus,
)
from core.discovery.subdomain_collector import normalize_discovered_hostname
from core.domain_intel.network import (
    HostnameValidator,
    is_download_blocked_url,
    is_restricted_hostname,
    resolve_host_ips_safely,
    safe_http_get_text,
)

logger = logging.getLogger(__name__)

_DOC_PATH_TOKENS = (
    "/swagger",
    "/openapi",
    "/redoc",
    "/api-docs",
    "/docs",
    "/graphql",
)
_INTERESTING_PATH_TOKENS = (
    "/admin",
    "/login",
    "/signin",
    "/dashboard",
    "/portal",
    "/internal",
    "/debug",
    "/metrics",
    "/actuator",
    "/config",
    "/backup",
    "/.well-known",
    "/status",
    "/health",
    "/dev",
    "/staging",
)
_MAX_ROBOTS_RULES = 200
_MAX_SITEMAP_CHILDREN = 20
_MAX_SITEMAP_URLS = 200
_MAX_HTML_LINKS_PER_PAGE = 150
_MAX_HTML_SCRIPTS_PER_PAGE = 50
_MAX_TOTAL_ASSETS = 300
_API_PATH_TOKENS = ("/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/")


@dataclass
class CrawlPolicy:
    """robots.txt allow/disallow policy for respectful public discovery."""

    allow_rules: list[str] = field(default_factory=list)
    disallow_rules: list[str] = field(default_factory=list)
    sitemap_urls: list[str] = field(default_factory=list)

    def is_allowed(self, path: str) -> bool:
        target = path or "/"
        best_allow = max(
            (len(r) for r in self.allow_rules if r and target.startswith(r)),
            default=-1,
        )
        best_disallow = max(
            (len(r) for r in self.disallow_rules if r and target.startswith(r)),
            default=-1,
        )
        if best_disallow == -1:
            return True
        return best_allow >= best_disallow


class _SafeLinkParser(HTMLParser):
    """Static HTML parser extracting bounded public links and script references only."""

    def __init__(
        self,
        *,
        max_links: int = _MAX_HTML_LINKS_PER_PAGE,
        max_scripts: int = _MAX_HTML_SCRIPTS_PER_PAGE,
    ) -> None:
        super().__init__(convert_charrefs=True)
        self._max_links = max_links
        self._max_scripts = max_scripts
        self.links: list[str] = []
        self.scripts: list[str] = []

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        tag_lower = tag.lower()
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}
        if tag_lower in {"a", "link", "area"}:
            href = attr_map.get("href")
            if href and len(self.links) < self._max_links:
                self.links.append(href[:2048])
        elif tag_lower == "script":
            src = attr_map.get("src")
            if src and len(self.scripts) < self._max_scripts:
                self.scripts.append(src[:2048])
        elif tag_lower == "iframe":
            src = attr_map.get("src")
            if src and len(self.links) < self._max_links:
                self.links.append(src[:2048])


def normalize_in_scope_url(
    raw_url: str,
    *,
    base_url: str,
    allowed_hosts: Collection[str],
) -> tuple[str, str, str, list[str]] | None:
    """Resolve and validate an HTTPS URL strictly inside allowed_hosts scope.

    Returns (canonical_url, hostname, path, query_param_names) or None if external/invalid/binary.
    """
    cleaned = raw_url.strip()
    if not cleaned or cleaned.startswith("#"):
        return None
    lowered = cleaned.lower()
    if lowered.startswith(("javascript:", "mailto:", "tel:", "data:")):
        return None

    joined = urljoin(base_url, cleaned)
    try:
        parsed = urlsplit(joined)
    except ValueError:
        return None

    if parsed.scheme.lower() != "https" or not parsed.netloc:
        return None
    if parsed.username or parsed.password:
        return None

    host = normalize_discovered_hostname(parsed.hostname or "")
    if not host or is_restricted_hostname(host) or host not in allowed_hosts:
        return None

    path = parsed.path or "/"
    netloc = host if parsed.port is None else f"{host}:{parsed.port}"
    canonical = urlunsplit(("https", netloc, path, parsed.query, ""))
    if is_download_blocked_url(canonical):
        return None

    query_params: list[str] = []
    if parsed.query:
        for part in parsed.query.split("&"):
            key = part.split("=", 1)[0].strip()
            if key and key not in query_params:
                query_params.append(key[:64])

    return canonical, host, path, query_params[:20]


def parse_robots_txt(
    text: str, *, base_url: str, allowed_hosts: Collection[str]
) -> tuple[CrawlPolicy, list[tuple[str, str]]]:
    """Parse robots.txt directives for User-agent * or DELTA without crawling disallowed URLs."""
    policy = CrawlPolicy()
    disallowed_paths: list[tuple[str, str]] = []
    active_agents: list[str] = []
    seen_directive = False

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = (part.strip() for part in line.split(":", 1))
        key_lower = key.lower()

        if key_lower == "user-agent":
            if seen_directive:
                active_agents = []
                seen_directive = False
            active_agents.append(value.lower())
            continue

        if key_lower == "sitemap":
            norm = normalize_in_scope_url(
                value, base_url=base_url, allowed_hosts=allowed_hosts
            )
            if norm is not None and norm[0] not in policy.sitemap_urls:
                policy.sitemap_urls.append(norm[0])
            continue

        seen_directive = True
        applies = any(agent in {"*", "delta"} for agent in active_agents)
        if not applies or not value:
            continue

        path_val = value if value.startswith("/") else f"/{value}"
        if len(policy.disallow_rules) + len(policy.allow_rules) >= _MAX_ROBOTS_RULES:
            break
        if key_lower == "disallow":
            if value != "/":
                policy.disallow_rules.append(path_val)
                disallowed_paths.append((urljoin(base_url, path_val), path_val))
            else:
                policy.disallow_rules.append("/")
        elif key_lower == "allow":
            policy.allow_rules.append(path_val)

    return policy, disallowed_paths


def parse_sitemap_xml(
    xml_text: str, *, base_url: str, allowed_hosts: Collection[str]
) -> tuple[list[str], list[str]]:
    """Safely parse sitemap XML (<sitemapindex> and <urlset>) blocking XXE and over-size lists."""
    upper = xml_text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ValueError("Rejected XML containing DOCTYPE or ENTITY declarations.")

    root = ET.fromstring(xml_text)
    root_tag = root.tag.rsplit("}", 1)[-1].lower()
    child_sitemaps: list[str] = []
    page_urls: list[str] = []

    for elem in root.iter():
        if (
            len(child_sitemaps) >= _MAX_SITEMAP_CHILDREN
            and len(page_urls) >= _MAX_SITEMAP_URLS
        ):
            break
        tag = elem.tag.rsplit("}", 1)[-1].lower()
        if tag != "loc" or not elem.text:
            continue
        norm = normalize_in_scope_url(
            elem.text, base_url=base_url, allowed_hosts=allowed_hosts
        )
        if norm is None:
            continue
        if root_tag == "sitemapindex" or norm[2].lower().endswith(".xml"):
            if norm[0] not in child_sitemaps and len(child_sitemaps) < _MAX_SITEMAP_CHILDREN:
                child_sitemaps.append(norm[0])
        else:
            if norm[0] not in page_urls and len(page_urls) < _MAX_SITEMAP_URLS:
                page_urls.append(norm[0])
    return child_sitemaps, page_urls


def classify_path_type(path: str) -> str:
    """Classify a public path deterministically without claiming vulnerability."""
    lowered = path.lower()
    if any(token in lowered for token in _API_PATH_TOKENS):
        return "api_endpoint"
    if any(
        token in lowered
        for token in (_DOC_PATH_TOKENS + _INTERESTING_PATH_TOKENS)
    ):
        return "interesting_path"
    return "public_url"


def _is_interesting_or_doc_path(path: str) -> bool:
    lowered = path.lower()
    return any(
        token in lowered
        for token in (_DOC_PATH_TOKENS + _INTERESTING_PATH_TOKENS)
    )


class HiddenUrlCollector:
    """Scope-strict, robots-respecting passive/bounded web asset & JS endpoint collector."""

    def __init__(
        self,
        *,
        timeout: float = 6.0,
        max_pages: int = 12,
        max_depth: int = 2,
        max_js_files: int = 10,
        max_response_bytes: int = 524_288,
        max_concurrency: int = 3,
        crawl_delay_seconds: float = 0.05,
        transport: httpx.AsyncBaseTransport | None = None,
        hostname_validator: HostnameValidator | None = None,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._timeout = timeout
        self._max_pages = max_pages
        self._max_depth = max_depth
        self._max_js_files = max_js_files
        self._max_response_bytes = max_response_bytes
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._crawl_delay = crawl_delay_seconds
        self._transport = transport
        self._hostname_validator = (
            hostname_validator
            if hostname_validator is not None
            else (resolve_host_ips_safely if transport is None else None)
        )
        self._wall_clock = wall_clock

    async def collect(
        self,
        root_domain: str,
        *,
        authorized_subdomains: Collection[str] = (),
        ip_by_host: dict[str, str] | None = None,
    ) -> tuple[list[DiscoveredAsset], list[DiscoveryProviderStatus], dict[str, int]]:
        now = self._wall_clock()
        allowed_hosts = {root_domain}
        for sub in authorized_subdomains:
            norm = normalize_discovered_hostname(sub)
            if norm:
                allowed_hosts.add(norm)

        base_url = f"https://{root_domain}"
        host_ips = ip_by_host or {}
        assets: dict[tuple[str, str], DiscoveredAsset] = {}
        js_urls: list[str] = []
        stats = {"external_links_ignored": 0, "blocked_downloads_skipped": 0}

        def _record(asset: DiscoveredAsset) -> None:
            key = (asset.asset_type, asset.value)
            existing = assets.get(key)
            if existing is None:
                if len(assets) >= _MAX_TOTAL_ASSETS:
                    return
                assets[key] = asset
            elif asset.http_status is not None and existing.http_status is None:
                assets[key] = existing.model_copy(
                    update={"http_status": asset.http_status}
                )

        # 1. robots.txt
        robots_res = await safe_http_get_text(
            f"{base_url}/robots.txt",
            timeout=self._timeout,
            transport=self._transport,
            hostname_validator=self._hostname_validator,
            max_bytes=self._max_response_bytes,
            semaphore=self._semaphore,
            block_binary_downloads=True,
            max_retries=1,
        )
        policy = CrawlPolicy()
        if robots_res.ok and isinstance(robots_res.text, str):
            policy, disallowed = parse_robots_txt(
                robots_res.text, base_url=base_url, allowed_hosts=allowed_hosts
            )
            robots_status = DiscoveryProviderStatus(
                provider_name="RobotsTxt",
                status="SUCCESS",
                item_count=len(disallowed) + len(policy.sitemap_urls),
            )
            for full_url, raw_path in disallowed:
                _record(
                    DiscoveredAsset(
                        asset_type="interesting_path",
                        value=full_url,
                        hostname=root_domain,
                        related_ip=host_ips.get(root_domain),
                        discovery_source="robots.txt",
                        discovered_at=now,
                        confidence="MEDIUM",
                        evidence=f"robots.txt Disallow directive for {raw_path} (not crawled)",
                    )
                )
        else:
            robots_status = DiscoveryProviderStatus(
                provider_name="RobotsTxt",
                status="NOT_FOUND"
                if robots_res.status_code == 404
                else "BLOCKED_SSRF"
                if robots_res.blocked_ssrf
                else "TIMEOUT"
                if robots_res.timed_out
                else "UNAVAILABLE",
                error_message=robots_res.error_message,
            )

        # 2. sitemap.xml & Sitemap directives
        sitemap_queue: deque[tuple[str, int]] = deque()
        seen_sitemaps: set[str] = set()
        for sm_url in policy.sitemap_urls or [f"{base_url}/sitemap.xml"]:
            sitemap_queue.append((sm_url, 0))

        sitemap_urls_found: list[str] = []
        sitemap_ok = False
        sitemap_error: str | None = None
        while sitemap_queue and len(seen_sitemaps) < 5:
            sm_url, sm_depth = sitemap_queue.popleft()
            if sm_url in seen_sitemaps or sm_depth > 2:
                continue
            seen_sitemaps.add(sm_url)
            sm_res = await safe_http_get_text(
                sm_url,
                timeout=self._timeout,
                transport=self._transport,
                hostname_validator=self._hostname_validator,
                max_bytes=self._max_response_bytes,
                semaphore=self._semaphore,
                block_binary_downloads=True,
                max_retries=1,
            )
            if not sm_res.ok or not isinstance(sm_res.text, str):
                if sitemap_error is None:
                    sitemap_error = sm_res.error_message
                continue
            try:
                children, pages = parse_sitemap_xml(
                    sm_res.text, base_url=sm_url, allowed_hosts=allowed_hosts
                )
            except (ET.ParseError, ValueError) as exc:
                sitemap_error = f"Invalid sitemap XML ({type(exc).__name__})."
                continue
            sitemap_ok = True
            for child in children:
                if child not in seen_sitemaps:
                    sitemap_queue.append((child, sm_depth + 1))
            for page_url in pages:
                parsed = urlsplit(page_url)
                host = parsed.hostname or root_domain
                _record(
                    DiscoveredAsset(
                        asset_type="sitemap_entry",
                        value=page_url,
                        hostname=host,
                        related_ip=host_ips.get(host),
                        discovery_source="sitemap.xml",
                        discovered_at=now,
                        confidence="HIGH",
                        evidence=f"Listed in {sm_url}",
                    )
                )
                if page_url not in sitemap_urls_found:
                    sitemap_urls_found.append(page_url)
                if _is_interesting_or_doc_path(parsed.path):
                    _record(
                        DiscoveredAsset(
                            asset_type="interesting_path",
                            value=page_url,
                            hostname=host,
                            related_ip=host_ips.get(host),
                            discovery_source="sitemap.xml",
                            discovered_at=now,
                            confidence="MEDIUM",
                            evidence=f"Documentation or notable path referenced in {sm_url}",
                        )
                    )

        sitemap_status = DiscoveryProviderStatus(
            provider_name="SitemapXml",
            status="SUCCESS" if sitemap_ok else "UNAVAILABLE",
            item_count=len(sitemap_urls_found),
            error_message=None if sitemap_ok else sitemap_error,
        )

        # 3. Bounded public HTML crawl (respecting robots.txt, depth, page cap, rate delay)
        crawl_queue: deque[tuple[str, int, str]] = deque()
        for host in sorted(allowed_hosts):
            crawl_queue.append((f"https://{host}/", 0, "seed"))
        for sm_page in sitemap_urls_found[: self._max_pages]:
            crawl_queue.append((sm_page, 1, "sitemap.xml"))

        visited_pages: set[str] = set()
        pages_ok = 0
        pages_attempted = 0
        last_crawl_error: str | None = None

        while crawl_queue and pages_attempted < self._max_pages:
            page_url, depth, seed_source = crawl_queue.popleft()
            if page_url in visited_pages or depth > self._max_depth:
                continue
            parsed = urlsplit(page_url)
            host = parsed.hostname or root_domain
            if host not in allowed_hosts:
                stats["external_links_ignored"] += 1
                continue
            if not policy.is_allowed(parsed.path or "/"):
                continue
            if is_download_blocked_url(page_url):
                stats["blocked_downloads_skipped"] += 1
                continue

            visited_pages.add(page_url)
            if pages_attempted > 0 and self._crawl_delay > 0:
                await asyncio.sleep(self._crawl_delay)
            pages_attempted += 1

            page_res = await safe_http_get_text(
                page_url,
                timeout=self._timeout,
                transport=self._transport,
                hostname_validator=self._hostname_validator,
                max_bytes=self._max_response_bytes,
                semaphore=self._semaphore,
                block_binary_downloads=True,
                max_retries=1,
            )
            if not page_res.ok:
                last_crawl_error = page_res.error_message
                if page_res.blocked_download:
                    stats["blocked_downloads_skipped"] += 1
                elif page_res.status_code in {401, 403}:
                    # Record non-200 protected status without retrying or bypassing auth
                    _record(
                        DiscoveredAsset(
                            asset_type=classify_path_type(parsed.path),
                            value=page_url,
                            hostname=host,
                            related_ip=host_ips.get(host),
                            discovery_source="html_crawl",
                            discovered_at=now,
                            confidence="HIGH",
                            http_status=page_res.status_code,
                            evidence=f"Public GET returned HTTP {page_res.status_code} (not bypassed)",
                        )
                    )
                continue

            pages_ok += 1
            asset_kind = classify_path_type(parsed.path)
            _record(
                DiscoveredAsset(
                    asset_type=asset_kind,
                    value=page_url,
                    hostname=host,
                    related_ip=host_ips.get(host),
                    discovery_source=seed_source,
                    discovered_at=now,
                    confidence="HIGH",
                    http_status=page_res.status_code,
                    evidence=f"Public GET HTTP {page_res.status_code}",
                )
            )
            if _is_interesting_or_doc_path(parsed.path) and asset_kind != "interesting_path":
                _record(
                    DiscoveredAsset(
                        asset_type="interesting_path",
                        value=page_url,
                        hostname=host,
                        related_ip=host_ips.get(host),
                        discovery_source=seed_source,
                        discovered_at=now,
                        confidence="HIGH",
                        http_status=page_res.status_code,
                        evidence=f"Public documentation or notable path (HTTP {page_res.status_code})",
                    )
                )

            if not isinstance(page_res.text, str):
                continue

            parser = _SafeLinkParser()
            parser.feed(page_res.text[: self._max_response_bytes])

            for raw_link in parser.links:
                if raw_link.startswith(("http://", "https://")):
                    link_host = normalize_discovered_hostname(
                        urlsplit(raw_link).hostname or ""
                    )
                    if link_host and link_host not in allowed_hosts:
                        stats["external_links_ignored"] += 1
                        continue
                norm = normalize_in_scope_url(
                    raw_link, base_url=page_url, allowed_hosts=allowed_hosts
                )
                if norm is None:
                    continue
                target_url, link_host, link_path, q_params = norm
                link_type = classify_path_type(link_path)
                _record(
                    DiscoveredAsset(
                        asset_type=link_type,
                        value=target_url,
                        hostname=link_host,
                        related_ip=host_ips.get(link_host),
                        discovery_source="html_link",
                        discovered_at=now,
                        confidence="MEDIUM",
                        query_params=q_params,
                        evidence=f"Linked from {page_url}",
                    )
                )
                if _is_interesting_or_doc_path(link_path) and link_type != "interesting_path":
                    _record(
                        DiscoveredAsset(
                            asset_type="interesting_path",
                            value=target_url,
                            hostname=link_host,
                            related_ip=host_ips.get(link_host),
                            discovery_source="html_link",
                            discovered_at=now,
                            confidence="MEDIUM",
                            query_params=q_params,
                            evidence=f"Notable/doc path linked from {page_url}",
                        )
                    )
                if target_url not in visited_pages and depth + 1 <= self._max_depth:
                    crawl_queue.append((target_url, depth + 1, "html_link"))

            for raw_script in parser.scripts:
                norm_js = normalize_in_scope_url(
                    raw_script, base_url=page_url, allowed_hosts=allowed_hosts
                )
                if norm_js is None:
                    stats["external_links_ignored"] += 1
                    continue
                js_url = norm_js[0]
                if js_url not in js_urls and len(js_urls) < self._max_js_files:
                    js_urls.append(js_url)

        crawl_status = DiscoveryProviderStatus(
            provider_name="HtmlCrawl",
            status=(
                "DISABLED"
                if self._max_pages == 0
                else "SUCCESS"
                if pages_ok > 0
                else "UNAVAILABLE"
            ),
            item_count=pages_ok,
            error_message=None if pages_ok > 0 else last_crawl_error,
        )

        # 4. Static JavaScript text extraction (NEVER executes JS)
        js_ok = 0
        js_error: str | None = None
        for js_url in js_urls[: self._max_js_files]:
            parsed_js = urlsplit(js_url)
            js_host = parsed_js.hostname or root_domain
            if not policy.is_allowed(parsed_js.path or "/"):
                continue
            if self._crawl_delay > 0:
                await asyncio.sleep(self._crawl_delay)
            js_res = await safe_http_get_text(
                js_url,
                timeout=self._timeout,
                transport=self._transport,
                hostname_validator=self._hostname_validator,
                max_bytes=self._max_response_bytes,
                semaphore=self._semaphore,
                block_binary_downloads=True,
                max_retries=1,
            )
            if not js_res.ok or not isinstance(js_res.text, str):
                js_error = js_res.error_message
                continue
            js_ok += 1
            api_found, ep_found = extract_js_endpoints(
                js_res.text,
                js_url=js_url,
                js_hostname=js_host,
                root_domain=root_domain,
                discovered_at=now,
                max_text_chars=self._max_response_bytes,
            )
            for item in api_found + ep_found:
                item_ip = host_ips.get(item.hostname or "")
                _record(
                    item.model_copy(update={"related_ip": item_ip})
                    if item_ip
                    else item
                )

        js_status = DiscoveryProviderStatus(
            provider_name="JsEndpointExtractor",
            status=(
                "DISABLED"
                if self._max_js_files == 0
                else "SUCCESS"
                if js_ok > 0 or not js_urls
                else "UNAVAILABLE"
            ),
            item_count=js_ok,
            error_message=None if js_ok > 0 or not js_urls else js_error,
        )

        return (
            list(assets.values()),
            [robots_status, sitemap_status, crawl_status, js_status],
            stats,
        )


def filter_discovered_by_type(
    assets: list[DiscoveredAsset],
) -> tuple[
    list[DiscoveredAsset],
    list[DiscoveredAsset],
    list[DiscoveredAsset],
    list[DiscoveredAsset],
    list[DiscoveredAsset],
]:
    public_urls: list[DiscoveredAsset] = []
    api_endpoints: list[DiscoveredAsset] = []
    js_endpoints: list[DiscoveredAsset] = []
    sitemap_entries: list[DiscoveredAsset] = []
    interesting_paths: list[DiscoveredAsset] = []

    for item in assets:
        if item.asset_type == "public_url":
            public_urls.append(item)
        elif item.asset_type == "api_endpoint":
            api_endpoints.append(item)
        elif item.asset_type == "javascript_endpoint":
            js_endpoints.append(item)
        elif item.asset_type == "sitemap_entry":
            sitemap_entries.append(item)
        elif item.asset_type == "interesting_path":
            interesting_paths.append(item)
    return (
        public_urls,
        api_endpoints,
        js_endpoints,
        sitemap_entries,
        interesting_paths,
    )


def build_asset_type_hint(path: str) -> DiscoveryConfidence:
    _ = path
    return "MEDIUM"
