import re
from datetime import datetime
from urllib.parse import urljoin, urlsplit

from core.discovery.models import DiscoveredAsset
from core.discovery.subdomain_collector import (
    is_subdomain_of,
    normalize_discovered_hostname,
)

# Static pattern extraction ONLY - downloaded JS text is never evaluated or executed.
_API_PATH_RE = re.compile(
    r"""(?:"|'|`)((?:/(?:api|v[1-9]\d*|graphql|rest|oauth|auth)(?:/[A-Za-z0-9._~!$&'()*+,;=:@%-]+)*)/?)(?:\?([A-Za-z0-9._~=&%-]*))?(?:"|'|`)""",
    re.IGNORECASE,
)
_QUOTED_ROUTE_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|delete|patch)|open)\(\s*(?:"|'|`)(/[A-Za-z0-9._~/?=&%-]{2,180})(?:"|'|`)""",
    re.IGNORECASE,
)
_WS_URL_RE = re.compile(
    r"""(wss?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]*)?)""",
    re.IGNORECASE,
)
_ABS_URL_RE = re.compile(
    r"""(https?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]*)?)""",
    re.IGNORECASE,
)
_ENV_KEY_RE = re.compile(
    r"""\b((?:REACT_APP_|VITE_|NEXT_PUBLIC_|PUBLIC_)?(?:API|GRAPHQL|WS|AUTH|OAUTH|BASE|SERVICE)_(?:URL|ENDPOINT|HOST|PATH|URI))\b"""
)

_MAX_EXTRACT_PER_JS = 80


def extract_js_endpoints(
    js_text: str,
    *,
    js_url: str,
    js_hostname: str,
    root_domain: str,
    discovered_at: datetime,
    max_text_chars: int = 524_288,
) -> tuple[list[DiscoveredAsset], list[DiscoveredAsset]]:
    """Extract API routes, WebSocket/absolute URLs, and config endpoint keys from JS text."""
    text = js_text[:max_text_chars]
    api_assets: dict[str, DiscoveredAsset] = {}
    js_assets: dict[str, DiscoveredAsset] = {}

    def _add_api(value: str, params: list[str], evidence: str) -> None:
        if len(api_assets) >= _MAX_EXTRACT_PER_JS or value in api_assets:
            return
        api_assets[value] = DiscoveredAsset(
            asset_type="api_endpoint",
            value=value[:2048],
            hostname=js_hostname,
            discovery_source="js_static_analysis",
            discovered_at=discovered_at,
            confidence="MEDIUM",
            evidence=evidence,
            query_params=params,
        )

    def _add_js(value: str, evidence: str, hostname: str | None = None) -> None:
        if len(js_assets) >= _MAX_EXTRACT_PER_JS or value in js_assets:
            return
        js_assets[value] = DiscoveredAsset(
            asset_type="javascript_endpoint",
            value=value[:2048],
            hostname=hostname or js_hostname,
            discovery_source="js_static_analysis",
            discovered_at=discovered_at,
            confidence="LOW",
            evidence=evidence,
        )

    for match in _API_PATH_RE.finditer(text):
        if len(api_assets) >= _MAX_EXTRACT_PER_JS:
            break
        path = match.group(1)
        raw_query = match.group(2) or ""
        params = _param_names(raw_query)
        resolved = urljoin(js_url, path)
        _add_api(resolved, params, f"API route literal in {js_url}")

    for match in _QUOTED_ROUTE_RE.finditer(text):
        if (
            len(api_assets) >= _MAX_EXTRACT_PER_JS
            and len(js_assets) >= _MAX_EXTRACT_PER_JS
        ):
            break
        path = match.group(1)
        parsed = urlsplit(path)
        resolved = urljoin(js_url, parsed.path)
        params = _param_names(parsed.query)
        if _looks_like_api_path(parsed.path):
            _add_api(resolved, params, f"HTTP client route call in {js_url}")
        else:
            _add_js(resolved, f"JS HTTP client path in {js_url}")

    for match in _WS_URL_RE.finditer(text):
        if len(js_assets) >= _MAX_EXTRACT_PER_JS:
            break
        ws_url = match.group(1).rstrip(".,);'\"")
        parsed = urlsplit(ws_url)
        host = normalize_discovered_hostname(parsed.hostname or "")
        in_scope = host is not None and is_subdomain_of(host, root_domain)
        tag = "In-scope WebSocket endpoint" if in_scope else "External WebSocket reference (not crawled)"
        _add_js(ws_url, f"{tag} in {js_url}", hostname=host or parsed.hostname)

    for match in _ABS_URL_RE.finditer(text):
        if (
            len(api_assets) >= _MAX_EXTRACT_PER_JS
            and len(js_assets) >= _MAX_EXTRACT_PER_JS
        ):
            break
        abs_url = match.group(1).rstrip(".,);'\"")
        parsed = urlsplit(abs_url)
        host = normalize_discovered_hostname(parsed.hostname or "")
        if host and is_subdomain_of(host, root_domain):
            if _looks_like_api_path(parsed.path):
                _add_api(
                    f"{parsed.scheme.lower()}://{host}{parsed.path or '/'}",
                    _param_names(parsed.query),
                    f"In-scope API URL in {js_url}",
                )
            else:
                _add_js(
                    f"{parsed.scheme.lower()}://{host}{parsed.path or '/'}",
                    f"In-scope URL reference in {js_url}",
                    hostname=host,
                )

    for match in _ENV_KEY_RE.finditer(text):
        if len(js_assets) >= _MAX_EXTRACT_PER_JS:
            break
        env_key = match.group(1)
        _add_js(
            f"config:{env_key}",
            f"Configuration endpoint key referenced in {js_url} (unverified)",
        )

    return list(api_assets.values()), list(js_assets.values())


def _param_names(query: str) -> list[str]:
    if not query:
        return []
    names: list[str] = []
    for part in query.split("&"):
        key = part.split("=", 1)[0].strip()
        if key and key not in names:
            names.append(key[:64])
    return names[:20]


def _looks_like_api_path(path: str) -> bool:
    lowered = path.lower()
    return any(
        token in lowered
        for token in ("/api", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/", "/oauth")
    )
