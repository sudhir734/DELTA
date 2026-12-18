import re
from collections.abc import Mapping

from core.discovery.models import DiscoveryReport
from core.domain_intel.models import DomainIntelReport
from core.vulnerabilities.models import (
    AffectedRange,
    AssetImportance,
    CveRecord,
    MatchConfidence,
    SoftwareObservation,
)

# Passive HTTP header / fingerprint patterns (never probes or exploits).
_SERVER_VERSION_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9._-]{1,40})/(\d+(?:\.\d+){1,3}(?:[a-z0-9._-]*)?)\b"
)
_BARE_PRODUCT_VERSION_RE = re.compile(
    r"\b(apache|nginx|caddy|iis|envoy|haproxy|openresty|lighttpd|express|php|python|openssl|wordpress|drupal|joomla|pan-os|fortios|tomcat|jetty)\b(?:\s+(\d+(?:\.\d+){1,3}))?",
    re.IGNORECASE,
)
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_EPOCH_PREFIX_RE = re.compile(r"^\d+:")
_DISTRO_SUFFIX_RE = re.compile(
    r"(?:ubuntu|deb\d+|el\d+|fc\d+|amzn\d*|alpine|\+dfsg|\+ds|\+git|[~])",
    re.IGNORECASE,
)
_PRERELEASE_TAGS: dict[str, int] = {
    "dev": 1,
    "snapshot": 1,
    "alpha": 2,
    "a": 2,
    "beta": 3,
    "b": 3,
    "pre": 4,
    "preview": 4,
    "rc": 5,
    "cr": 5,
}
_POST_TAGS: dict[str, int] = {
    "post": 1,
    "pl": 1,
    "p": 1,
    "sp": 2,
}
# Numeric or alphanumeric segments such as 1, 25, 2, rc1, 1w, p1
_VERSION_PART_RE = re.compile(r"(\d+|[a-z]+)", re.IGNORECASE)

_PRODUCT_ALIASES: dict[str, tuple[str, str]] = {
    "nginx": ("nginx", "nginx"),
    "apache": ("apache", "http_server"),
    "httpd": ("apache", "http_server"),
    "http_server": ("apache", "http_server"),
    "openssl": ("openssl", "openssl"),
    "openssh": ("openbsd", "openssh"),
    "php": ("php", "php"),
    "express": ("expressjs", "express"),
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "pan-os": ("paloaltonetworks", "pan-os"),
    "pan_os": ("paloaltonetworks", "pan-os"),
    "tomcat": ("apache", "tomcat"),
    "cloudflare": ("cloudflare", "cloudflare"),
}


def normalize_product_name(
    raw_product: str, raw_vendor: str | None = None
) -> tuple[str | None, str]:
    cleaned_prod = "_".join(
        tok for tok in _TOKEN_SPLIT_RE.split(raw_product.lower()) if tok
    )
    cleaned_vendor = (
        "_".join(
            tok for tok in _TOKEN_SPLIT_RE.split(raw_vendor.lower()) if tok
        )
        if raw_vendor
        else None
    )
    alias = _PRODUCT_ALIASES.get(cleaned_prod) or _PRODUCT_ALIASES.get(
        raw_product.strip().lower()
    )
    if alias:
        return (cleaned_vendor or alias[0]), alias[1]
    return cleaned_vendor, cleaned_prod


def _has_uncertain_packaging_markers(raw: str) -> bool:
    stripped = raw.strip()
    return bool(_EPOCH_PREFIX_RE.match(stripped) or _DISTRO_SUFFIX_RE.search(stripped))


def parse_version_tuple(
    version_str: str,
) -> tuple[tuple[int, int, str | int], ...] | None:
    """Parse a software version into comparable ordered tuples.

    Ordering rank per segment:
      0 = pre-release tag (alpha < beta < pre < rc)
      1 = numeric segment
      2 = post-release / letter patch suffix (e.g., 1.1.1a < 1.1.1w or 8.9p1 > 8.9)
    """
    if not isinstance(version_str, str):
        return None
    cleaned = version_str.strip().lstrip("vV")
    if not cleaned or not any(ch.isdigit() for ch in cleaned):
        return None
    matches = list(_VERSION_PART_RE.finditer(cleaned))
    if not matches:
        return None
    out: list[tuple[int, int, str | int]] = []
    for idx, match in enumerate(matches[:16]):
        tok = match.group(1)
        if tok.isdigit():
            out.append((1, int(tok), ""))
            continue
        low = tok.lower()
        if low in _PRERELEASE_TAGS:
            if low in {"a", "b"} and idx > 0 and matches[idx - 1].group(1).isdigit():
                sep_before = match.start() > 0 and cleaned[match.start() - 1] in {
                    "-",
                    "_",
                    ".",
                }
                if sep_before:
                    out.append((0, _PRERELEASE_TAGS[low], low))
                else:
                    out.append((2, 0, low))
            else:
                out.append((0, _PRERELEASE_TAGS[low], low))
        elif low in _POST_TAGS:
            out.append((2, _POST_TAGS[low], low))
        elif len(low) == 1 and low.isalpha():
            # Upstream letter patch suffixes (e.g., OpenSSL 1.1.1w) follow release
            out.append((2, 0, low))
        else:
            # Arbitrary unknown alphanumeric tag -> cannot safely guess ordering
            return None
    return tuple(out)


def compare_versions(a: str, b: str) -> int | None:
    """Return -1 if a < b, 0 if a == b, 1 if a > b, or None if uncomparable."""
    if not isinstance(a, str) or not isinstance(b, str):
        return None
    if a.strip().lower() == b.strip().lower():
        return 0
    # Distro backports/epochs (e.g. 2:1.25.2-1ubuntu1, +deb12u1, .el9) cannot be proven
    # patched or vulnerable reliably against upstream CPE version ranges.
    if _has_uncertain_packaging_markers(a) or _has_uncertain_packaging_markers(b):
        return None

    va = parse_version_tuple(a)
    vb = parse_version_tuple(b)
    if va is None or vb is None:
        return None

    # Avoid comparing incompatible magnitude schemes (e.g. CalVer 20240115 vs SemVer 2.4.0)
    a_lead = va[0][1] if va[0][0] == 1 else 0
    b_lead = vb[0][1] if vb[0][0] == 1 else 0
    if (a_lead >= 10_000_000 and b_lead < 1000) or (
        b_lead >= 10_000_000 and a_lead < 1000
    ):
        return None

    max_len = max(len(va), len(vb))
    # Pad missing trailing numeric parts with 0; compare pre/post segments accurately:
    # (1, 0, "") > (0, ...) [1.0.0 > 1.0.0-rc1] and (1, 0, "") < (2, ...) [1.1.1 < 1.1.1w]
    padded_a = va + ((1, 0, ""),) * (max_len - len(va))
    padded_b = vb + ((1, 0, ""),) * (max_len - len(vb))
    if padded_a < padded_b:
        return -1
    if padded_a > padded_b:
        return 1
    return 0


def version_matches_range(version: str, aff: AffectedRange) -> bool | None:
    """Return True if version is inside affected range, False if outside, None if indeterminate."""
    if parse_version_tuple(version) is None:
        return None

    has_bounds = any(
        (
            aff.exact_version,
            aff.version_start_including,
            aff.version_start_excluding,
            aff.version_end_including,
            aff.version_end_excluding,
        )
    )
    if not has_bounds:
        return None

    if aff.exact_version:
        cmp = compare_versions(version, aff.exact_version)
        if cmp is None:
            return None
        return cmp == 0

    if aff.version_start_including:
        cmp = compare_versions(version, aff.version_start_including)
        if cmp is None:
            return None
        if cmp < 0:
            return False

    if aff.version_start_excluding:
        cmp = compare_versions(version, aff.version_start_excluding)
        if cmp is None:
            return None
        if cmp <= 0:
            return False

    if aff.version_end_including:
        cmp = compare_versions(version, aff.version_end_including)
        if cmp is None:
            return None
        if cmp > 0:
            return False

    if aff.version_end_excluding:
        cmp = compare_versions(version, aff.version_end_excluding)
        if cmp is None:
            return None
        if cmp >= 0:
            return False

    return True


def evaluate_cve_match(
    software: SoftwareObservation, cve: CveRecord
) -> tuple[MatchConfidence, str] | None:
    """Correlate a SoftwareObservation against a CveRecord safely.

    Returns None when the product does not match (preventing substring false positives),
    or returns (MatchConfidence, reason). Never classifies product-only matches without
    version evidence as confirmed_version_match.
    """
    _sw_vendor, sw_product = normalize_product_name(
        software.product, software.vendor
    )
    if not sw_product:
        return None

    matching_ranges: list[AffectedRange] = []
    explicit_vendor = normalize_product_name(software.product, software.vendor)[0] if software.vendor else None

    def _vendors_match(left: str | None, right: str | None) -> bool:
        if not left or not right:
            return True
        if left == right:
            return True
        return {left, right} <= {"f5", "nginx"}

    for rng in cve.affected_ranges:
        if not rng.product:
            continue
        rng_vendor, rng_product = normalize_product_name(
            rng.product, rng.vendor
        )
        if rng_product != sw_product:
            continue
        if explicit_vendor and rng_vendor and not _vendors_match(explicit_vendor, rng_vendor):
            continue
        matching_ranges.append(rng)

    # Check top-level normalized affected product/vendor lists if no ranges populated
    vendor_list_ok = True
    if explicit_vendor and cve.affected_vendors:
        norm_vendors = [
            normalize_product_name(software.product, v)[0]
            for v in cve.affected_vendors
            if v
        ]
        vendor_list_ok = any(_vendors_match(explicit_vendor, v) for v in norm_vendors)

    list_product_match = vendor_list_ok and any(
        normalize_product_name(prod)[1] == sw_product
        for prod in cve.affected_products
    )
    if not matching_ranges and not list_product_match:
        # Never match a CVE merely because its prose description mentions a technology name
        return None

    is_weak_tech_hint = software.evidence_source.startswith(
        ("m8_hint", "m9_path", "passive_tech")
    )

    if software.version and matching_ranges:
        excluded_all = True
        any_indeterminate = False
        for rng in matching_ranges:
            verdict = version_matches_range(software.version, rng)
            if verdict is True:
                return (
                    "confirmed_version_match",
                    f"Observed {software.product} {software.version} falls within affected version bounds.",
                )
            if verdict is None:
                any_indeterminate = True
                excluded_all = False
            elif verdict is False:
                # Explicitly outside this range
                pass
        if any_indeterminate:
            return (
                "probable_product_match",
                f"Matched product '{software.product}' ({software.version}), but affected version bounds are indeterminate.",
            )
        if excluded_all:
            return None

    # No explicit version or no range bounds on matching product: NEVER confirmed!
    if is_weak_tech_hint:
        return (
            "possible_technology_match",
            f"Technology indicator '{software.product}' observed passively without version evidence.",
        )

    return (
        "probable_product_match",
        f"Product '{software.product}' matches CVE affected product without verified affected version evidence.",
    )


def extract_software_from_headers(
    headers: Mapping[str, str],
    *,
    asset_identifier: str,
    asset_importance: AssetImportance = "medium",
) -> list[SoftwareObservation]:
    """Passively parse Server / X-Powered-By / X-Generator HTTP headers."""
    observations: dict[tuple[str, str | None], SoftwareObservation] = {}
    for header_name in ("server", "x-powered-by", "x-generator", "via"):
        raw_val = next(
            (v for k, v in headers.items() if k.lower() == header_name), None
        )
        if not raw_val:
            continue
        for match in _SERVER_VERSION_RE.finditer(raw_val):
            prod = match.group(1).lower()
            ver = match.group(2)
            _vendor, norm_prod = normalize_product_name(prod)
            observations[(norm_prod, ver)] = SoftwareObservation(
                asset_identifier=asset_identifier,
                vendor=None,
                product=norm_prod,
                version=ver,
                evidence_source="http_header",
                evidence_detail=f"{header_name}: {raw_val[:120]}",
                asset_importance=asset_importance,
            )
        for match in _BARE_PRODUCT_VERSION_RE.finditer(raw_val):
            prod = match.group(1).lower()
            ver = match.group(2)
            _vendor, norm_prod = normalize_product_name(prod)
            if (norm_prod, ver) not in observations and not any(
                k[0] == norm_prod and k[1] is not None for k in observations
            ):
                observations[(norm_prod, ver)] = SoftwareObservation(
                    asset_identifier=asset_identifier,
                    vendor=None,
                    product=norm_prod,
                    version=ver,
                    evidence_source="http_header",
                    evidence_detail=f"{header_name}: {raw_val[:120]}",
                    asset_importance=asset_importance,
                )
    return list(observations.values())


def extract_software_from_m8_m9(
    *,
    target: str,
    intel_report: DomainIntelReport | None = None,
    discovery_report: DiscoveryReport | None = None,
    asset_importance: AssetImportance = "medium",
) -> list[SoftwareObservation]:
    """Derive passive technology/service observations from M8 and M9 stored reports."""
    found: dict[tuple[str, str, str | None], SoftwareObservation] = {}

    def _add(obs: SoftwareObservation) -> None:
        key = (obs.asset_identifier, obs.product, obs.version)
        found.setdefault(key, obs)

    if intel_report is not None:
        for ip_item in intel_report.ip_intelligence:
            org = (ip_item.as_org or ip_item.isp_org or "").lower()
            if "cloudflare" in org:
                _add(
                    SoftwareObservation(
                        asset_identifier=target,
                        vendor="cloudflare",
                        product="cloudflare",
                        version=None,
                        evidence_source="m8_hint_asn",
                        evidence_detail=f"ASN org: {ip_item.as_org or ip_item.isp_org}",
                        asset_importance=asset_importance,
                    )
                )

    if discovery_report is not None:
        all_assets = (
            discovery_report.interesting_paths
            + discovery_report.api_endpoints
            + discovery_report.public_urls
        )
        for asset in all_assets:
            lowered = asset.value.lower()
            if "/wp-" in lowered or "wordpress" in lowered:
                _add(
                    SoftwareObservation(
                        asset_identifier=asset.hostname or target,
                        vendor="wordpress",
                        product="wordpress",
                        version=None,
                        evidence_source="m9_path_hint",
                        evidence_detail=f"Discovered path: {asset.value}",
                        asset_importance=asset_importance,
                    )
                )
            elif any(tok in lowered for tok in ("/swagger", "/openapi")):
                _add(
                    SoftwareObservation(
                        asset_identifier=asset.hostname or target,
                        vendor=None,
                        product="swagger-ui",
                        version=None,
                        evidence_source="m9_path_hint",
                        evidence_detail=f"Discovered API documentation path: {asset.value}",
                        asset_importance=asset_importance,
                    )
                )
            elif "/graphql" in lowered:
                _add(
                    SoftwareObservation(
                        asset_identifier=asset.hostname or target,
                        vendor=None,
                        product="graphql",
                        version=None,
                        evidence_source="m9_path_hint",
                        evidence_detail=f"Discovered GraphQL reference: {asset.value}",
                        asset_importance=asset_importance,
                    )
                )

    return list(found.values())
