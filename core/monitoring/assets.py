from __future__ import annotations

import ipaddress
import re

from backend.security import is_restricted_hostname_value, is_restricted_ip_address
from core.monitoring.models import AssetType
from core.unified_intel.entities import (
    infer_target_entity_type,
    normalize_entity_value,
    normalize_hostname,
    sanitize_text_for_secrets,
)

_ORG_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .,_&()'/-]{1,199}$")


def normalize_monitored_asset_target(
    raw_target: str,
    *,
    explicit_type: AssetType | None = None,
) -> tuple[AssetType, str, str]:
    """Validate, SSRF-check, and canonically normalize an asset target for M14 monitoring."""
    cleaned = sanitize_text_for_secrets(raw_target).strip()
    if not cleaned:
        raise ValueError("Asset target cannot be empty.")

    if ":" in cleaned and "://" not in cleaned:
        pfx, rest = cleaned.split(":", 1)
        eco_alias = {
            "pypi": "python",
            "cargo": "rust",
            "crates": "rust",
            "composer": "php",
            "nuget": "dotnet",
            "maven": "java",
        }.get(pfx.lower())
        if eco_alias and rest.strip():
            cleaned = f"{eco_alias}:{rest.strip()}"

    if explicit_type is None:
        try:
            inferred, _ = infer_target_entity_type(cleaned)
        except ValueError:
            inferred = ""
        if inferred in {"domain", "subdomain", "ipv4", "ipv6", "asn", "url", "repository", "software_package"}:
            target_type: AssetType = inferred  # type: ignore[assignment]
        elif _ORG_NAME_RE.fullmatch(cleaned) and not re.search(r"[:/@]", cleaned):
            target_type = "organization"
        else:
            raise ValueError(
                "Unsupported or malformed asset target. Supply a public domain, subdomain, IPv4/IPv6, URL, ASN, owner/repo, ecosystem:package, or organization name."
            )
    else:
        target_type = explicit_type

    if target_type in {"domain", "subdomain"}:
        host = normalize_hostname(cleaned)
        if is_restricted_hostname_value(host):
            raise ValueError("Private, loopback, or restricted internal hostnames cannot be monitored.")
        return target_type, host, host

    if target_type in {"ipv4", "ipv6"}:
        ip_obj = ipaddress.ip_address(cleaned)
        if is_restricted_ip_address(ip_obj):
            raise ValueError("Private, loopback, link-local, or restricted IP addresses cannot be monitored.")
        canon_ip = ip_obj.compressed
        actual_type: AssetType = "ipv4" if ip_obj.version == 4 else "ipv6"
        return actual_type, canon_ip, canon_ip

    if target_type == "url":
        _, norm_url, disp_url = normalize_entity_value("url", cleaned)
        host_part = norm_url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].strip("[]")
        if is_restricted_hostname_value(host_part):
            raise ValueError("URLs targeting private or restricted hosts cannot be monitored.")
        return "url", norm_url, disp_url

    if target_type == "asn":
        _, norm_asn, disp_asn = normalize_entity_value("asn", cleaned)
        return "asn", norm_asn, disp_asn

    if target_type == "repository":
        _, norm_repo, disp_repo = normalize_entity_value("repository", cleaned)
        return "repository", norm_repo, disp_repo

    if target_type == "software_package":
        _, norm_pkg, disp_pkg = normalize_entity_value("software_package", cleaned)
        return "software_package", norm_pkg, disp_pkg

    if target_type == "organization":
        if not _ORG_NAME_RE.fullmatch(cleaned):
            raise ValueError("Invalid organization name format.")
        norm_org = " ".join(cleaned.lower().split())
        return "organization", norm_org, " ".join(cleaned.split())

    raise ValueError("Unsupported asset type.")
