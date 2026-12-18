from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from core.dependency_intel.parsers import normalize_package_name
from core.dependency_intel.secret_intel import _M12_SECRET_PATTERNS
from core.repo_scanner.analyzers import mask_secret_value
from core.repo_scanner.models import parse_github_repo_target
from core.unified_intel.models import (
    CorrelationConfidence,
    EntityType,
    NormalizedEntity,
)
from core.vulnerabilities.matcher import normalize_product_name
from core.vulnerabilities.models import normalize_cve_id

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)


def sanitize_text_for_secrets(raw_text: str) -> str:
    """Scrub any accidental raw credential patterns from free-text payloads before persistence."""
    cleaned = "".join(ch if (ch.isprintable() or ch in "\n\t") else " " for ch in raw_text)
    for pattern_rule in _M12_SECRET_PATTERNS:
        def _repl(match: re.Match[str], gi: int = pattern_rule.group_index) -> str:
            secret_tok = match.group(gi)
            masked, _ = mask_secret_value(secret_tok)
            full_s = match.group(0)
            return full_s.replace(secret_tok, masked)

        cleaned = pattern_rule.pattern.sub(_repl, cleaned)
    return cleaned


def sanitize_payload_dict(payload: Any) -> Any:
    """Recursively sanitize dictionaries/lists so raw secrets or control chars are never stored."""
    if isinstance(payload, str):
        return sanitize_text_for_secrets(payload)[:2000]
    if isinstance(payload, list):
        return [sanitize_payload_dict(item) for item in payload[:200]]
    if isinstance(payload, dict):
        return {
            str(k)[:128]: sanitize_payload_dict(v)
            for k, v in list(payload.items())[:200]
        }
    return payload


def normalize_hostname(raw: str) -> str:
    cleaned = raw.strip().rstrip(".").lower()
    if "://" in cleaned:
        parsed = urlsplit(cleaned)
        cleaned = (parsed.hostname or "").strip().rstrip(".").lower()
    if not cleaned or len(cleaned) > 253 or " " in cleaned:
        raise ValueError("Invalid domain or hostname.")
    try:
        ascii_host = cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid internationalized hostname.") from exc
    labels = ascii_host.split(".")
    if len(labels) < 2 or any(not _DOMAIN_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise ValueError("Hostname failed domain label validation.")
    return ascii_host


def normalize_url_value(raw: str) -> str:
    cleaned = raw.strip()
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must specify HTTP or HTTPS and a valid host.")
    if parsed.username or parsed.password:
        raise ValueError("URL credentials are not permitted.")
    host = normalize_hostname(parsed.hostname)
    port_suffix = f":{parsed.port}" if parsed.port and not (
        (scheme == "http" and parsed.port == 80) or (scheme == "https" and parsed.port == 443)
    ) else ""
    path = parsed.path or "/"
    return urlunsplit((scheme, f"{host}{port_suffix}", path, parsed.query, ""))[:512]


def normalize_entity_value(
    entity_type: EntityType,
    raw_value: str,
    *,
    ecosystem_hint: str | None = None,
    version_hint: str | None = None,
) -> tuple[str, str, str]:
    """Return (canonical_entity_id, normalized_value, display_value) deterministically."""
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise ValueError("Entity value cannot be empty.")
    cleaned = raw_value.strip()

    if entity_type in {"domain", "subdomain"}:
        norm = normalize_hostname(cleaned)
        return f"{entity_type}:{norm}", norm, norm

    if entity_type == "ipv4":
        ip_obj = ipaddress.ip_address(cleaned)
        if not isinstance(ip_obj, ipaddress.IPv4Address):
            raise ValueError("Expected a valid IPv4 address.")
        norm = str(ip_obj)
        return f"ipv4:{norm}", norm, norm

    if entity_type == "ipv6":
        ip_obj = ipaddress.ip_address(cleaned)
        if not isinstance(ip_obj, ipaddress.IPv6Address):
            raise ValueError("Expected a valid IPv6 address.")
        norm = str(ip_obj)
        return f"ipv6:{norm}", norm, norm

    if entity_type == "asn":
        m = _ASN_RE.fullmatch(cleaned)
        if not m:
            raise ValueError("Invalid ASN format (expected AS12345).")
        norm = f"AS{int(m.group(1))}"
        return f"asn:{norm}", norm, norm

    if entity_type == "organization":
        collapsed = " ".join(cleaned.split())
        norm = collapsed.lower()[:256]
        return f"organization:{norm}", norm, collapsed[:256]

    if entity_type == "certificate":
        hex_cand = cleaned.lower().replace(":", "")
        if _SHA256_RE.fullmatch(hex_cand):
            norm = hex_cand
            disp = f"cert:{norm[:16]}"
        else:
            norm = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
            disp = sanitize_text_for_secrets(cleaned)[:128]
        return f"certificate:{norm}", norm, disp

    if entity_type == "url":
        norm_url = normalize_url_value(cleaned)
        url_key = (
            norm_url
            if len(norm_url) <= 240
            else f"{norm_url[:180]}#{hashlib.sha256(norm_url.encode('utf-8')).hexdigest()[:16]}"
        )
        return f"url:{url_key}", norm_url, norm_url[:512]

    if entity_type == "repository":
        repo_id = parse_github_repo_target(cleaned)
        norm = repo_id.full_name.lower()
        return f"repository:{norm}", norm, repo_id.full_name

    if entity_type == "software_package":
        eco = (ecosystem_hint or "generic").strip().lower()
        if ":" in cleaned and not ecosystem_hint:
            parts = cleaned.split(":", 1)
            if parts[0].lower() in {"python", "npm", "java", "go", "rust", "php", "dotnet"}:
                eco, cleaned = parts[0].lower(), parts[1]
        norm_pkg = (
            normalize_package_name(eco, cleaned)  # type: ignore[arg-type]
            if eco in {"python", "npm", "java", "go", "rust", "php", "dotnet"}
            else cleaned.lower()
        )
        norm = f"{eco}:{norm_pkg}"
        return f"software_package:{norm}", norm, f"{eco}:{cleaned}"[:256]

    if entity_type == "dependency":
        eco = (ecosystem_hint or "generic").strip().lower()
        ver = (version_hint or "unresolved").strip() or "unresolved"
        norm_pkg = (
            normalize_package_name(eco, cleaned)  # type: ignore[arg-type]
            if eco in {"python", "npm", "java", "go", "rust", "php", "dotnet"}
            else cleaned.lower()
        )
        norm = f"{eco}:{norm_pkg}@{ver}"
        return f"dependency:{norm}", norm, f"{cleaned}@{ver}"[:256]

    if entity_type == "cve":
        cve_norm = normalize_cve_id(cleaned)
        return f"cve:{cve_norm}", cve_norm, cve_norm

    if entity_type == "secret_finding":
        # Never embed raw secret material in entity ID or display value
        safe_id = re.sub(r"[^A-Za-z0-9:._-]", "_", cleaned)[:200]
        return f"secret_finding:{safe_id}", safe_id.lower(), safe_id

    if entity_type == "technology":
        _vendor, norm_tech = normalize_product_name(cleaned)
        norm = norm_tech or cleaned.lower()
        return f"technology:{norm}", norm, cleaned[:128]

    if entity_type == "investigation":
        norm = cleaned.lower()
        return f"investigation:{norm}", norm, cleaned[:128]

    raise ValueError(f"Unsupported entity type: {entity_type}")


def resolve_entity(
    *,
    entity_type: EntityType,
    raw_value: str,
    tenant_scope: str,
    observed_at: datetime | None = None,
    source_ref: str | None = None,
    confidence: CorrelationConfidence = "MEDIUM",
    metadata: dict[str, Any] | None = None,
    ecosystem_hint: str | None = None,
    version_hint: str | None = None,
) -> NormalizedEntity:
    now = observed_at or datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    else:
        now = now.astimezone(UTC)

    entity_id, norm_val, disp_val = normalize_entity_value(
        entity_type,
        raw_value,
        ecosystem_hint=ecosystem_hint,
        version_hint=version_hint,
    )
    return NormalizedEntity(
        entity_id=entity_id,
        entity_type=entity_type,
        display_value=disp_val,
        normalized_value=norm_val,
        first_seen_at=now,
        last_seen_at=now,
        source_references=[source_ref] if source_ref else [],
        confidence=confidence,
        tenant_scope=tenant_scope,
        metadata=sanitize_payload_dict(metadata or {}),
    )


def infer_target_entity_type(raw_target: str) -> tuple[EntityType, str]:
    """Deterministically identify an ambiguous user submission without guessing ownership."""
    cleaned = raw_target.strip()
    if not cleaned:
        raise ValueError("Target cannot be empty.")

    if re.fullmatch(r"CVE-\d{4}-\d{4,}", cleaned, re.IGNORECASE):
        return "cve", cleaned.upper()

    if _ASN_RE.fullmatch(cleaned):
        return "asn", cleaned.upper()

    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return ("ipv4" if ip_obj.version == 4 else "ipv6"), str(ip_obj)
    except ValueError:
        pass

    if "://" in cleaned:
        parsed = urlsplit(cleaned)
        host = (parsed.hostname or "").lower()
        if host in {"github.com", "www.github.com"}:
            seg_cnt = len([s for s in parsed.path.split("/") if s])
            if seg_cnt >= 2:
                return "repository", cleaned
        return "url", cleaned

    if "/" in cleaned and not cleaned.startswith(("/", ".")):
        # Likely owner/repo GitHub identifier
        parse_github_repo_target(cleaned)
        return "repository", cleaned

    if ":" in cleaned:
        prefix, rest = cleaned.split(":", 1)
        if prefix.lower() in {"python", "npm", "java", "go", "rust", "php", "dotnet"} and rest.strip():
            return "software_package", cleaned

    host_norm = normalize_hostname(cleaned)
    return "domain", host_norm
