import ipaddress
import re
from typing import Literal, NotRequired, TypedDict
from urllib.parse import urlsplit


class TargetResult(TypedDict):
    type: Literal["url", "domain", "ip", "invalid"]
    value: str
    valid: bool
    domain: NotRequired[str]


_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_TLD = re.compile(r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})\Z")


def _invalid(value: str) -> TargetResult:
    return {"type": "invalid", "value": value, "valid": False}


def _normalize_hostname(hostname: str) -> str:
    hostname = hostname.removesuffix(".")
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid internationalized domain name.") from exc

    if len(ascii_hostname) > 253:
        raise ValueError("Hostname too long.")

    labels = ascii_hostname.split(".")
    if len(labels) < 2:
        raise ValueError("Invalid domain.")
    if any(len(label) > 63 or not _HOST_LABEL.fullmatch(label) for label in labels):
        raise ValueError("Invalid hostname.")
    if not _TLD.fullmatch(labels[-1]):
        raise ValueError("Invalid domain extension.")

    if all(label.isdigit() for label in labels):
        raise ValueError("Invalid IP address.")

    return ascii_hostname


def detect_target(value: str) -> TargetResult:
    if not isinstance(value, str):
        return _invalid("")

    value = value.strip()

    if not value or len(value) > 2048 or any(
        character.isspace() or ord(character) < 32 or character == "\\"
        for character in value
    ):
        return _invalid(value)

    try:
        ip = ipaddress.ip_address(value)
        if isinstance(ip, ipaddress.IPv6Address) and "%" in value:
            return _invalid(value)
        return {"type": "ip", "value": str(ip), "valid": True}
    except ValueError:
        pass

    has_scheme = "://" in value
    candidate = value if has_scheme else f"https://{value}"

    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return _invalid(value)

    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return _invalid(value)
    if not hostname or parsed.username or parsed.password:
        return _invalid(value)
    if port is not None and not 1 <= port <= 65535:
        return _invalid(value)

    try:
        hostname_ip = ipaddress.ip_address(hostname)
        if "%" in hostname:
            return _invalid(value)
        normalized_hostname = str(hostname_ip)
    except ValueError:
        try:
            normalized_hostname = _normalize_hostname(hostname)
        except ValueError:
            return _invalid(value)

    target_type = (
        "url"
        if has_scheme or parsed.path not in ("", "/")
        or parsed.query or parsed.fragment
        else "domain"
    )

    return {
        "type": target_type,
        "value": value,
        "domain": normalized_hostname,
        "valid": True,
    }
