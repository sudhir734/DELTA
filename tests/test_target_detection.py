import pytest

from bot.detector import detect_target


@pytest.mark.parametrize(
    ("value", "target_type", "normalized"),
    [
        (" 8.8.8.8 ", "ip", "8.8.8.8"),
        ("2001:4860:4860::8888", "ip", "2001:4860:4860::8888"),
        ("Example.COM", "domain", "example.com"),
        ("https://example.com:8443/path?q=1", "url", "example.com"),
        ("https://[2001:4860::8888]/", "url", "2001:4860::8888"),
        ("https://例え.テスト/", "url", "xn--r8jz45g.xn--zckzah"),
    ],
)
def test_detects_and_normalizes_targets(value, target_type, normalized):
    result = detect_target(value)

    assert result["valid"] is True
    assert result["type"] == target_type
    assert result.get("domain", result["value"]) == normalized


@pytest.mark.parametrize(
    "value",
    [
        "",
        "not a domain",
        "https://user:password@example.com",
        "ftp://example.com",
        "https://example.com:99999",
        "https://example.com:bad",
        "https://[not-ipv6]/",
        "999.999.999.999",
        "example.com..",
        "https://example.com/path with spaces",
    ],
)
def test_rejects_malformed_or_unsupported_targets(value):
    assert detect_target(value)["valid"] is False
