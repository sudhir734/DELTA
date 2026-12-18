import asyncio
import base64

import httpx
import pytest

from bot.virustotal import VirusTotalClient
from core.models import ProviderStatus


def _client_with_response(status_code=200, payload=None):
    async def handler(request):
        return httpx.Response(
            status_code,
            json=payload if payload is not None else {},
            request=request,
        )

    return VirusTotalClient(
        "test-api-key",
        transport=httpx.MockTransport(handler),
    )


def test_url_lookup_uses_v3_endpoint_and_url_safe_identifier():
    url = "https://example.com/path?q=1"
    expected_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    seen = {}

    async def handler(request):
        seen["path"] = request.url.path
        seen["api_key"] = request.headers["x-apikey"]
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 2,
                            "suspicious": 1,
                            "harmless": 60,
                            "undetected": 3,
                            "timeout": 0,
                        },
                        "reputation": -4,
                        "last_analysis_date": 1_700_000_000,
                    }
                }
            },
            request=request,
        )

    result = asyncio.run(
        VirusTotalClient(
            "test-api-key",
            transport=httpx.MockTransport(handler),
        ).get_report("url", url)
    )

    assert seen == {
        "path": f"/api/v3/urls/{expected_id}",
        "api_key": "test-api-key",
    }
    assert result.provider_name == "VirusTotal"
    assert result.provider_status == ProviderStatus.SUCCESS
    assert result.malicious == 2
    assert result.reputation == -4
    assert result.last_analysis_date is not None
    assert result.last_analysis_date.year == 2023


def test_domain_report_uses_domain_endpoint():
    seen = {}

    async def handler(request):
        seen["path"] = request.url.path
        return httpx.Response(
            200,
            json={"data": {"attributes": {}}},
            request=request,
        )

    result = asyncio.run(
        VirusTotalClient(
            "test-api-key",
            transport=httpx.MockTransport(handler),
        ).get_report("domain", "example.com")
    )

    assert seen["path"] == "/api/v3/domains/example.com"
    assert result.provider_status == ProviderStatus.SUCCESS


@pytest.mark.parametrize(
    ("target", "expected_suffix"),
    [
        ("8.8.8.8", b"/ip_addresses/8.8.8.8"),
        ("2001:4860:4860::8888", b"/ip_addresses/2001%3A4860%3A4860%3A%3A8888"),
    ],
)
def test_ipv4_and_ipv6_use_ip_address_endpoint(target, expected_suffix):
    seen_path = {}

    async def handler(request):
        seen_path["path"] = request.url.raw_path
        return httpx.Response(
            200,
            json={"data": {"attributes": {}}},
            request=request,
        )

    result = asyncio.run(
        VirusTotalClient(
            "test-api-key",
            transport=httpx.MockTransport(handler),
        ).get_report("ip", target)
    )

    assert seen_path["path"].endswith(expected_suffix)
    assert result.target == target
    assert result.provider_status == ProviderStatus.SUCCESS


@pytest.mark.parametrize(
    ("status_code", "expected_status"),
    [
        (401, ProviderStatus.UNAUTHORIZED),
        (403, ProviderStatus.FORBIDDEN),
        (404, ProviderStatus.NOT_FOUND),
        (429, ProviderStatus.RATE_LIMITED),
    ],
)
def test_http_errors_return_provider_status(status_code, expected_status):
    result = asyncio.run(
        _client_with_response(status_code).get_report("domain", "example.com")
    )

    assert result.provider_status == expected_status
    assert result.malicious is None
    assert result.suspicious is None
    assert result.error_message


def test_missing_analysis_statistics_stay_missing():
    client = _client_with_response(
        payload={"data": {"attributes": {"reputation": 0}}}
    )

    result = asyncio.run(client.get_report("domain", "example.com"))

    assert result.provider_status == ProviderStatus.SUCCESS
    assert result.malicious is None
    assert result.suspicious is None
    assert result.reputation == 0


def test_malformed_provider_response_returns_error():
    client = _client_with_response(payload={"data": []})

    result = asyncio.run(client.get_report("domain", "example.com"))

    assert result.provider_status == ProviderStatus.ERROR
    assert result.malicious is None
    assert result.error_message == "VirusTotal returned an invalid response."


def test_malformed_json_returns_error():
    async def handler(request):
        return httpx.Response(200, text="not-json", request=request)

    result = asyncio.run(
        VirusTotalClient(
            "test-api-key",
            transport=httpx.MockTransport(handler),
        ).get_report("domain", "example.com")
    )

    assert result.provider_status == ProviderStatus.ERROR


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("malicious", -1),
        ("last_analysis_date", -1),
    ],
)
def test_negative_counts_and_timestamps_return_error(field, value):
    attributes = (
        {"last_analysis_stats": {field: value}}
        if field == "malicious"
        else {field: value}
    )
    client = _client_with_response(
        payload={"data": {"attributes": attributes}}
    )

    result = asyncio.run(client.get_report("domain", "example.com"))

    assert result.provider_status == ProviderStatus.ERROR


def test_timeout_returns_timeout_status_without_transport_details():
    async def handler(request):
        raise httpx.ReadTimeout("private transport detail", request=request)

    client = VirusTotalClient(
        "test-api-key",
        transport=httpx.MockTransport(handler),
    )

    result = asyncio.run(client.get_report("ip", "8.8.8.8"))

    assert result.provider_status == ProviderStatus.TIMEOUT
    assert result.error_message == "VirusTotal request timed out."
    assert "private transport detail" not in result.error_message


def test_network_error_returns_sanitized_error_status():
    async def handler(request):
        raise httpx.ConnectError("private transport detail", request=request)

    result = asyncio.run(
        VirusTotalClient(
            "test-api-key",
            transport=httpx.MockTransport(handler),
        ).get_report("ip", "8.8.8.8")
    )

    assert result.provider_status == ProviderStatus.ERROR
    assert result.error_message == "Unable to connect to VirusTotal."
    assert "private transport detail" not in result.error_message


def test_missing_api_key_returns_not_configured_without_request():
    result = asyncio.run(
        VirusTotalClient(None).get_report("ip", "8.8.8.8")
    )

    assert result.provider_status == ProviderStatus.NOT_CONFIGURED
    assert result.malicious is None
    assert result.error_message == "VirusTotal API key is not configured."
