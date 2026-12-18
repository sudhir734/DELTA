import asyncio
import json
from datetime import UTC, datetime
from uuid import uuid4

import httpx
import pytest

from core.models import (
    ConfidenceLevel,
    ProviderHealthEvent,
    ProviderResult,
    ProviderStatus,
    RiskCategory,
)
from database.models import ScanRecord, ScanStatus
from integrations.n8n_client import N8nClient

_WEBHOOK_URL = "https://n8n.example.test/webhook/delta/scan-event"
_WEBHOOK_SECRET = "test-shared-secret"


def _scan() -> ScanRecord:
    return ScanRecord(
        id=str(uuid4()),
        telegram_user_id=987654321,
        target="example.com",
        target_type="DOMAIN",
        risk_score=85,
        risk_category=RiskCategory.HIGH,
        confidence=ConfidenceLevel.LOW,
        provider_results=[
            ProviderResult(
                provider_name="VirusTotal",
                target="example.com",
                target_type="domain",
                provider_status=ProviderStatus.SUCCESS,
                malicious=3,
                suspicious=1,
                harmless=20,
                undetected=4,
            )
        ],
        scan_status=ScanStatus.COMPLETED,
        created_at=datetime(2026, 12, 17, 8, 0, tzinfo=UTC),
    )


def test_successful_delivery_authenticates_and_sends_required_event_fields():
    requests = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(202, json={"accepted": True}, request=request)

    client = N8nClient(
        _WEBHOOK_URL,
        _WEBHOOK_SECRET,
        transport=httpx.MockTransport(handle),
    )

    delivered = asyncio.run(client.send_scan_completed(_scan()))

    assert delivered is True
    assert len(requests) == 1
    request = requests[0]
    assert request.method == "POST"
    assert str(request.url) == _WEBHOOK_URL
    assert request.headers["x-delta-secret"] == _WEBHOOK_SECRET
    payload = json.loads(request.content)
    assert set(payload) == {
        "scan_id",
        "target",
        "target_type",
        "scan_status",
        "risk_category",
        "risk_score",
        "created_at",
        "correlation_id",
        "provider_summary",
    }
    assert payload["scan_id"] == payload["correlation_id"]
    assert payload["target"] == "example.com"
    assert payload["target_type"] == "DOMAIN"
    assert payload["scan_status"] == "completed"
    assert payload["risk_category"] == "HIGH"
    assert payload["risk_score"] == 85
    assert payload["provider_summary"] == {
        "VirusTotal": {
            "status": "SUCCESS",
            "malicious": 3,
            "suspicious": 1,
            "harmless": 20,
            "undetected": 4,
        }
    }
    assert "telegram_user_id" not in payload
    assert _WEBHOOK_SECRET not in request.content.decode()


@pytest.mark.parametrize(
    ("url", "secret"),
    [
        (None, _WEBHOOK_SECRET),
        (_WEBHOOK_URL, None),
        ("", ""),
    ],
)
def test_missing_configuration_skips_delivery(url, secret):
    requests = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, request=request)

    client = N8nClient(
        url,
        secret,
        transport=httpx.MockTransport(handle),
    )

    delivered = asyncio.run(client.send_scan_completed(_scan()))

    assert delivered is False
    assert requests == []


def test_connection_error_is_safely_reported(caplog):
    def handle(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("private connection detail", request=request)

    client = N8nClient(
        _WEBHOOK_URL,
        _WEBHOOK_SECRET,
        transport=httpx.MockTransport(handle),
    )

    delivered = asyncio.run(client.send_scan_completed(_scan()))

    assert delivered is False
    assert "n8n webhook request failed (ConnectError)." in caplog.text
    assert "private connection detail" not in caplog.text
    assert _WEBHOOK_SECRET not in caplog.text


def test_timeout_is_safely_reported(caplog):
    def handle(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("private timeout detail", request=request)

    client = N8nClient(
        _WEBHOOK_URL,
        _WEBHOOK_SECRET,
        transport=httpx.MockTransport(handle),
    )

    delivered = asyncio.run(client.send_scan_completed(_scan()))

    assert delivered is False
    assert "n8n webhook request timed out." in caplog.text
    assert "private timeout detail" not in caplog.text
    assert _WEBHOOK_SECRET not in caplog.text


def test_http_error_is_safely_reported(caplog):
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            503,
            text="private response detail",
            request=request,
        )

    client = N8nClient(
        _WEBHOOK_URL,
        _WEBHOOK_SECRET,
        transport=httpx.MockTransport(handle),
    )

    delivered = asyncio.run(client.send_scan_completed(_scan()))

    assert delivered is False
    assert "n8n webhook returned HTTP status 503." in caplog.text
    assert "private response detail" not in caplog.text
    assert _WEBHOOK_SECRET not in caplog.text


def test_event_payload_preserves_missing_risk_score_as_null():
    scan = _scan().model_copy(
        update={
            "risk_score": None,
            "risk_category": RiskCategory.UNKNOWN,
            "scan_status": ScanStatus.FAILED,
        }
    )
    request_payload = N8nClient._event_payload(scan)

    assert request_payload["risk_score"] is None
    assert request_payload["scan_status"] == "failed"
    assert request_payload["risk_category"] == "UNKNOWN"


def test_provider_event_delivery_authenticates_and_sends_required_fields():
    requests = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(202, json={"accepted": True}, request=request)

    client = N8nClient(
        _WEBHOOK_URL,
        _WEBHOOK_SECRET,
        transport=httpx.MockTransport(handle),
    )
    event = ProviderHealthEvent(
        event_type="quota_warning",
        provider_name="VirusTotal",
        occurred_at=datetime(2026, 12, 17, 10, 0, tzinfo=UTC),
        used=4,
        limit=5,
        remaining=1,
        retry_after_seconds=None,
        correlation_id="corr-123",
        diagnostic_message="Quota warning for VirusTotal: 4/5 requests used.",
    )

    delivered = asyncio.run(client.send_provider_event(event))

    assert delivered is True
    assert len(requests) == 1
    request = requests[0]
    assert (
        str(request.url)
        == "https://n8n.example.test/webhook/delta/provider-event"
    )
    assert request.headers["x-delta-secret"] == _WEBHOOK_SECRET
    payload = json.loads(request.content)
    assert payload == {
        "event_type": "quota_warning",
        "provider_name": "VirusTotal",
        "occurred_at": "2026-12-17T10:00:00+00:00",
        "used": 4,
        "limit": 5,
        "remaining": 1,
        "retry_after_seconds": None,
        "correlation_id": "corr-123",
        "diagnostic_message": "Quota warning for VirusTotal: 4/5 requests used.",
    }
    assert _WEBHOOK_SECRET not in request.content.decode()


def test_provider_event_webhook_failure_returns_false_without_raising():
    def handle(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("secret-host-detail", request=request)

    client = N8nClient(
        _WEBHOOK_URL,
        _WEBHOOK_SECRET,
        transport=httpx.MockTransport(handle),
    )
    event = ProviderHealthEvent(
        event_type="provider_unavailable",
        provider_name="VirusTotal",
        occurred_at=datetime(2026, 12, 17, 10, 0, tzinfo=UTC),
        correlation_id="corr-err",
        diagnostic_message="VirusTotal unavailable.",
    )

    assert asyncio.run(client.send_provider_event(event)) is False
