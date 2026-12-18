from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from core.models import ProviderResult, ProviderStatus


@pytest.mark.parametrize("status", list(ProviderStatus))
def test_provider_result_preserves_status_and_missing_findings(status):
    result = ProviderResult(
        provider_name="VirusTotal",
        target="example.com",
        target_type="domain",
        provider_status=status,
    )

    assert result.provider_status == status
    assert result.malicious is None
    assert result.suspicious is None
    assert result.error_message is None


def test_naive_analysis_time_is_normalized_to_utc():
    result = ProviderResult(
        provider_name="VirusTotal",
        target="example.com",
        target_type="domain",
        provider_status=ProviderStatus.SUCCESS,
        last_analysis_date=datetime(2025, 1, 1),
    )

    assert result.last_analysis_date is not None
    assert result.last_analysis_date.utcoffset() == UTC.utcoffset(None)


def test_provider_counts_reject_negative_values():
    with pytest.raises(ValidationError):
        ProviderResult(
            provider_name="VirusTotal",
            target="example.com",
            target_type="domain",
            provider_status=ProviderStatus.SUCCESS,
            malicious=-1,
        )
