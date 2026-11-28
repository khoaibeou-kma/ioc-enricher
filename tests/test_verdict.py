import pytest

from ioc_enricher.providers import ProviderResult
from ioc_enricher.verdict import Verdict, classify


@pytest.mark.parametrize(("vt", "abuse", "expected"), [
    ({"malicious": 5}, {}, Verdict.MALICIOUS),
    ({"malicious": 0}, {"abuseConfidenceScore": 90}, Verdict.MALICIOUS),
    ({"malicious": 4}, {"abuseConfidenceScore": 89}, Verdict.SUSPICIOUS),
    ({"malicious": 1}, {}, Verdict.SUSPICIOUS),
    ({"suspicious": 1}, {}, Verdict.SUSPICIOUS),
    ({"reputation": -1}, {}, Verdict.SUSPICIOUS),
    ({}, {"abuseConfidenceScore": 25}, Verdict.SUSPICIOUS),
    ({"malicious": 0, "suspicious": 0, "harmless": 1}, {}, Verdict.CLEAN),
    ({}, {"abuseConfidenceScore": 0, "totalReports": 0}, Verdict.CLEAN),
    ({"harmless": 20}, {}, Verdict.UNKNOWN),
    ({"malicious": 0, "suspicious": 0, "harmless": 0}, {}, Verdict.UNKNOWN),
    ({}, {"abuseConfidenceScore": 24, "totalReports": 10}, Verdict.UNKNOWN),
    ({}, {"abuseConfidenceScore": 0}, Verdict.UNKNOWN),
    ({}, {}, Verdict.UNKNOWN),
])
def test_classification(vt, abuse, expected):
    assert classify(ProviderResult("ok", vt), ProviderResult("ok", abuse)) == expected


def test_failed_provider_is_ignored():
    assert classify(ProviderResult("request_error", {"malicious": 9}), ProviderResult("not_found")) == Verdict.UNKNOWN
