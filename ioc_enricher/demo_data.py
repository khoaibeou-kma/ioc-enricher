"""Fabricated provider records for the bundled public IOC examples."""

from .detector import IOC
from .providers import ProviderResult

EICAR_MD5 = "44d88612fea8a8f3" "6de82e1278abb02f"
DEMO_IOCS = ("8.8.8.8", "example.com", EICAR_MD5)

VT_FIXTURES = {
    "8.8.8.8": {"malicious": 0, "suspicious": 0, "harmless": 71, "reputation": 12,
                "country": "US", "as_owner": "Example Network"},
    "example.com": {"malicious": 0, "suspicious": 1, "harmless": 65, "reputation": 0},
    EICAR_MD5: {"malicious": 52, "suspicious": 1, "harmless": 0, "reputation": -6},
}
ABUSE_FIXTURES = {
    "8.8.8.8": {"abuseConfidenceScore": 0, "totalReports": 0, "countryCode": "US",
                "isp": "Example Network", "usageType": "Data Center"},
}


def lookup_demo(ioc: IOC) -> tuple[ProviderResult, ProviderResult]:
    def result(fixtures: dict) -> ProviderResult:
        fields = fixtures.get(ioc.value)
        return (ProviderResult("ok", fields.copy()) if fields is not None
                else ProviderResult("not_found", message="No demo fixture for this IOC."))

    return result(VT_FIXTURES), result(ABUSE_FIXTURES) if ioc.is_ip else ProviderResult("not_applicable")
