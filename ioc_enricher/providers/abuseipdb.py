"""AbuseIPDB v2 IP reputation lookups."""

from ..detector import IOC
from . import ProviderClient, ProviderResult, malformed_response, pick_fields

CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDB(ProviderClient):
    def lookup(self, ioc: IOC) -> ProviderResult:
        if not ioc.is_ip:
            return ProviderResult("not_applicable")
        invalid = self._validate_lookup(ioc)
        if invalid:
            return invalid
        payload = self._get_json(
            CHECK_URL,
            {"Key": self._key, "Accept": "application/json"},
            params={"ipAddress": ioc.value, "maxAgeInDays": 90},
        )
        if isinstance(payload, ProviderResult):
            return payload
        data = payload.get("data")
        if not isinstance(data, dict):
            return malformed_response()
        fields = pick_fields(
            data, integers=("abuseConfidenceScore", "totalReports"),
            strings=("countryCode", "isp", "usageType", "lastReportedAt"),
        )
        if not 0 <= fields.get("abuseConfidenceScore", 0) <= 100:
            del fields["abuseConfidenceScore"]
        if fields.get("totalReports", 0) < 0:
            del fields["totalReports"]
        return ProviderResult("ok", fields)
