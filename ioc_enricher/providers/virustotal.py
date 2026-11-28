"""VirusTotal v3 report lookups."""

from urllib.parse import quote

from requests import Session

from ..detector import IOC
from . import ProviderClient, ProviderResult, malformed_response, pick_fields

DEFAULT_INTERVAL = 15.0
REQUEST_BUDGET = 500
BASE_URL = "https://www.virustotal.com/api/v3"


class VirusTotal(ProviderClient):
    def __init__(self, session: Session, key: str, *, interval: float = DEFAULT_INTERVAL) -> None:
        super().__init__(session, key, interval=interval, request_budget=REQUEST_BUDGET)

    def lookup(self, ioc: IOC) -> ProviderResult:
        invalid = self._validate_lookup(ioc)
        if invalid:
            return invalid
        endpoint = "ip_addresses" if ioc.is_ip else "domains" if ioc.kind == "domain" else "files"
        url = f"{BASE_URL}/{endpoint}/{quote(ioc.value, safe='')}"
        payload = self._get_json(url, {"x-apikey": self._key, "Accept": "application/json"})
        if isinstance(payload, ProviderResult):
            return payload
        data = payload.get("data")
        attributes = data.get("attributes") if isinstance(data, dict) else None
        if not isinstance(attributes, dict):
            return malformed_response()
        stats = attributes.get("last_analysis_stats")
        fields = pick_fields(
            attributes, integers=("reputation",), strings=("country", "as_owner") if ioc.is_ip else (),
        )
        if isinstance(stats, dict):
            fields.update({
                name: value for name, value in pick_fields(
                    stats, integers=("malicious", "suspicious", "harmless"),
                ).items() if value >= 0
            })
        return ProviderResult("ok", fields)
