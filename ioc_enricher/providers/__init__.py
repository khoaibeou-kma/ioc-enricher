"""Shared HTTP policy and result objects for the two reputation providers."""

import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import requests

from ..detector import IOC, non_public_reason, parse_ioc
from ..security import InputError, contains_key, sanitize_request_error

REQUEST_TIMEOUT = (5, 15)
MAX_RETRIES = 3
MAX_RETRY_DELAY = 86_400


@dataclass(frozen=True)
class ProviderResult:
    status: str
    data: dict[str, int | str] = field(default_factory=dict)
    message: str | None = None


def provider_session() -> requests.Session:
    session = requests.Session()
    session.trust_env = False
    return session


def _retry_delay(value: str, attempt: int) -> float:
    value = value.strip()
    if re.fullmatch(r"[0-9]+", value):
        digits = value.lstrip("0") or "0"
        return int(digits) if len(digits) <= 5 else MAX_RETRY_DELAY + 1
    if value:
        try:
            retry_at = parsedate_to_datetime(value)
            if retry_at.tzinfo is None:
                retry_at = retry_at.replace(tzinfo=timezone.utc)
            return max(0.0, (retry_at - datetime.now(timezone.utc)).total_seconds())
        except (ValueError, TypeError, OverflowError):
            pass
    return 2**attempt


class ProviderClient:
    def __init__(
        self,
        session: requests.Session,
        key: str,
        *,
        interval: float = 0,
        request_budget: int | None = None,
    ) -> None:
        self._session = session
        self._key = key
        self._interval = interval
        self._request_budget = request_budget
        self._attempts = 0
        self._last_request: float | None = None
        self._retry_not_before = 0.0
        self._retry_deferred = False

    def _validate_lookup(self, ioc: IOC) -> ProviderResult | None:
        try:
            if parse_ioc(ioc.value) != ioc:
                return ProviderResult("skipped", message="Invalid canonical IOC.")
        except InputError:
            return ProviderResult("skipped", message="Invalid canonical IOC.")
        if contains_key(ioc.value, (self._key,)):
            return ProviderResult("skipped", message="IOC matches a configured secret.")
        reason = non_public_reason(ioc)
        if reason:
            return ProviderResult("skipped", message=f"Skipped {reason}.")
        return None

    def _get_json(
        self, url: str, headers: dict[str, str], params: dict[str, str | int] | None = None
    ) -> dict | ProviderResult:
        for attempt in range(MAX_RETRIES + 1):
            if self._retry_deferred:
                return ProviderResult("rate_limited", message="HTTP 429 requires a wait over 24 hours.")
            if self._request_budget is not None and self._attempts >= self._request_budget:
                return ProviderResult("rate_limited", message="Per-run request budget reached.")
            not_before = self._retry_not_before
            if self._last_request is not None:
                not_before = max(not_before, self._last_request + self._interval)
            delay = not_before - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            self._last_request = time.monotonic()
            self._attempts += 1
            try:
                with self._session.get(
                    url, headers=headers, params=params, timeout=REQUEST_TIMEOUT,
                    verify=True, allow_redirects=False,
                ) as response:
                    status = response.status_code
                    if status == 429:
                        delay = _retry_delay(response.headers.get("Retry-After", ""), attempt)
                        if delay > MAX_RETRY_DELAY:
                            self._retry_deferred = True
                            return ProviderResult("rate_limited", message="HTTP 429 requires a wait over 24 hours.")
                        self._retry_not_before = time.monotonic() + delay
                        if attempt == MAX_RETRIES:
                            return ProviderResult("rate_limited", message="HTTP 429 retry limit reached.")
                    elif status in (401, 403):
                        return ProviderResult("auth_error", message=f"HTTP {status}. Check API credentials and access.")
                    elif status == 404:
                        return ProviderResult("not_found", message="HTTP 404. No record found.")
                    elif 300 <= status < 400:
                        return ProviderResult("http_error", message="HTTP redirect refused.")
                    elif status != 200:
                        return ProviderResult("http_error", message=f"Unexpected HTTP status {status}.")
                    else:
                        try:
                            payload = response.json()
                        except (ValueError, RecursionError):
                            return malformed_response()
                        return payload if isinstance(payload, dict) else malformed_response()
            except (requests.RequestException, ValueError) as error:
                return ProviderResult("request_error", message=sanitize_request_error(error))
        raise AssertionError("Retry loop exited without a result.")


def malformed_response() -> ProviderResult:
    return ProviderResult("invalid_response", message="Provider returned an invalid response.")


def pick_fields(source: dict, *, integers: tuple[str, ...], strings: tuple[str, ...] = ()) -> dict:
    fields = {name: source[name] for name in integers if type(source.get(name)) is int}
    fields.update({name: source[name] for name in strings if isinstance(source.get(name), str)})
    return fields
