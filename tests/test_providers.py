import hashlib
import sys
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from types import SimpleNamespace
from urllib.parse import quote, parse_qs, urlsplit
from uuid import uuid4

import pytest
import requests

from ioc_enricher import providers
from ioc_enricher.detector import parse_ioc
from ioc_enricher.providers import REQUEST_TIMEOUT, provider_session
from ioc_enricher.providers.abuseipdb import CHECK_URL, AbuseIPDB
from ioc_enricher.providers.virustotal import BASE_URL, VirusTotal

IP_URL = f"{BASE_URL}/ip_addresses/8.8.8.8"
DOMAIN_URL = f"{BASE_URL}/domains/example.com"


@pytest.fixture
def key():
    return "mock-only-" + uuid4().hex


@pytest.fixture
def client_session():
    with provider_session() as session:
        yield session


@pytest.mark.parametrize("raw", ["8.8.8.8", "2001:4860:4860::8888", "example.com", "hash"])
def test_virustotal_endpoints(raw, client_session, key, requests_mock):
    if raw == "hash":
        raw = hashlib.sha256(b"fake file").hexdigest()
    ioc = parse_ioc(raw)
    endpoint = {"IPv4": "ip_addresses", "IPv6": "ip_addresses", "domain": "domains", "SHA256": "files"}[ioc.kind]
    expected_url = f"{BASE_URL}/{endpoint}/{quote(raw, safe='')}"
    requests_mock.get(expected_url, json={"data": {"attributes": {
        "last_analysis_stats": {"malicious": 3, "suspicious": 1, "harmless": 63, "undetected": 4},
        "reputation": -2, "country": "US", "as_owner": "Demo AS", "ignored": "unrequested",
    }}})

    results = VirusTotal(client_session, key, interval=0).lookup(ioc)

    assert results.status == "ok"
    expected = {"malicious": 3, "suspicious": 1, "harmless": 63, "reputation": -2}
    if ioc.is_ip:
        expected.update(country="US", as_owner="Demo AS")
    assert results.data == expected
    request = requests_mock.last_request
    assert request.url == expected_url
    assert request.headers["x-apikey"] == key
    assert key not in request.url
    assert request.timeout == REQUEST_TIMEOUT
    assert request.verify is True
    assert client_session.trust_env is False


def test_abuseipdb_ip_only_and_query_parameters(client_session, key, requests_mock):
    data = {
        "abuseConfidenceScore": 19, "totalReports": 3, "countryCode": "US",
        "isp": "Example ISP", "usageType": "Data Center", "lastReportedAt": "2025-01-01T00:00:00Z",
    }
    requests_mock.get(CHECK_URL, json={"data": {**data, "extra": "ignored"}})
    client = AbuseIPDB(client_session, key)
    assert client.lookup(parse_ioc("example.com")).status == "not_applicable"
    assert client.lookup(parse_ioc("2001:4860:4860::8888")).data == data
    assert requests_mock.call_count == 1
    request = requests_mock.last_request
    assert request.headers["Key"] == key
    assert request.headers["Accept"] == "application/json"
    assert key not in request.url
    assert parse_qs(urlsplit(request.url).query) == {
        "ipAddress": ["2001:4860:4860::8888"], "maxAgeInDays": ["90"],
    }


@pytest.mark.parametrize(("status", "expected"), [
    (401, "auth_error"), (403, "auth_error"), (404, "not_found"), (500, "http_error"),
])
def test_http_errors_ignore_response_body(status, expected, client_session, key, requests_mock):
    requests_mock.get(IP_URL, status_code=status, text=f"Private details {key}")
    result = VirusTotal(client_session, key).lookup(parse_ioc("8.8.8.8"))
    assert result.status == expected
    assert key not in result.message


@pytest.mark.parametrize("error_type", [
    requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout,
    requests.exceptions.SSLError, requests.exceptions.ConnectionError, requests.exceptions.InvalidHeader,
    ValueError,
])
def test_request_exceptions_are_sanitized(error_type, client_session, key, requests_mock):
    requests_mock.get(IP_URL, exc=error_type(f"Raw headers: {key}; raw URL: {IP_URL}"))
    result = VirusTotal(client_session, key).lookup(parse_ioc("8.8.8.8"))
    assert result.status == "request_error"
    assert key not in result.message and IP_URL not in result.message


@pytest.mark.parametrize("text", ["broken JSON", "[]", '{"data": null}'])
def test_invalid_response(text, client_session, key, requests_mock):
    requests_mock.get(IP_URL, text=text)
    assert VirusTotal(client_session, key).lookup(parse_ioc("8.8.8.8")).status == "invalid_response"


def test_excessive_json_nesting_is_an_isolated_provider_error(client_session, key, requests_mock):
    depth = sys.getrecursionlimit() + 1
    requests_mock.get(IP_URL, text="[" * depth + "]" * depth)
    requests_mock.get(DOMAIN_URL, json={"data": {"attributes": {}}})
    client = VirusTotal(client_session, key, interval=0)
    assert client.lookup(parse_ioc("8.8.8.8")).status == "invalid_response"
    assert client.lookup(parse_ioc("example.com")).status == "ok"


def test_no_redirects_or_non_public_lookups(client_session, key, requests_mock):
    requests_mock.get(IP_URL, status_code=302, headers={"Location": "https://example.com/"})
    vt = VirusTotal(client_session, key)
    assert vt.lookup(parse_ioc("::ffff:127.0.0.1")).status == "skipped"
    assert AbuseIPDB(client_session, key).lookup(parse_ioc("10.0.0.1")).status == "skipped"
    assert vt.lookup(parse_ioc("8.8.8.8")).message == "HTTP redirect refused."
    assert requests_mock.call_count == 1


@pytest.mark.parametrize("raw", [
    "3fff::42", "64:ff9b::a00:1", "1.0.0.10.in-addr.arpa", "node.10.0.0.1.example",
    "asset.internal", "fd00--1.nip.io", "c0a80101.sslip.io",
])
def test_indicators_containing_internal_data_make_no_requests(raw, client_session, key, requests_mock):
    ioc = parse_ioc(raw)
    assert VirusTotal(client_session, key).lookup(ioc).status == "skipped"
    assert AbuseIPDB(client_session, key).lookup(ioc).status in ("skipped", "not_applicable")
    assert requests_mock.call_count == 0


def test_session_keeps_credentials_on_their_own_origin(client_session, key, requests_mock, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid")
    vt_key = key
    abuse_key = "mock-only-" + uuid4().hex
    requests_mock.get(IP_URL, status_code=302, headers={"Location": CHECK_URL})
    requests_mock.get(CHECK_URL, json={"data": {}})
    ioc = parse_ioc("8.8.8.8")
    vt = VirusTotal(client_session, vt_key, interval=0)
    assert vt.lookup(ioc).status == "http_error"
    assert AbuseIPDB(client_session, abuse_key).lookup(ioc).status == "ok"
    first, second = requests_mock.request_history
    assert first.headers["x-apikey"] == vt_key and "Key" not in first.headers
    assert second.headers["Key"] == abuse_key and "x-apikey" not in second.headers
    for request in (first, second):
        assert not request.proxies
        assert vt_key not in request.url and abuse_key not in request.url


@pytest.mark.parametrize(("retry_after", "first_delay"), [("6", 15), ("20", 20)])
def test_retry_after_and_virustotal_pacing(retry_after, first_delay, client_session, key, requests_mock, monkeypatch):
    sleeps = []
    monkeypatch.setattr(providers, "time", SimpleNamespace(monotonic=lambda: sum(sleeps), sleep=sleeps.append))
    response = {"json": {"data": {"attributes": {}}}}
    requests_mock.get(IP_URL, [{"status_code": 429, "headers": {"Retry-After": retry_after}}, response])
    requests_mock.get(DOMAIN_URL, **response)
    client = VirusTotal(client_session, key)
    assert client.lookup(parse_ioc("8.8.8.8")).status == "ok"
    assert client.lookup(parse_ioc("example.com")).status == "ok"
    assert sleeps == [first_delay, 15]


def test_retry_limit_and_backoff(client_session, key, requests_mock, monkeypatch):
    sleeps = []
    monkeypatch.setattr(providers, "time", SimpleNamespace(monotonic=lambda: sum(sleeps), sleep=sleeps.append))
    requests_mock.get(CHECK_URL, status_code=429)
    assert AbuseIPDB(client_session, key).lookup(parse_ioc("8.8.8.8")).status == "rate_limited"
    assert requests_mock.call_count == 4
    assert sleeps == [1, 2, 4]


def test_http_date_retry_after(client_session, key, requests_mock, monkeypatch):
    sleeps = []
    monkeypatch.setattr(providers, "time", SimpleNamespace(monotonic=lambda: sum(sleeps), sleep=sleeps.append))
    retry_at = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=40), usegmt=True)
    requests_mock.get(CHECK_URL, [
        {"status_code": 429, "headers": {"Retry-After": retry_at}}, {"json": {"data": {}}},
    ])
    assert AbuseIPDB(client_session, key).lookup(parse_ioc("8.8.8.8")).status == "ok"
    assert len(sleeps) == 1
    assert 0 < sleeps[0] <= 40


def test_virustotal_budget_counts_retries(client_session, key, requests_mock, monkeypatch):
    monkeypatch.setattr("ioc_enricher.providers.virustotal.REQUEST_BUDGET", 2)
    monkeypatch.setattr(providers, "time", SimpleNamespace(monotonic=lambda: 0, sleep=lambda _: None))
    requests_mock.get(IP_URL, status_code=429)
    client = VirusTotal(client_session, key, interval=0)
    assert client.lookup(parse_ioc("8.8.8.8")).status == "rate_limited"
    assert client.lookup(parse_ioc("example.com")).status == "rate_limited"
    assert requests_mock.call_count == 2


def test_retry_after_can_defer_provider_for_the_rest_of_run(client_session, key, requests_mock):
    requests_mock.get(IP_URL, status_code=429, headers={"Retry-After": "86401"})
    client = VirusTotal(client_session, key, interval=0)
    assert client.lookup(parse_ioc("8.8.8.8")).status == "rate_limited"
    assert client.lookup(parse_ioc("example.com")).status == "rate_limited"
    assert requests_mock.call_count == 1
