import hashlib
import ipaddress

import pytest

from ioc_enricher.detector import IOC, non_public_reason, parse_ioc
from ioc_enricher.security import InputError, MAX_LINE_LENGTH


@pytest.mark.parametrize(("raw", "value", "kind"), [
    (" 8[.]8[.]8[.]8\t", "8.8.8.8", "IPv4"),
    ("2001:4860:4860:0000:0000:0000:0000:8888", "2001:4860:4860::8888", "IPv6"),
    ("hxxp://[2001:4860:4860::8888]/", "2001:4860:4860::8888", "IPv6"),
    ("hxxps[:]//EXAMPLE[.]Com./", "example.com", "domain"),
    ("example[.]com", "example.com", "domain"),
    ("xn--bcher-kva.example", "xn--bcher-kva.example", "domain"),
])
def test_normalization(raw, value, kind):
    assert parse_ioc(raw) == IOC(value, kind)


@pytest.mark.parametrize("algorithm", ["md5", "sha1", "sha256"])
def test_hash_lengths(algorithm):
    digest = hashlib.new(algorithm, b"synthetic test digest", usedforsecurity=False).hexdigest()
    assert parse_ioc(digest.upper()) == IOC(digest, algorithm.upper())


@pytest.mark.parametrize("raw", [
    "", "localhost", "1.2.3.999", "008.8.8.8", "example..com", "bad_name.com",
    "-example.com", "example.com-", "example.com#fragment", "example.com\n", "ex\x1b.com",
    "example.com?secret=1", "http://user@example.com", "example.com:443", "8.8.8.8/32",
    "hxxp://example.com/x", "hxxp://example.com:443/", "[8.8.8.8]", "[example.com]",
    "hxxp://2001:4860:4860::8888/", "fe80::1%eth0", "example.éxample", "a" * 64 + ".com",
    " " * (MAX_LINE_LENGTH + 1),
])
def test_rejects_invalid_iocs(raw):
    with pytest.raises(InputError):
        parse_ioc(raw)


@pytest.mark.parametrize(("raw", "reason"), [
    ("127.0.0.1", "loopback"), ("169.254.1.2", "link-local"), ("10.4.5.6", "private"),
    ("240.0.0.4", "reserved"), ("224.0.0.1", "multicast"), ("100.64.0.1", "non-global"),
    ("0.0.0.0", "unspecified"), ("::1", "loopback"), ("fe80::1", "link-local"),
    ("fd00::1", "private"), ("ff02::1", "multicast"), ("::ffff:10.0.0.4", "private"),
    ("fec0::1", "non-global"), ("192.0.0.8", "special-use"), ("2002:a00:1::", "special-use"),
    ("3fff::42", "special-use"), ("192.88.99.2", "special-use"),
    ("64:ff9b::a00:1", "NAT64"), ("::ffff:224.0.0.1", "multicast"),
])
def test_non_public_addresses(raw, reason):
    assert reason in non_public_reason(parse_ioc(raw))


@pytest.mark.parametrize(("raw", "reason"), [
    ("lookup[.]INTERNAL.", "local-use"), ("local.home.arpa", "local-use"),
    ("router.local", "local-use"), ("db.localhost", "local-use"),
    ("1.0.0.10.in-addr.arpa", "private"), ("1.0.0.127.in-addr.arpa", "loopback"),
    (ipaddress.ip_address("fd00::1").reverse_pointer, "private"),
    ("10.in-addr.arpa", "partial"), ("d.f.ip6.arpa", "partial"),
    ("10.0.0.1.nip.io", "private"), ("node-192-168-1-1.sslip.io", "private"),
    ("c0a80101.nip.io", "private"), ("fd00--1.sslip.io", "private"),
    ("router.fd00--1.nip.io", "unverified"), ("010.0.0.1.sslip.io", "unverified"),
])
def test_local_or_embedded_address_in_domain(raw, reason):
    assert reason in non_public_reason(parse_ioc(raw))


@pytest.mark.parametrize("raw", [
    "8.8.8.8", "192.0.0.9", "2001:4860:4860::8888", "example.com", "notinternal.com",
    "8.8.8.8.in-addr.arpa", ipaddress.ip_address("2001:4860:4860::8888").reverse_pointer,
    "8.8.8.8.nip.io", "08080808.nip.io", "2001-4860-4860--8888.sslip.io",
    "internal.example.com",
])
def test_eligible_indicators(raw):
    assert non_public_reason(parse_ioc(raw)) is None
