"""Normalize and classify indicators before a provider lookup."""

import ipaddress
import re
from dataclasses import dataclass

from .security import InputError, validate_line_length

HASH_KINDS = {32: "MD5", 40: "SHA1", 64: "SHA256"}
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
WEB_SCHEME = re.compile(r"(?:https?|hxxps?)(?::|\[:\])//", re.I | re.ASCII)
# Supplement older Python releases with entries from the IANA special-purpose registries.
IPV4_PROTOCOL_ASSIGNMENTS = ipaddress.ip_network("192.0.0.0/24")
IPV4_GLOBAL_EXCEPTIONS = {ipaddress.ip_address("192.0.0.9"), ipaddress.ip_address("192.0.0.10")}
DEPRECATED_6TO4_RELAY = ipaddress.ip_network("192.88.99.0/24")
WELL_KNOWN_NAT64 = ipaddress.ip_network("64:ff9b::/96")
IPV6_SPECIAL_RANGES = tuple(ipaddress.ip_network(prefix) for prefix in (
    "64:ff9b:1::/48", "100:0:0:1::/64", "2002::/16", "3fff::/20", "5f00::/16",
))
LOCAL_SUFFIXES = ("local", "localhost", "internal", "home.arpa")
ADDRESS_DNS_SUFFIXES = (".nip.io", ".sslip.io")


@dataclass(frozen=True)
class IOC:
    value: str
    kind: str

    @property
    def is_ip(self) -> bool:
        return self.kind in ("IPv4", "IPv6")


def parse_ioc(raw: str) -> IOC:
    validate_line_length(raw)
    text = raw.strip(" \t")
    if not text.isascii() or not text.isprintable():
        raise InputError("Invalid IOC. Expected an IP address, domain or supported hash.")
    text = text.lower().replace("[.]", ".")
    scheme = WEB_SCHEME.match(text)
    if scheme:
        text = text[scheme.end():].removesuffix("/")
    bracketed = text.startswith("[") and text.endswith("]")
    if bracketed:
        text = text[1:-1]

    if "%" not in text and (not scheme or bracketed or ":" not in text):
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            pass
        else:
            if not bracketed or address.version == 6:
                return IOC(str(address), f"IPv{address.version}")

    if not bracketed:
        if not scheme and len(text) in HASH_KINDS and re.fullmatch(r"[0-9a-f]+", text):
            return IOC(text, HASH_KINDS[len(text)])
        domain = text.removesuffix(".")
        labels = domain.split(".")
        if (len(domain) <= 253 and len(labels) >= 2 and labels[-1][:1].isalpha()
                and all(DOMAIN_LABEL.fullmatch(label) for label in labels)):
            return IOC(domain, "domain")
    raise InputError("Invalid IOC. Expected an IP address, domain or supported hash.")


def _ip_reason(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return _ip_reason(address.ipv4_mapped)
        if address in WELL_KNOWN_NAT64:
            reason = _ip_reason(ipaddress.IPv4Address(address.packed[-4:]))
            if reason:
                return f"NAT64 address containing a {reason}"
    if address.is_loopback:
        return "loopback IP address"
    if address.is_link_local:
        return "link-local IP address"
    if address.is_unspecified:
        return "unspecified IP address"
    if address.is_multicast:
        return "multicast IP address"
    if address.is_reserved:
        return "reserved IP address"
    special_use = (
        (address in IPV4_PROTOCOL_ASSIGNMENTS and address not in IPV4_GLOBAL_EXCEPTIONS)
        or address in DEPRECATED_6TO4_RELAY
        or any(address in network for network in IPV6_SPECIAL_RANGES)
    )
    if address.is_private or special_use:
        return "private or special-use IP address"
    if not address.is_global or getattr(address, "is_site_local", False):
        return "non-global IP address"
    return None


def _reverse_dns_reason(labels: list[str]) -> str | None:
    parts = labels[:-2]
    try:
        if labels[-2] == "in-addr":
            address = ipaddress.IPv4Address(".".join(reversed(parts)))
        else:
            if len(parts) != 32 or not all(re.fullmatch(r"[0-9a-f]", part) for part in parts):
                return "partial or nonstandard reverse DNS name"
            address = ipaddress.IPv6Address(int("".join(reversed(parts)), 16))
    except ipaddress.AddressValueError:
        return "partial or nonstandard reverse DNS name"
    reason = _ip_reason(address)
    return f"reverse DNS name for a {reason}" if reason else None


def _address_dns_reason(host: str) -> str | None:
    """Allow an unambiguous public literal in these address-encoding DNS zones."""
    if re.fullmatch(r"[0-9a-f]{8}", host):
        address = ipaddress.IPv4Address(bytes.fromhex(host))
    else:
        for candidate in (host.replace("-", "."), host.replace("-", ":")):
            try:
                address = ipaddress.ip_address(candidate)
                break
            except ValueError:
                continue
        else:
            return "unverified address-encoding DNS name"
    reason = _ip_reason(address)
    return f"domain name containing a {reason}" if reason else None


def non_public_reason(ioc: IOC) -> str | None:
    """Check the canonical indicator locally, without performing DNS lookups."""
    if ioc.is_ip:
        return _ip_reason(ipaddress.ip_address(ioc.value))
    if ioc.kind != "domain":
        return None
    if any(ioc.value == zone or ioc.value.endswith("." + zone) for zone in LOCAL_SUFFIXES):
        return "local-use domain name"
    labels = ioc.value.split(".")
    if labels[-2:] in (["in-addr", "arpa"], ["ip6", "arpa"]):
        return _reverse_dns_reason(labels)

    # Dynamic DNS hostnames commonly include a dotted or hyphenated IPv4 literal.
    labels = ioc.value.replace("-", ".").split(".")
    for start in range(len(labels) - 3):
        octets = labels[start:start + 4]
        if all(part.isdecimal() and len(part) <= 3 for part in octets):
            try:
                address = ipaddress.IPv4Address(".".join(octets))
            except ipaddress.AddressValueError:
                continue
            reason = _ip_reason(address)
            if reason:
                return f"domain name containing a {reason}"
    if ioc.value.endswith(ADDRESS_DNS_SUFFIXES):
        host = ioc.value.rsplit(".", 2)[0]
        return _address_dns_reason(host)
    return None
