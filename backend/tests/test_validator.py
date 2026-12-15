import ipaddress

import pytest

from scanner import validator
from scanner.validator import UnsafeURLError, validate_url


def fake_dns(mapping):
    """Pretend DNS lookup, so the tests don't need the internet."""
    def resolve(hostname):
        if hostname not in mapping:
            raise UnsafeURLError("not found")
        return {ipaddress.ip_address(mapping[hostname])}
    return resolve


@pytest.fixture
def dns(monkeypatch):
    monkeypatch.setattr(validator, "resolve_host", fake_dns({
        "example.com": "93.184.215.14",
        "sneaky.example": "127.0.0.1",
        "internal.example": "10.0.0.5",
        "metadata.example": "169.254.169.254",
        "mapped.example": "::ffff:127.0.0.1",
    }))


def test_adds_https_when_missing(dns):
    assert validate_url("example.com") == "https://example.com"


def test_accepts_normal_public_site(dns):
    assert validate_url("http://example.com/page") == "http://example.com/page"


@pytest.mark.parametrize("url", [
    "file:///etc/passwd",
    "ftp://example.com",
    "gopher://example.com",
])
def test_rejects_other_schemes(dns, url):
    with pytest.raises(UnsafeURLError):
        validate_url(url)


def test_rejects_non_web_port(dns):
    with pytest.raises(UnsafeURLError):
        validate_url("http://example.com:8080")


def test_rejects_credentials_in_url(dns):
    with pytest.raises(UnsafeURLError):
        validate_url("https://admin:secret@example.com")


@pytest.mark.parametrize("host", [
    "sneaky.example",     # public-looking name, loopback IP
    "internal.example",   # private network
    "metadata.example",   # cloud metadata address
    "mapped.example",     # IPv4 hidden inside IPv6
])
def test_rejects_names_pointing_inside(dns, host):
    with pytest.raises(UnsafeURLError):
        validate_url(f"https://{host}")


# these use real lookups, but only for addresses that never leave the machine
@pytest.mark.parametrize("url", [
    "http://localhost",
    "http://127.0.0.1",
    "http://2130706433",   # 127.0.0.1 written as one number
    "http://[::1]",
    "http://192.168.1.1",
])
def test_rejects_internal_addresses(url):
    with pytest.raises(UnsafeURLError):
        validate_url(url)


def test_rejects_empty_input():
    with pytest.raises(UnsafeURLError):
        validate_url("   ")
