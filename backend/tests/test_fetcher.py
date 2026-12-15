import ipaddress

import pytest

from scanner import fetcher, validator
from scanner.fetcher import FetchError, fetch
from scanner.validator import UnsafeURLError


class FakeRawHeaders:
    def __init__(self, cookies):
        self._cookies = cookies

    def getlist(self, name):
        return self._cookies


class FakeResponse:
    def __init__(self, status, headers=None, cookies=None):
        self.status_code = status
        self.headers = headers or {}
        self.raw = type("Raw", (), {"headers": FakeRawHeaders(cookies or [])})()

    @property
    def is_redirect(self):
        return self.status_code in (301, 302, 303, 307, 308)

    def close(self):
        pass


@pytest.fixture(autouse=True)
def dns(monkeypatch):
    real_lookup = validator.resolve_host
    fake_ips = {"good.example": "93.184.215.14", "evil.example": "93.184.215.15"}

    def resolve(hostname):
        if hostname in fake_ips:
            return {ipaddress.ip_address(fake_ips[hostname])}
        return real_lookup(hostname)  # e.g. 127.0.0.1 in the redirect test

    monkeypatch.setattr(validator, "resolve_host", resolve)


def serve(monkeypatch, pages):
    """pages maps a URL to the FakeResponse the site would send."""
    monkeypatch.setattr(fetcher, "_get", lambda url: pages[url])


def test_returns_headers_and_all_cookies(monkeypatch):
    serve(monkeypatch, {
        "https://good.example": FakeResponse(
            200, {"Server": "nginx"}, ["a=1; Secure", "b=2; HttpOnly"]
        ),
    })
    result = fetch("good.example")
    assert result.status_code == 200
    assert result.headers["Server"] == "nginx"
    assert result.set_cookies == ["a=1; Secure", "b=2; HttpOnly"]


def test_follows_safe_redirect(monkeypatch):
    serve(monkeypatch, {
        "http://good.example": FakeResponse(301, {"Location": "https://good.example/"}),
        "https://good.example/": FakeResponse(200),
    })
    result = fetch("http://good.example")
    assert result.final_url == "https://good.example/"
    assert len(result.redirect_chain) == 1


def test_blocks_redirect_to_internal_address(monkeypatch):
    serve(monkeypatch, {
        "https://evil.example": FakeResponse(302, {"Location": "http://127.0.0.1/admin"}),
    })
    with pytest.raises(UnsafeURLError):
        fetch("https://evil.example")


def test_stops_redirect_loops(monkeypatch):
    serve(monkeypatch, {
        "https://good.example": FakeResponse(302, {"Location": "https://good.example"}),
    })
    with pytest.raises(FetchError):
        fetch("https://good.example")
