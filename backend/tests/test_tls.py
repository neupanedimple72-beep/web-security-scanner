import ssl

import pytest

from scanner.checks import tls
from scanner.fetcher import FetchError, FetchResult
from scanner.validator import UnsafeURLError

DAY = 24 * 60 * 60
NOW = ssl.cert_time_to_seconds("Dec 17 12:00:00 2026 GMT")


def make_result(url="https://example.com/"):
    return FetchResult(url, url, 200, {}, [])


def fake_cert(expires="Mar 17 12:00:00 2027 GMT", issuer="Let's Encrypt"):
    return {
        "notAfter": expires,
        "issuer": ((("countryName", "US"),), (("organizationName", issuer),)),
    }


def serve_cert(monkeypatch, cert, version="TLSv1.3"):
    monkeypatch.setattr(tls, "get_certificate", lambda host: (cert, version))


def find(findings, id):
    return next(f for f in findings if f.id == id)


def test_valid_certificate_passes(monkeypatch):
    serve_cert(monkeypatch, fake_cert())
    findings = tls.check_certificate(make_result(), now=NOW)
    cert = find(findings, "certificate")
    assert cert.passed
    assert "Let's Encrypt" in cert.description
    assert "17 Mar 2027" in cert.description


@pytest.mark.parametrize("expires, severity", [
    ("Dec 10 12:00:00 2026 GMT", "high"),    # already expired
    ("Dec 24 12:00:00 2026 GMT", "medium"),  # 7 days left
    ("Jan 06 12:00:00 2027 GMT", "low"),     # 20 days left
    ("Feb 17 12:00:00 2027 GMT", "pass"),    # 62 days left
])
def test_expiry_warnings(monkeypatch, expires, severity):
    serve_cert(monkeypatch, fake_cert(expires))
    findings = tls.check_certificate(make_result(), now=NOW)
    assert find(findings, "certificate").severity == severity


@pytest.mark.parametrize("version, severity", [
    ("TLSv1.3", "pass"),
    ("TLSv1.2", "pass"),
    ("TLSv1.1", "high"),
    ("TLSv1", "high"),
])
def test_tls_version(monkeypatch, version, severity):
    serve_cert(monkeypatch, fake_cert(), version)
    findings = tls.check_certificate(make_result(), now=NOW)
    assert find(findings, "tls-version").severity == severity


def test_http_site_skips_certificate_check(monkeypatch):
    serve_cert(monkeypatch, fake_cert())
    assert tls.check_certificate(make_result("http://example.com/"), now=NOW) == []


def test_connection_failure_is_only_info(monkeypatch):
    def fail(host):
        raise OSError("connection refused")
    monkeypatch.setattr(tls, "get_certificate", fail)
    findings = tls.check_certificate(make_result(), now=NOW)
    assert find(findings, "certificate").severity == "info"


def test_certificate_check_refuses_internal_address():
    # the real get_certificate, pointed at a name that resolves to 127.0.0.1
    with pytest.raises(UnsafeURLError):
        tls.get_certificate("localhost")


def fake_http(monkeypatch, final_url=None, error=None):
    def fetch(url):
        if error:
            raise error
        return FetchResult(url, final_url, 200, {}, [])
    monkeypatch.setattr(tls, "fetch", fetch)


def test_http_redirecting_to_https_passes(monkeypatch):
    fake_http(monkeypatch, final_url="https://example.com/")
    assert find(tls.check_http_redirect(make_result()), "http-redirect").passed


def test_http_staying_on_http_is_flagged(monkeypatch):
    fake_http(monkeypatch, final_url="http://example.com/")
    finding = find(tls.check_http_redirect(make_result()), "http-redirect")
    assert finding.severity == "medium"


def test_no_http_at_all_is_fine(monkeypatch):
    fake_http(monkeypatch, error=FetchError("refused"))
    assert find(tls.check_http_redirect(make_result()), "http-redirect").passed
