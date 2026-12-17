import pytest

from scanner.fetcher import FetchResult
from scanner.scan import calculate_score, grade_for, run_checks


def make_result(headers=None, cookies=None, url="https://example.com/"):
    return FetchResult(
        requested_url=url,
        final_url=url,
        status_code=200,
        headers=headers or {},
        set_cookies=cookies or [],
    )


def severity_of(findings, id):
    return next(f.severity for f in findings if f.id == id)


GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=()",
    "Server": "nginx",
}


def test_well_configured_site_gets_full_marks():
    findings = run_checks(make_result(GOOD_HEADERS, ["sid=1; Secure; HttpOnly; SameSite=Lax"]))
    assert all(f.passed for f in findings)
    assert calculate_score(findings) == 100
    assert grade_for(100) == "A+"


def test_header_names_are_case_insensitive():
    lowercase = {k.lower(): v for k, v in GOOD_HEADERS.items()}
    findings = run_checks(make_result(lowercase))
    assert all(f.passed for f in findings)


def test_bare_site_loses_points():
    findings = run_checks(make_result({}))
    assert severity_of(findings, "hsts") == "medium"
    assert severity_of(findings, "csp") == "medium"
    assert severity_of(findings, "framing") == "medium"
    assert severity_of(findings, "nosniff") == "low"
    # 3 medium (30) + 2 low (10); permissions-policy is info only
    assert calculate_score(findings) == 60


def test_plain_http_is_high_and_skips_hsts():
    findings = run_checks(make_result({}, url="http://example.com/"))
    assert severity_of(findings, "https") == "high"
    assert not any(f.id == "hsts" for f in findings)


def test_short_hsts_is_flagged():
    findings = run_checks(make_result({"Strict-Transport-Security": "max-age=300"}))
    assert severity_of(findings, "hsts") == "low"


def test_unsafe_inline_csp_is_flagged():
    findings = run_checks(make_result({"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"}))
    assert severity_of(findings, "csp") == "low"


@pytest.mark.parametrize("csp, flagged", [
    # found by scanning github.com: unsafe-inline only for CSS is fine
    ("default-src 'none'; script-src github.githubassets.com; style-src 'unsafe-inline'", False),
    ("default-src 'self' 'unsafe-inline'", True),           # no script-src, so default-src applies
    ("script-src 'self' 'unsafe-eval'", True),
    ("script-src 'self' 'unsafe-inline' 'nonce-abc123'", False),  # nonce wins
    ("script-src 'self' 'unsafe-inline' 'sha256-xyz='", False),   # so does a hash
    ("img-src *", False),                                   # no script rules at all
])
def test_csp_only_judges_script_rules(csp, flagged):
    findings = run_checks(make_result({"Content-Security-Policy": csp}))
    assert (severity_of(findings, "csp") == "low") == flagged


def test_x_frame_options_counts_as_clickjacking_protection():
    findings = run_checks(make_result({"X-Frame-Options": "DENY"}))
    assert severity_of(findings, "framing") == "pass"


def test_old_xss_header_is_noted():
    findings = run_checks(make_result({"X-XSS-Protection": "1; mode=block"}))
    assert severity_of(findings, "xss-header") == "info"


def test_cookie_flags_are_checked_per_cookie():
    findings = run_checks(make_result(GOOD_HEADERS, [
        "session=abc; Path=/",
        "theme=dark; Secure; HttpOnly; SameSite=Lax",
    ]))
    secure = next(f for f in findings if f.id == "cookie-secure")
    assert "session" in secure.description
    assert "theme" not in secure.description


def test_no_cookies_means_no_cookie_findings():
    findings = run_checks(make_result(GOOD_HEADERS))
    assert not any(f.category == "cookies" for f in findings)


@pytest.mark.parametrize("headers, leaked", [
    ({"Server": "Apache/2.4.41 (Ubuntu)"}, True),
    ({"Server": "nginx"}, False),
    ({"X-Powered-By": "PHP/8.1.2"}, True),
])
def test_version_disclosure(headers, leaked):
    findings = run_checks(make_result({**GOOD_HEADERS, **headers}))
    assert (severity_of(findings, "disclosure") == "low") == leaked


@pytest.mark.parametrize("score, grade", [
    (100, "A+"), (95, "A"), (85, "B"), (70, "C"), (55, "D"), (20, "F"),
])
def test_grades(score, grade):
    assert grade_for(score) == grade


def test_score_never_goes_below_zero():
    from scanner.findings import Finding
    lots = [Finding("x", "headers", "t", "high", "d")] * 10
    assert calculate_score(lots) == 0
