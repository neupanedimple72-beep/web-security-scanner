"""
Checks the security headers recommended by the OWASP Secure Headers
Project and the OWASP HTTP Headers Cheat Sheet.
"""

import re
from urllib.parse import urlparse

from ..findings import Finding, passed

SIX_MONTHS = 15552000  # seconds


def check_headers(result, headers):
    is_https = urlparse(result.final_url).scheme == "https"
    findings = []

    if is_https:
        findings.append(_check_hsts(headers.get("strict-transport-security")))
    findings.append(_check_csp(headers.get("content-security-policy")))
    findings.append(_check_framing(headers))
    findings.append(_check_nosniff(headers.get("x-content-type-options")))
    findings.append(_check_referrer(headers.get("referrer-policy")))
    findings.append(_check_permissions(headers.get("permissions-policy")))

    xss = _check_old_xss_header(headers.get("x-xss-protection"))
    if xss:
        findings.append(xss)

    return findings


def _check_hsts(value):
    title = "Strict-Transport-Security (HSTS)"
    if not value:
        return Finding(
            "hsts", "headers", f"{title} is missing", "medium",
            "Without HSTS, a visitor's first request can still go over plain "
            "http, where an attacker can intercept it and keep them off HTTPS.",
            "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        )

    match = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
    max_age = int(match.group(1)) if match else 0
    if max_age < SIX_MONTHS:
        return Finding(
            "hsts", "headers", f"{title} max-age is too short", "low",
            f"The browser only remembers to use HTTPS for {max_age} seconds. "
            "At least six months is recommended.",
            "Set max-age to at least 15552000 (six months), ideally 31536000 (one year).",
        )

    return passed("hsts", "headers", f"{title} is set",
                  "Browsers will always use HTTPS for this site.")


def _check_csp(value):
    if not value:
        return Finding(
            "csp", "headers", "Content-Security-Policy is missing", "medium",
            "CSP tells the browser which scripts are allowed to run. Without "
            "it, an injected script (XSS) runs with nothing to stop it.",
            "Start with: Content-Security-Policy: default-src 'self' "
            "and then allow the extra sources your site really needs.",
        )

    if _allows_unsafe_scripts(value):
        return Finding(
            "csp", "headers", "Content-Security-Policy allows unsafe scripts", "low",
            "The script rules include 'unsafe-inline' or 'unsafe-eval', which "
            "lets injected scripts run and removes most of CSP's protection.",
            "Move inline scripts into separate files, or use nonces or hashes "
            "instead of 'unsafe-inline'.",
        )

    return passed("csp", "headers", "Content-Security-Policy is set",
                  "The browser is told which sources of scripts to trust.")


def parse_csp(value):
    """Turn "default-src 'self'; img-src *" into {"default-src": ["'self'"], ...}."""
    directives = {}
    for part in value.split(";"):
        tokens = part.split()
        if tokens:
            # if a directive appears twice, browsers use the first one
            directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


def _allows_unsafe_scripts(value):
    directives = parse_csp(value)
    # only the script rules matter here; 'unsafe-inline' in style-src
    # (CSS) is far less dangerous. Without script-src, default-src applies.
    sources = directives.get("script-src", directives.get("default-src"))
    if sources is None:
        return False

    if "'unsafe-eval'" in sources:
        return True

    # browsers ignore 'unsafe-inline' when a nonce or hash is also given,
    # sites add it only as a fallback for very old browsers
    has_nonce_or_hash = any(
        s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources
    )
    return "'unsafe-inline'" in sources and not has_nonce_or_hash


def _check_framing(headers):
    csp = headers.get("content-security-policy", "")
    if "frame-ancestors" in csp or headers.get("x-frame-options"):
        return passed("framing", "headers", "Clickjacking protection is set",
                      "Other sites cannot load this page inside a hidden frame.")

    return Finding(
        "framing", "headers", "Clickjacking protection is missing", "medium",
        "Another site could load this page in an invisible frame and trick "
        "visitors into clicking buttons they can't see.",
        "Add: Content-Security-Policy: frame-ancestors 'self' "
        "(or the older X-Frame-Options: DENY).",
    )


def _check_nosniff(value):
    if value and value.strip().lower() == "nosniff":
        return passed("nosniff", "headers", "X-Content-Type-Options is set",
                      "Browsers won't guess file types, so a file can't pretend to be a script.")

    return Finding(
        "nosniff", "headers", "X-Content-Type-Options is missing", "low",
        "Browsers may guess a file's type from its contents, so an uploaded "
        "file could be treated as a script.",
        "Add: X-Content-Type-Options: nosniff",
    )


SAFE_REFERRER = {
    "no-referrer", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin",
}


def _check_referrer(value):
    if value and value.split(",")[-1].strip().lower() in SAFE_REFERRER:
        return passed("referrer", "headers", "Referrer-Policy is set",
                      "Full page addresses aren't leaked to other sites.")

    return Finding(
        "referrer", "headers", "Referrer-Policy is missing or weak", "low",
        "When visitors click a link to another site, the full address of "
        "this page can be sent along, including anything private in it.",
        "Add: Referrer-Policy: strict-origin-when-cross-origin",
    )


def _check_permissions(value):
    if value:
        return passed("permissions", "headers", "Permissions-Policy is set",
                      "The site limits which browser features (camera, location...) can be used.")

    return Finding(
        "permissions", "headers", "Permissions-Policy is missing", "info",
        "This header limits browser features like the camera, microphone "
        "and location. It's good practice but not urgent.",
        "Add, for example: Permissions-Policy: camera=(), microphone=(), geolocation=()",
    )


def _check_old_xss_header(value):
    # X-XSS-Protection is outdated; OWASP now recommends 0 or not setting it
    if value and value.strip().startswith("1"):
        return Finding(
            "xss-header", "headers", "Outdated X-XSS-Protection header", "info",
            "This old browser filter is no longer supported and could even "
            "be abused. Content-Security-Policy does this job now.",
            "Remove the header, or set X-XSS-Protection: 0",
        )
    return None
