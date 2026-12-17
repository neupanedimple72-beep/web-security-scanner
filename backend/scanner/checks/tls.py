"""
Checks that need their own connection to the site, unlike the header
checks which only read the response we already have:

- the HTTPS certificate: who issued it and when it expires
- the TLS version the connection uses
- whether plain http:// sends visitors on to https://
"""

import socket
import ssl
import time
from urllib.parse import urlparse

from .. import validator
from ..fetcher import FetchError, fetch
from ..findings import Finding, passed

DAY = 24 * 60 * 60
OLD_TLS = {"SSLv3", "TLSv1", "TLSv1.1"}


def get_certificate(hostname):
    """Connect on port 443 and return (certificate, tls_version)."""
    # same SSRF rule as the fetcher: only connect to public addresses.
    # we connect to the IP we checked, so the name can't be switched
    # to a different address in between (DNS rebinding)
    ips = validator.resolve_host(hostname)
    if not ips or not all(validator.is_public_ip(ip) for ip in ips):
        raise validator.UnsafeURLError("Address is not public.")
    ip = str(sorted(ips, key=str)[0])

    context = ssl.create_default_context()
    with socket.create_connection((ip, 443), timeout=5) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as tls:
            return tls.getpeercert(), tls.version()


def _issuer_name(cert):
    for part in cert.get("issuer", ()):
        for key, value in part:
            if key == "organizationName":
                return value
    return "an unknown issuer"


def check_certificate(result, now=None):
    url = urlparse(result.final_url)
    if url.scheme != "https":
        return []  # the https check already covers this

    try:
        cert, version = get_certificate(url.hostname)
    except (OSError, ssl.SSLError, validator.UnsafeURLError):
        return [Finding(
            "certificate", "https", "Could not inspect the certificate", "info",
            "The page loaded, but a separate connection to read the "
            "certificate failed, so its expiry date couldn't be checked.",
        )]

    findings = [_expiry_finding(cert, now or time.time())]

    if version in OLD_TLS:
        findings.append(Finding(
            "tls-version", "https", f"Outdated encryption ({version})", "high",
            f"The connection used {version}, which has known weaknesses and "
            "is no longer supported by modern browsers.",
            "Enable TLS 1.2 and TLS 1.3 on the server and turn off older versions.",
        ))
    else:
        findings.append(passed(
            "tls-version", "https", f"Modern encryption ({version})",
            "The connection uses an up-to-date version of TLS.",
        ))

    return findings


def _expiry_finding(cert, now):
    expires = ssl.cert_time_to_seconds(cert["notAfter"])
    days_left = int((expires - now) // DAY)
    expiry_date = time.strftime("%d %b %Y", time.gmtime(expires))
    issuer = _issuer_name(cert)

    if days_left < 0:
        severity, title = "high", "Certificate has expired"
    elif days_left < 14:
        severity, title = "medium", f"Certificate expires in {days_left} days"
    elif days_left < 30:
        severity, title = "low", f"Certificate expires in {days_left} days"
    else:
        return passed(
            "certificate", "https", "Certificate is valid",
            f"Issued by {issuer}, valid until {expiry_date} ({days_left} days left).",
        )

    return Finding(
        "certificate", "https", title, severity,
        f"Issued by {issuer}, valid until {expiry_date}. When it expires, "
        "browsers show visitors a full-page security warning.",
        "Renew the certificate. With Let's Encrypt, set up automatic "
        "renewal (certbot does this) so it never runs out.",
    )


def check_http_redirect(result):
    """Does http:// send visitors to the secure version of the site?"""
    host = urlparse(result.final_url).hostname

    try:
        http_result = fetch(f"http://{host}")
    except validator.UnsafeURLError:
        return []
    except FetchError:
        # nothing listening on plain http at all, which is also safe
        return [passed(
            "http-redirect", "https", "Plain http is not offered",
            "The site doesn't answer on insecure http, so visitors can't land there.",
        )]

    if urlparse(http_result.final_url).scheme == "https":
        return [passed(
            "http-redirect", "https", "http redirects to https",
            "Visitors who type the address without https are sent to the secure site.",
        )]

    return [Finding(
        "http-redirect", "https", "http does not redirect to https", "medium",
        "Visitors who type the address without https:// stay on the "
        "insecure version, where their traffic can be read.",
        "Redirect every http:// request to https:// with a 301 redirect.",
    )]
