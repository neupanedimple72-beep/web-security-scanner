"""
Checks that a URL is safe for our server to request.

The scanner fetches whatever URL a user types in, which makes it a
target for SSRF: someone could ask it to fetch http://localhost/admin
or a cloud metadata address and use our server to reach places they
can't. So before any request goes out, the URL has to pass here.
"""

import ipaddress
import socket
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443}


class UnsafeURLError(ValueError):
    """Raised when a URL should not be fetched."""


def normalise_url(raw_url):
    url = raw_url.strip()
    if not url:
        raise UnsafeURLError("Please enter a URL.")
    # people usually type "example.com", not "https://example.com"
    if "://" not in url:
        url = "https://" + url
    return url


def resolve_host(hostname):
    """Return every IP address the hostname points to."""
    try:
        results = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        raise UnsafeURLError(f"Could not find the website '{hostname}'.")
    return {ipaddress.ip_address(r[4][0]) for r in results}


def is_public_ip(ip):
    # an IPv6 address can hide an IPv4 one inside it (::ffff:127.0.0.1)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    # is_global is False for private, loopback, link-local (which
    # includes 169.254.169.254, the cloud metadata address) and reserved
    return ip.is_global


def validate_url(raw_url):
    """Return the cleaned-up URL, or raise UnsafeURLError."""
    url = normalise_url(raw_url)
    parsed = urlparse(url)

    if parsed.scheme not in ALLOWED_SCHEMES:
        raise UnsafeURLError("Only http and https URLs can be scanned.")

    if not parsed.hostname:
        raise UnsafeURLError("That doesn't look like a valid URL.")

    if parsed.username or parsed.password:
        raise UnsafeURLError("URLs containing a username or password are not allowed.")

    try:
        port = parsed.port
    except ValueError:
        raise UnsafeURLError("The port number in that URL is not valid.")
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    if port not in ALLOWED_PORTS:
        raise UnsafeURLError("Only the standard web ports (80 and 443) can be scanned.")

    # check where the name actually points, not just what it looks like:
    # "2130706433" and "localtest.me" both lead to 127.0.0.1
    for ip in resolve_host(parsed.hostname):
        if not is_public_ip(ip):
            raise UnsafeURLError("That address points to a private or internal network.")

    return url
