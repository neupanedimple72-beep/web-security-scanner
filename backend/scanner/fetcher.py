"""
Makes one normal request to a website, the same way a visitor's
browser would, and keeps the parts the security checks need.

Redirects are followed by hand rather than by requests, so every
new location goes through validate_url() too. Otherwise a public
site could simply redirect us to http://127.0.0.1.
"""

from dataclasses import dataclass, field
from urllib.parse import urljoin

import requests

from .validator import UnsafeURLError, validate_url

MAX_REDIRECTS = 5
TIMEOUT = (5, 10)  # seconds to connect, seconds to wait for a response
USER_AGENT = "WebSecurityScanner/0.1 (passive header check)"


class FetchError(Exception):
    """Raised when the website could not be reached."""


@dataclass
class FetchResult:
    requested_url: str
    final_url: str
    status_code: int
    headers: dict
    set_cookies: list
    redirect_chain: list = field(default_factory=list)


def _get(url):
    try:
        return requests.get(
            url,
            allow_redirects=False,
            timeout=TIMEOUT,
            stream=True,  # we only need headers, so don't download the page
            headers={"User-Agent": USER_AGENT},
        )
    except requests.exceptions.SSLError:
        raise FetchError("The website's HTTPS certificate could not be verified.")
    except requests.exceptions.Timeout:
        raise FetchError("The website took too long to respond.")
    except requests.exceptions.RequestException:
        raise FetchError("Could not connect to the website.")


def fetch(raw_url):
    url = validate_url(raw_url)
    requested_url = url
    chain = []

    for _ in range(MAX_REDIRECTS + 1):
        response = _get(url)
        # a site can send several Set-Cookie headers, and a normal dict
        # would merge them, so read them from the raw response instead
        cookies = response.raw.headers.getlist("Set-Cookie")
        response.close()

        if not response.is_redirect:
            return FetchResult(
                requested_url=requested_url,
                final_url=url,
                status_code=response.status_code,
                headers=dict(response.headers),
                set_cookies=cookies,
                redirect_chain=chain,
            )

        chain.append({"from": url, "status": response.status_code})
        location = response.headers.get("Location", "")
        url = validate_url(urljoin(url, location))

    raise FetchError(f"The website redirected more than {MAX_REDIRECTS} times.")


__all__ = ["fetch", "FetchResult", "FetchError", "UnsafeURLError"]
