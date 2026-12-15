from urllib.parse import urlparse

from ..findings import Finding, passed


def check_https(result, headers):
    if urlparse(result.final_url).scheme == "https":
        return [passed(
            "https", "https", "Site uses HTTPS",
            "Traffic between visitors and the site is encrypted.",
        )]

    return [Finding(
        "https", "https", "Site is not served over HTTPS", "high",
        "Everything visitors send and receive, including passwords, travels "
        "as plain text. Anyone on the same Wi-Fi can read or change it.",
        "Get a free certificate from Let's Encrypt and redirect all http:// "
        "requests to https://.",
    )]
