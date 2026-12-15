from .cookies import check_cookies
from .disclosure import check_disclosure
from .headers import check_headers
from .https import check_https

ALL_CHECKS = [check_https, check_headers, check_cookies, check_disclosure]


def lower_keys(headers):
    """Header names are case-insensitive, so compare them in lowercase."""
    return {name.lower(): value for name, value in headers.items()}
