from urllib.parse import urlparse

from ..findings import Finding, passed


def parse_cookie(raw):
    """Turn 'sid=abc; Path=/; Secure' into ('sid', {'path', 'secure'})."""
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0]
    flags = {p.split("=", 1)[0].lower() for p in parts[1:] if p}
    return name, flags


def check_cookies(result, headers):
    if not result.set_cookies:
        return []

    cookies = [parse_cookie(c) for c in result.set_cookies]
    is_https = urlparse(result.final_url).scheme == "https"
    findings = []

    no_secure = [name for name, flags in cookies if "secure" not in flags]
    no_httponly = [name for name, flags in cookies if "httponly" not in flags]
    no_samesite = [name for name, flags in cookies if "samesite" not in flags]

    if is_https and no_secure:
        findings.append(Finding(
            "cookie-secure", "cookies", "Cookies without the Secure flag", "medium",
            f"These cookies can be sent over plain http, where they can be "
            f"stolen: {', '.join(no_secure)}",
            "Add the Secure flag to every cookie.",
        ))

    if no_httponly:
        findings.append(Finding(
            "cookie-httponly", "cookies", "Cookies without the HttpOnly flag", "low",
            f"JavaScript can read these cookies, so an XSS attack could steal "
            f"them: {', '.join(no_httponly)}",
            "Add HttpOnly to any cookie that JavaScript doesn't need, "
            "especially session cookies.",
        ))

    if no_samesite:
        findings.append(Finding(
            "cookie-samesite", "cookies", "Cookies without the SameSite flag", "low",
            f"These cookies may be sent along with requests from other sites, "
            f"which helps CSRF attacks: {', '.join(no_samesite)}",
            "Add SameSite=Lax (or SameSite=Strict for sensitive cookies).",
        ))

    if not findings:
        findings.append(passed(
            "cookies", "cookies", "Cookies are set securely",
            "Every cookie has the Secure, HttpOnly and SameSite flags.",
        ))

    return findings
