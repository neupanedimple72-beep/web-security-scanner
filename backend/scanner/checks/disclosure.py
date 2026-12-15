import re

from ..findings import Finding, passed

# headers that only exist to say what software the site runs
REVEALING_HEADERS = ["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]


def check_disclosure(result, headers):
    leaks = []

    server = headers.get("server", "")
    # "nginx" is fine, "nginx/1.18.0" tells attackers exactly which bugs to try
    if re.search(r"\d+\.\d+", server):
        leaks.append(f"Server: {server}")

    for name in REVEALING_HEADERS:
        if name in headers:
            leaks.append(f"{name}: {headers[name]}")

    if not leaks:
        return [passed(
            "disclosure", "disclosure", "No software versions revealed",
            "The site doesn't advertise which software or versions it runs.",
        )]

    return [Finding(
        "disclosure", "disclosure", "Software versions are revealed", "low",
        "The site tells everyone exactly what software it runs, which makes "
        "it easy to look up known vulnerabilities: " + "; ".join(leaks),
        "Hide version numbers, e.g. server_tokens off; in Nginx or "
        "ServerTokens Prod in Apache, and remove X-Powered-By.",
    )]
