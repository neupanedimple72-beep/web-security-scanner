"""
Runs every check on a fetched site and works out the score.

Scoring is loosely based on Mozilla's HTTP Observatory: start at 100
and take points off for each problem, more for serious ones.
"""

from .checks import ALL_CHECKS, NETWORK_CHECKS, lower_keys
from .fetcher import fetch
from .findings import PENALTIES

GRADES = [(100, "A+"), (90, "A"), (80, "B"), (65, "C"), (50, "D"), (0, "F")]


def calculate_score(findings):
    score = 100
    for finding in findings:
        score -= PENALTIES.get(finding.severity, 0)
    return max(score, 0)


def grade_for(score):
    for minimum, grade in GRADES:
        if score >= minimum:
            return grade
    return "F"


def run_checks(result):
    headers = lower_keys(result.headers)
    findings = []
    for check in ALL_CHECKS:
        findings.extend(check(result, headers))
    return findings


def scan(raw_url):
    result = fetch(raw_url)
    findings = run_checks(result)
    for check in NETWORK_CHECKS:
        findings.extend(check(result))
    score = calculate_score(findings)

    return {
        "url": result.final_url,
        "status_code": result.status_code,
        "redirect_chain": result.redirect_chain,
        "score": score,
        "grade": grade_for(score),
        "summary": {
            severity: sum(1 for f in findings if f.severity == severity)
            for severity in ["high", "medium", "low", "info", "pass"]
        },
        "findings": [f.to_dict() for f in findings],
    }
