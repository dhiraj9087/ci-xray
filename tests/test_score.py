from ci_xray.models import Finding, Severity
from ci_xray.score import score


def finding(category: str, sev: Severity) -> Finding:
    return Finding(fingerprint="x", category=category, severity=sev,
                   file=".github/workflows/ci.yml", line=1, title="t", sources=[])


def test_clean_repo_gets_a() -> None:
    assert score([]) == (100, "A")


def test_one_high_finding_costs_ten_points() -> None:
    assert score([finding("excessive-permissions", Severity.high)]) == (90, "A")


def test_one_category_cannot_cost_more_than_forty() -> None:
    many = [finding("unpinned-action", Severity.high)] * 20     # 200 points uncapped
    assert score(many) == (60, "C")


def test_lint_counts_half() -> None:
    assert score([finding("lint", Severity.low)] * 4) == (98, "A")


def test_any_critical_caps_grade_at_c() -> None:
    points, grade = score([finding("hardcoded-secret", Severity.critical)])
    assert points == 75
    assert grade == "C"