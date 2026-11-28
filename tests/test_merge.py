from ci_xray.merge import merge
from ci_xray.models import RawFinding, Severity

CATALOG = {
    "zizmor:template-injection": {"category": "template-injection", "title": "Injection"},
    "poutine:injection": {"category": "template-injection", "title": "Injection"},
}


def raw(scanner: str, rule: str, line: int, sev: Severity) -> RawFinding:
    return RawFinding(scanner=scanner, rule_id=rule, severity=sev,
                      file=".github/workflows/ci.yml", line=line, message="")


def test_same_problem_from_two_scanners_becomes_one() -> None:
    out = merge([raw("zizmor", "template-injection", 13, Severity.high),
                 raw("poutine", "injection", 13, Severity.medium)], CATALOG)
    assert len(out) == 1
    assert out[0].scanners == ["poutine", "zizmor"]
    assert out[0].severity is Severity.high          # worst severity wins


def test_far_apart_lines_stay_separate() -> None:
    out = merge([raw("zizmor", "template-injection", 13, Severity.high),
                 raw("zizmor", "template-injection", 40, Severity.high)], CATALOG)
    assert len(out) == 2


def test_unknown_rule_is_flagged_not_dropped() -> None:
    out = merge([raw("zizmor", "brand-new-audit", 5, Severity.low)], CATALOG)
    assert out[0].category == "uncategorized"


def test_paths_from_different_scanners_match() -> None:
    a = RawFinding(scanner="zizmor", rule_id="template-injection", severity=Severity.high,
                   file="tests/fixtures/repo/.github/workflows/ci.yml", line=13, message="")
    b = raw("poutine", "injection", 13, Severity.medium)
    assert len(merge([a, b], CATALOG)) == 1


def test_same_scanner_neighbours_stay_separate() -> None:
    out = merge([raw("zizmor", "template-injection", 12, Severity.high),
                 raw("zizmor", "template-injection", 13, Severity.high)], CATALOG)
    assert len(out) == 2