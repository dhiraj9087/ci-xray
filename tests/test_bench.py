import shutil

import pytest

from ci_xray.bench import CASES, Result, case_problems, distinct, summary
from ci_xray.codefix import apply_plan, parse_plan
from ci_xray.models import Finding, Severity
from ci_xray.verify import verify

SCANNERS = ("zizmor", "poutine", "actionlint", "gitleaks")
needs_scanners = pytest.mark.skipif(not all(shutil.which(s) for s in SCANNERS),
                                    reason="needs all four scanners installed")


def finding(category: str, line: int, file: str = ".github/workflows/a.yml") -> Finding:
    return Finding(fingerprint=f"{category}{line}", category=category,
                   severity=Severity.high, file=file, line=line, title="t", sources=[])


def test_one_attempt_per_kind_of_problem_per_file() -> None:
    picked = distinct([finding("template-injection", 12), finding("template-injection", 11),
                       finding("excessive-permissions", 5), finding("unpinned-action", 9),
                       finding("template-injection", 3, ".github/workflows/b.yml")])
    assert [(f.file[-5:], f.category, f.line) for f in picked] == [
        ("a.yml", "excessive-permissions", 5), ("a.yml", "template-injection", 11),
        ("b.yml", "template-injection", 3)]


def test_summary_counts_per_category() -> None:
    results = [Result("a", "template-injection", 1, True, 2.0, [], by="rule"),
               Result("b", "template-injection", 1, False, 4.0, []),
               Result("c", "credential-persistence", 1, True, 3.0, [], by="model")]
    s = summary(results)
    assert (s["passed"], s["total"], s["rate"], s["median_seconds"]) == (2, 3, 0.67, 3.0)
    assert s["by_category"] == {"credential-persistence": "1/1", "template-injection": "1/2"}
    assert s["passed_by"] == {"rule": 1, "model": 1}


@needs_scanners
def test_every_case_has_a_problem_and_its_reference_fix_verifies() -> None:
    """A low benchmark score must mean the model failed, never that a case is unfixable."""
    problems = case_problems()
    cases = {p.case for p in problems}
    assert cases == {p.name for p in CASES.glob("*.yml")}
    for p in problems:
        reference = (CASES.parent / "after" / p.case).read_text()
        outcome = verify(p.file_path, p.content, reference, p.category, p.line)
        assert outcome.verified, (p.case, p.category, outcome.log)
        assert p.messages, p.case  # the scanners' own words go into the prompt


PLANS = {  # what a good model should answer for each permissions case
    "lock-threads.yml": "permissions:\n  contents: read\njobs:\n  lock:\n    permissions:\n"
                        "      issues: write\n      pull-requests: write\n",
    "release-two-jobs.yml": "permissions:\n  contents: read\njobs:\n  publish:\n"
                            "    permissions:\n      contents: write\n",
    "write-all.yml": "permissions:\n  contents: read\n",
}


@needs_scanners
def test_every_permissions_case_can_be_solved_with_a_plan() -> None:
    problems = [p for p in case_problems() if p.category == "excessive-permissions"]
    assert {p.case for p in problems} == set(PLANS)
    for p in problems:
        plan = parse_plan(PLANS[p.case])
        assert plan is not None
        fixed = apply_plan(p.content, plan)
        assert fixed is not None
        outcome = verify(p.file_path, p.content, fixed, p.category, p.line)
        assert outcome.verified, (p.case, outcome.log)
