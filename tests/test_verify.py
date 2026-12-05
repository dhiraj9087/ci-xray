import shutil
from pathlib import Path

import pytest

from ci_xray.models import Finding, Severity
from ci_xray.runner import ScannerResult
from ci_xray.verify import ScanError, count_problems, suggest, verify

FILE = ".github/workflows/greet.yml"
FIXTURE = Path(__file__).parent / "fixtures/repo/.github/workflows/title-injection.yml"
SCANNERS = ("zizmor", "poutine", "actionlint", "gitleaks")

ORIGINAL = """name: greet
on: pull_request
permissions:
  contents: read
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Thanks for ${{ github.event.pull_request.title }}"
"""
GOOD = ORIGINAL.replace('${{ github.event.pull_request.title }}"', '$TITLE"\n'
                        "        env:\n"
                        "          TITLE: ${{ github.event.pull_request.title }}")
# What qwen2.5-coder:3b answered on 5 Dec: looks right, but GitHub still pastes the
# title into the script, because ${{ env.TITLE }} is expanded before the shell runs.
STILL_INJECTABLE = GOOD.replace('"Thanks for $TITLE"', '"Thanks for ${{ env.TITLE }}"')


def fake_scan(root: Path) -> tuple[list[ScannerResult], list[Finding]]:
    """A stand-in for the four scanners that understands just two problems."""
    findings = []
    for path in root.rglob("*.yml"):
        rel = str(path.relative_to(root))
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if "run:" in line and "${{" in line:
                findings.append(Finding(fingerprint=f"t{n}", category="template-injection",
                                        severity=Severity.high, file=rel, line=n,
                                        title="injection", sources=[]))
            if "write-all" in line:
                findings.append(Finding(fingerprint=f"p{n}", category="excessive-permissions",
                                        severity=Severity.high, file=rel, line=n,
                                        title="permissions", sources=[]))
    return [ScannerResult("fake", ok=True)], findings


class FakeModel:
    name = "fake/model"

    def __init__(self, reply: str) -> None:
        self.reply = reply

    def complete(self, system: str, prompt: str) -> str:
        return self.reply


def check(fixed: str) -> tuple[bool, str]:
    outcome = verify(FILE, ORIGINAL, fixed, "template-injection", fake_scan)
    return outcome.verified, " ".join(outcome.log)


def test_a_real_fix_is_verified() -> None:
    ok, log = check(GOOD)
    assert ok, log
    assert "reported 1 time(s) before, 0 after" in log


def test_env_expression_in_the_script_is_rejected() -> None:
    assert check(STILL_INJECTABLE) == (False, "'Untrusted input runs as code': reported 1 "
                                              "time(s) before, 1 after. The problem is still "
                                              "there.")


def test_a_fix_that_adds_a_problem_is_rejected() -> None:
    ok, log = check(GOOD.replace("contents: read", "write-all"))
    assert not ok
    assert "adds new problems: Token has more permissions than it needs" in log


@pytest.mark.parametrize(("fixed", "reason"), [
    (ORIGINAL, "unchanged"),
    (GOOD + "".join(f"# filler {n}\n" for n in range(40)), "at most 40"),
    (GOOD + "  bad: [unclosed\n", "not valid YAML"),
    ("just a string\n", "not a workflow"),
])
def test_cheap_checks_reject_before_scanning(fixed: str, reason: str) -> None:
    ok, log = check(fixed)
    assert not ok
    assert reason in log


def test_problem_not_reproducible_on_its_own_is_rejected() -> None:
    outcome = verify(FILE, ORIGINAL, GOOD, "excessive-permissions", fake_scan)
    assert not outcome.verified
    assert "can't be checked" in outcome.log[0]


def test_scanner_failure_is_an_error_not_a_verdict() -> None:
    def broken(root: Path) -> tuple[list[ScannerResult], list[Finding]]:
        return [ScannerResult("zizmor", ok=False, error="timeout after 60s")], []
    with pytest.raises(ScanError, match="timeout"):
        verify(FILE, ORIGINAL, GOOD, "template-injection", broken)


def test_paths_outside_github_are_refused() -> None:
    for bad in ("../../etc/passwd", "/etc/passwd", "src/app.py", ".github/../x.yml"):
        with pytest.raises(ValueError, match="refusing"):
            count_problems(bad, ORIGINAL, fake_scan)


def test_suggest_asks_the_model_and_verifies() -> None:
    reply = f"```yaml\n{GOOD}```\nMoved the title into an env variable."
    outcome = suggest(FakeModel(reply), category="template-injection", file_path=FILE,
                      line=9, content=ORIGINAL, scan=fake_scan)
    assert outcome.verified
    assert outcome.explanation == "Moved the title into an env variable."
    assert '+      - run: echo "Thanks for $TITLE"' in outcome.diff


def test_suggest_without_a_yaml_block_is_rejected() -> None:
    outcome = suggest(FakeModel("Sorry, I can't help."), category="template-injection",
                      file_path=FILE, line=9, content=ORIGINAL, scan=fake_scan)
    assert not outcome.verified
    assert "no corrected file" in outcome.log[0]


def test_huge_files_never_reach_the_model() -> None:
    class Exploding(FakeModel):
        def complete(self, system: str, prompt: str) -> str:
            raise AssertionError("model should not be called")
    outcome = suggest(Exploding(""), category="template-injection", file_path=FILE,
                      line=9, content="#" * 31_000, scan=fake_scan)
    assert "too big" in outcome.log[0]


@pytest.mark.skipif(not all(shutil.which(s) for s in SCANNERS),
                    reason="needs all four scanners installed")
def test_real_scanners_reject_the_env_expression_fix() -> None:
    original = FIXTURE.read_text()
    path = ".github/workflows/title-injection.yml"
    good = original.replace('${{ github.event.pull_request.title }}"', '$TITLE"\n'
                            "        env:\n"
                            "          TITLE: ${{ github.event.pull_request.title }}")
    bad = good.replace('"Thanks for $TITLE"', '"Thanks for ${{ env.TITLE }}"')
    assert verify(path, original, good, "template-injection").verified
    assert not verify(path, original, bad, "template-injection").verified
