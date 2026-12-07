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
    outcome = verify(FILE, ORIGINAL, fixed, "template-injection", line=9, scan=fake_scan)
    return outcome.verified, " ".join(outcome.log)


def test_a_real_fix_is_verified() -> None:
    ok, log = check(GOOD)
    assert ok, log
    assert "1 scanner report(s) before the fix, 0 after" in log


def test_env_expression_in_the_script_is_rejected() -> None:
    assert check(STILL_INJECTABLE) == (False, "'Untrusted input runs as code' in that step: "
                                              "1 scanner report(s) before the fix, 1 after. "
                                              "The problem is still there.")


def test_without_a_step_every_scanner_must_report_less() -> None:
    outcome = verify(FILE, ORIGINAL, STILL_INJECTABLE, "template-injection", scan=fake_scan)
    assert not outcome.verified
    assert outcome.log[0].startswith("'Untrusted input runs as code' in the file:")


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
    outcome = verify(FILE, ORIGINAL, GOOD, "excessive-permissions", scan=fake_scan)
    assert not outcome.verified
    assert "can't be checked" in outcome.log[0]


def test_scanner_failure_is_an_error_not_a_verdict() -> None:
    def broken(root: Path) -> tuple[list[ScannerResult], list[Finding]]:
        return [ScannerResult("zizmor", ok=False, error="timeout after 60s")], []
    with pytest.raises(ScanError, match="timeout"):
        verify(FILE, ORIGINAL, GOOD, "template-injection", scan=broken)


def test_paths_outside_github_are_refused() -> None:
    for bad in ("../../etc/passwd", "/etc/passwd", "src/app.py", ".github/../x.yml"):
        with pytest.raises(ValueError, match="refusing"):
            count_problems(bad, ORIGINAL, fake_scan)


def test_suggest_asks_the_model_and_verifies() -> None:
    reply = f"```yaml\n{GOOD}```\nMoved the title into an env variable."
    outcome = suggest(FakeModel(reply), category="template-injection", file_path=FILE,
                      line=9, content=ORIGINAL, scan=fake_scan, rules=False)
    assert outcome.verified
    assert outcome.explanation == "Moved the title into an env variable."
    assert '+      - run: echo "Thanks for $TITLE"' in outcome.diff


def test_suggest_without_a_yaml_block_is_rejected() -> None:
    outcome = suggest(FakeModel("Sorry, I can't help."), category="template-injection",
                      file_path=FILE, line=9, content=ORIGINAL, scan=fake_scan, rules=False)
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
    for line in (11, None):  # judged on the step, and on the whole file
        assert verify(path, original, good, "template-injection", line).verified
        assert not verify(path, original, bad, "template-injection", line).verified


FAR = "".join(f"# note {n}\n" for n in range(1, 31))  # file lines 10-39


def test_unrelated_changes_are_undone_before_checking() -> None:
    original, good = ORIGINAL + FAR, GOOD + FAR
    model_answer = good.replace("# note 28\n# note 29\n", "")  # also deleted 2 far lines
    outcome = verify(FILE, original, model_answer, "template-injection", line=9,
                     scan=fake_scan)
    assert outcome.verified, outcome.log
    assert outcome.log[0] == "Undid 1 unrelated change(s) away from the problem."
    assert "note 28" not in outcome.diff


def test_only_unrelated_changes_means_nothing_to_check() -> None:
    original = ORIGINAL + FAR
    outcome = verify(FILE, original, original.replace("# note 29\n", ""),
                     "template-injection", line=9, scan=fake_scan)
    assert not outcome.verified
    assert outcome.log[-1] == "Nothing was changed near the problem."


def test_problems_needing_a_person_never_reach_the_model() -> None:
    class Exploding(FakeModel):
        def complete(self, system: str, prompt: str) -> str:
            raise AssertionError("model should not be called")
    outcome = suggest(Exploding(""), category="unpinned-action", file_path=FILE, line=9,
                      content=ORIGINAL, scan=fake_scan, rules=False)
    assert "needs a person" in outcome.log[0]


class ScriptedModel:
    """Gives a fixed sequence of answers and keeps the prompts it was sent."""
    name = "fake/scripted"

    def __init__(self, *replies: str) -> None:
        self.replies, self.prompts = list(replies), list[str]()

    def complete(self, system: str, prompt: str) -> str:
        self.prompts.append(prompt)
        return self.replies.pop(0)


def test_a_rejected_answer_gets_a_second_try_with_the_reason() -> None:
    model = ScriptedModel(f"```yaml\n{STILL_INJECTABLE}```\nfirst",
                          f"```yaml\n{GOOD}```\nsecond")
    outcome = suggest(model, category="template-injection", file_path=FILE, line=9,
                      content=ORIGINAL, scan=fake_scan, rules=False)
    assert outcome.verified
    assert outcome.explanation == "second"
    assert outcome.log[-1] == "Attempt 2 of 2."
    assert "The problem is still there." in model.prompts[1]
    assert "${{ env.TITLE }}" in model.prompts[1]  # the rejected change is shown back


def test_two_rejections_give_up() -> None:
    model = ScriptedModel("no code here", "still no code")
    outcome = suggest(model, category="template-injection", file_path=FILE, line=9,
                      content=ORIGINAL, scan=fake_scan, rules=False)
    assert not outcome.verified
    assert outcome.log == ["The model's reply had no corrected file in it.", "Attempt 2 of 2."]
    assert "(no usable file)" in model.prompts[1]


def test_a_rule_fixes_mechanical_problems_without_the_model() -> None:
    class Exploding(FakeModel):
        def complete(self, system: str, prompt: str) -> str:
            raise AssertionError("model should not be called")
    outcome = suggest(Exploding(""), category="template-injection", file_path=FILE, line=9,
                      content=ORIGINAL, scan=fake_scan)
    assert (outcome.verified, outcome.by) == (True, "rule")
    assert outcome.log[-1] == "Fixed by a built-in rule, not AI."
    assert '"Thanks for ${PULL_REQUEST_TITLE}"' in outcome.diff


def test_permissions_come_back_as_a_short_plan_not_a_whole_file() -> None:
    original = ORIGINAL.replace("permissions:\n  contents: read\n", "permissions: write-all\n")
    model = ScriptedModel("```yaml\npermissions:\n  contents: read\n```\nRead is enough.")
    outcome = suggest(model, category="excessive-permissions", file_path=FILE, line=3,
                      content=original, scan=fake_scan)
    assert outcome.verified, outcome.log
    assert (outcome.by, outcome.explanation) == ("model", "Read is enough.")
    assert "-permissions: write-all\n+permissions:\n+  contents: read" in outcome.diff
    assert "Do not rewrite the" in model.prompts[0]


def test_a_whole_file_instead_of_a_plan_still_works() -> None:
    original = ORIGINAL.replace("permissions:\n  contents: read\n", "permissions: write-all\n")
    model = ScriptedModel(f"```yaml\n{ORIGINAL}```")  # rewrote the file; only its permissions count
    outcome = suggest(model, category="excessive-permissions", file_path=FILE, line=3,
                      content=original, scan=fake_scan)
    assert outcome.verified, outcome.log


def test_a_reply_without_permissions_is_rejected_and_kept_for_diagnosis() -> None:
    original = ORIGINAL.replace("permissions:\n  contents: read\n", "permissions: write-all\n")
    model = ScriptedModel("```yaml\nname: x\n```", "I am not sure.")
    outcome = suggest(model, category="excessive-permissions", file_path=FILE, line=3,
                      content=original, scan=fake_scan)
    assert not outcome.verified
    assert outcome.log[0] == "The model's reply had no usable permissions plan in it."
    assert outcome.reply == "I am not sure."


LOCK = """name: lock
on:
  schedule:
    - cron: '0 1 * * *'
permissions:
  issues: write
  pull-requests: write
jobs:
  lock:
    runs-on: ubuntu-latest
    steps:
      - uses: dessant/lock-threads@v5
"""


def test_a_plan_that_drops_needed_write_access_is_rejected() -> None:
    """What qwen2.5-coder:3b answered on 6 Dec: scanners were happy, the job would fail."""
    model = ScriptedModel(
        "```yaml\npermissions:\n  contents: read\njobs:\n  lock:\n    permissions:\n"
        "      contents: write\n```", "```yaml\npermissions:\n  contents: read\n```")
    outcome = suggest(model, category="excessive-permissions", file_path=FILE, line=6,
                      content=LOCK, scan=fake_scan, rules=False)
    assert not outcome.verified
    assert "takes away write access the workflow uses: issues, pull-requests" in outcome.log[0]
    assert "- lock: uses dessant/lock-threads" in model.prompts[0]  # it was told the jobs
