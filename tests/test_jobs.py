import shutil
import uuid
from pathlib import Path

import pytest
from sqlalchemy import delete
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from ci_xray import jobs
from ci_xray.db import (
    FindingRow,
    FixStatus,
    FixSuggestion,
    Repository,
    Scan,
    ScanStatus,
    SessionLocal,
)
from ci_xray.fetch import read_repo_file
from ci_xray.jobs import save_fix, save_results
from ci_xray.models import Finding, RawFinding, Severity
from ci_xray.runner import ScannerResult
from ci_xray.verify import Outcome

SCANNERS = ("zizmor", "poutine", "actionlint", "gitleaks")


def new_scan(s: Session) -> Scan:
    scan = Scan(repository=Repository(owner="octo", name="jobs"), commit_sha="b" * 40,
                ruleset_version="2026.11.1")
    s.add(scan)
    s.flush()
    return scan


def one_finding() -> Finding:
    src = RawFinding(scanner="zizmor", rule_id="excessive-permissions", severity=Severity.high,
                     file=".github/workflows/ci.yml", line=5, message="write-all")
    return Finding(fingerprint="e" * 64, category="excessive-permissions",
                   severity=Severity.high, file=src.file, line=5,
                   title="Token has more permissions than needed", sources=[src])


def test_all_scanners_ok_gives_a_grade(session: Session) -> None:
    scan = new_scan(session)
    results = [ScannerResult(name, ok=True, duration_ms=10)
               for name in ("zizmor", "poutine", "actionlint", "gitleaks")]
    save_results(scan, results, [one_finding()])
    session.flush()
    assert (scan.status, scan.score, scan.grade) == (ScanStatus.done, 90, "A")
    assert scan.findings[0].sources[0].scanner == "zizmor"
    assert len(scan.scanner_runs) == 4


def test_a_failed_scanner_means_no_grade(session: Session) -> None:
    scan = new_scan(session)
    results = [ScannerResult("zizmor", ok=True, duration_ms=10),
               ScannerResult("gitleaks", ok=False, error="timeout after 60s")]
    save_results(scan, results, [one_finding()])
    session.flush()
    assert scan.status is ScanStatus.failed
    assert scan.grade is None
    assert scan.error == "scanner failed: gitleaks"


# --- AI fixes -----------------------------------------------------------------------

FIXTURE = Path(__file__).parent / "fixtures/repo/.github/workflows/title-injection.yml"
GOOD_FIX = FIXTURE.read_text().replace(
    '${{ github.event.pull_request.title }}"',
    '$TITLE"\n        env:\n          TITLE: ${{ github.event.pull_request.title }}')


class CountingModel:
    name = "fake/counting"

    def __init__(self) -> None:
        self.calls = 0

    def complete(self, system: str, prompt: str) -> str:
        self.calls += 1
        return f"```yaml\n{GOOD_FIX}```\nUsed an env variable."


def test_save_fix_records_the_verdict(session: Session) -> None:
    scan = new_scan(session)
    save_results(scan, [ScannerResult("zizmor", ok=True)], [one_finding()])
    session.flush()
    fix = FixSuggestion(finding_id=scan.findings[0].id, model="fake/m",
                        prompt_version="t", fingerprint="e" * 64)
    session.add(fix)
    save_fix(fix, Outcome(False, "diff", "why", ["still there", "really"]))
    session.flush()
    assert (fix.status, fix.log) == (FixStatus.rejected, "still there\nreally")


def test_symlinks_out_of_the_clone_are_refused(tmp_path: Path) -> None:
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ok.yml").write_text("name: ok\n")
    (wf / "evil.yml").symlink_to("/etc/passwd")
    assert read_repo_file(tmp_path, ".github/workflows/ok.yml") == "name: ok\n"
    with pytest.raises(ValueError, match="outside the repository"):
        read_repo_file(tmp_path, ".github/workflows/evil.yml")


@pytest.mark.skipif(not all(shutil.which(s) for s in SCANNERS),
                    reason="needs all four scanners installed")
def test_fix_job_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    """Request, run and verify a fix against Postgres, with the real scanners and a fake
    clone. Then a second identical finding reuses the answer."""
    try:
        SessionLocal().connection().close()
    except OperationalError:
        pytest.skip("Postgres not running (docker compose up -d)")
    model = CountingModel()
    monkeypatch.setattr(jobs, "fix_model", lambda: model)

    def fake_clone(owner: str, repo: str, dest: Path, ref: str = "HEAD") -> str:
        (dest / ".github/workflows").mkdir(parents=True)
        shutil.copy(FIXTURE, dest / ".github/workflows/title-injection.yml")
        return ref
    monkeypatch.setattr(jobs, "sparse_clone", fake_clone)

    owner = f"fixtest-{uuid.uuid4().hex[:8]}"
    with SessionLocal.begin() as s:
        repo = Repository(owner=owner, name="demo")
        ids = []
        for sha in ("1" * 40, "2" * 40):  # two scans of an unchanged file
            finding = FindingRow(fingerprint="f" * 64, category="template-injection",
                                 severity=Severity.high, line=11, title="injection",
                                 file_path=".github/workflows/title-injection.yml")
            s.add(Scan(repository=repo, commit_sha=sha, ruleset_version="t",
                       findings=[finding]))
            s.flush()
            ids.append(finding.id)
        extra = FindingRow(scan_id=finding.scan_id, fingerprint="u" * 64, line=3,
                           category="unpinned-action", severity=Severity.high,
                           title="unpinned", file_path=finding.file_path)
        s.add(extra)
        s.flush()
        unpinned = extra.id
    try:
        with pytest.raises(ValueError, match="no AI fix"):
            jobs.request_fix(unpinned, enqueue=False)  # pinning needs a real SHA, not a model
        first, created = jobs.request_fix(ids[0], enqueue=False)
        assert created
        assert jobs.request_fix(ids[0], enqueue=False) == (first, False)
        jobs.run_fix(first, model)
        second, _ = jobs.request_fix(ids[1], enqueue=False)
        jobs.run_fix(second, model)
        with SessionLocal() as s:
            a, b = s.get(FixSuggestion, first), s.get(FixSuggestion, second)
            assert a is not None and b is not None
            assert a.status is FixStatus.verified, (a.error, a.log)
            assert a.diff is not None and "${PULL_REQUEST_TITLE}" in a.diff
            assert a.log is not None and "built-in rule" in a.log
            assert (b.status, b.diff) == (a.status, a.diff)
            assert b.log is not None and "Reused" in b.log
        assert model.calls == 0  # a mechanical fix: the rule did it, not the model
    finally:
        with SessionLocal.begin() as s:
            s.execute(delete(Repository).where(Repository.owner == owner))
