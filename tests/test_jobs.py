from sqlalchemy.orm import Session

from ci_xray.db import Repository, Scan, ScanStatus
from ci_xray.jobs import save_results
from ci_xray.models import Finding, RawFinding, Severity
from ci_xray.runner import ScannerResult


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
