from collections.abc import Iterator

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from ci_xray.db import FindingRow, FindingSource, Repository, Scan, ScanStatus, engine
from ci_xray.models import Severity


@pytest.fixture
def session() -> Iterator[Session]:
    """A session inside a transaction that is always rolled back, so tests leave no rows."""
    try:
        conn = engine.connect()
    except OperationalError:
        pytest.skip("Postgres not running (docker compose up -d)")
    tx = conn.begin()
    with Session(bind=conn, join_transaction_mode="create_savepoint") as s:
        yield s
    tx.rollback()
    conn.close()


def make_scan(s: Session, sha: str = "a" * 40) -> Scan:
    repo = s.scalar(select(Repository).where(Repository.owner == "octo",
                                             Repository.name == "demo"))
    if repo is None:
        repo = Repository(owner="octo", name="demo")
        s.add(repo)
    scan = Scan(repository=repo, commit_sha=sha, ruleset_version="2026.11.1")
    s.add(scan)
    s.flush()
    return scan


def test_scan_with_findings_round_trip(session: Session) -> None:
    scan = make_scan(session)
    finding = FindingRow(fingerprint="f" * 64, category="template-injection",
                         severity=Severity.high, file_path=".github/workflows/ci.yml",
                         line=11, title="Untrusted input expanded in a run step")
    finding.sources = [FindingSource(scanner="zizmor", rule_id="template-injection", message="m"),
                       FindingSource(scanner="poutine", rule_id="injection", message="m")]
    scan.findings.append(finding)
    session.flush()
    session.expire_all()

    loaded = session.get(Scan, scan.id)
    assert loaded is not None
    assert loaded.status is ScanStatus.queued
    assert loaded.findings[0].severity is Severity.high
    assert {src.scanner for src in loaded.findings[0].sources} == {"zizmor", "poutine"}


def test_same_repo_commit_and_ruleset_is_one_scan(session: Session) -> None:
    make_scan(session)
    with pytest.raises(IntegrityError):
        make_scan(session)  # the cache key must be unique
