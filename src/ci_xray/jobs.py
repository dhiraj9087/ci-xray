import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path

from redis import Redis
from rq import Queue
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ci_xray.config import settings
from ci_xray.db import (
    FindingRow,
    FindingSource,
    Repository,
    Scan,
    ScannerRun,
    ScanStatus,
    SessionLocal,
)
from ci_xray.fetch import head_sha, sparse_clone
from ci_xray.models import Finding
from ci_xray.pipeline import scan_folder
from ci_xray.runner import ScannerResult
from ci_xray.score import RULESET_VERSION, score

JOB_TIMEOUT_S = 300


def scan_queue() -> Queue:
    return Queue("scans", connection=Redis.from_url(settings.redis_url))


def request_scan(owner: str, name: str, force: bool = False) -> tuple[uuid.UUID, bool]:
    """Return (scan id, newly queued?). The same repo + commit + ruleset is scanned once,
    unless force=True or the earlier attempt failed."""
    sha = head_sha(owner, name)
    try:
        with SessionLocal.begin() as s:
            repo = s.scalar(select(Repository).where(Repository.owner == owner,
                                                     Repository.name == name))
            if repo is None:
                repo = Repository(owner=owner, name=name)
                s.add(repo)
                s.flush()
            existing = s.scalar(select(Scan).where(Scan.repo_id == repo.id,
                                                   Scan.commit_sha == sha,
                                                   Scan.ruleset_version == RULESET_VERSION))
            if existing and (force or existing.status is ScanStatus.failed):
                s.delete(existing)
                s.flush()
                existing = None
            if existing:
                return existing.id, False
            scan = Scan(repo_id=repo.id, commit_sha=sha, ruleset_version=RULESET_VERSION)
            s.add(scan)
            s.flush()
            scan_id = scan.id
    except IntegrityError:
        # Two requests for the same commit raced; the other one created the scan.
        return request_scan(owner, name, force=False)
    scan_queue().enqueue(run_scan, scan_id, job_timeout=JOB_TIMEOUT_S, job_id=str(scan_id))
    return scan_id, True


def save_results(scan: Scan, results: list[ScannerResult], findings: list[Finding]) -> None:
    scan.scanner_runs = [ScannerRun(scanner=r.scanner, ok=r.ok, duration_ms=r.duration_ms,
                                    error=r.error or None) for r in results]
    scan.findings = [
        FindingRow(fingerprint=f.fingerprint, category=f.category, severity=f.severity,
                   file_path=f.file, line=f.line, title=f.title,
                   sources=[FindingSource(scanner=src.scanner, rule_id=src.rule_id,
                                          message=src.message[:2000]) for src in f.sources])
        for f in findings
    ]
    failed = [r.scanner for r in results if not r.ok]
    if failed:
        # A grade built on partial results would be misleading, so don't give one.
        scan.status = ScanStatus.failed
        scan.error = f"scanner failed: {', '.join(failed)}"
    else:
        scan.score, scan.grade = score(findings)
        scan.status = ScanStatus.done


def run_scan(scan_id: uuid.UUID) -> None:
    """The RQ job: clone the exact commit, scan it, store everything."""
    with SessionLocal() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = ScanStatus.running
        s.commit()
        try:
            settings.work_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=settings.work_dir) as tmp:
                root = Path(tmp) / "repo"
                sparse_clone(scan.repository.owner, scan.repository.name, root,
                             ref=scan.commit_sha)
                results, findings = scan_folder(root)
            save_results(scan, results, findings)
        except Exception as e:
            scan.status = ScanStatus.failed
            scan.error = f"{type(e).__name__}: {e}"[:2000]
        scan.finished_at = datetime.now(UTC)
        s.commit()
