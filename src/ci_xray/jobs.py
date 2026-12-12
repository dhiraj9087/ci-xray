import tempfile
import time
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
    FixStatus,
    FixSuggestion,
    Repository,
    Scan,
    ScannerRun,
    ScanStatus,
    SessionLocal,
)
from ci_xray.fetch import head_sha, read_repo_file, sparse_clone
from ci_xray.fixes import FIXABLE, PROMPT_VERSION, FixModel, OllamaModel
from ci_xray.models import Finding
from ci_xray.pipeline import scan_folder
from ci_xray.runner import ScannerResult
from ci_xray.score import RULESET_VERSION, score
from ci_xray.verify import Outcome, check_path, file_hash, suggest

JOB_TIMEOUT_S = 300
FIX_JOB_TIMEOUT_S = 600  # a slow local model, plus two scans of the file


def scan_queue() -> Queue:
    return Queue("scans", connection=Redis.from_url(settings.redis_url))


def fix_queue() -> Queue:
    return Queue("fixes", connection=Redis.from_url(settings.redis_url))


def fix_model() -> FixModel | None:
    """The AI model for fixes the built-in rules can't make, or None when it's off."""
    return OllamaModel(settings.ollama_url, settings.fix_model) if settings.ai_fixes else None


def fix_model_name() -> str:
    """Part of each fix's cache key: switching AI on or off gives fresh attempts."""
    model = fix_model()
    return model.name if model else "rules-only"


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


def request_fix(finding_id: int, enqueue: bool = True) -> tuple[uuid.UUID, bool]:
    """Return (fix id, newly created?). Each finding gets one attempt per model and
    prompt version; a failed attempt (not a rejected one) is retried."""
    model = fix_model_name()
    try:
        with SessionLocal.begin() as s:
            finding = s.get(FindingRow, finding_id)
            if finding is None:
                raise LookupError(f"no finding {finding_id}")
            if finding.category not in FIXABLE:
                raise ValueError(f"no AI fix for {finding.category} findings")
            existing = s.scalar(select(FixSuggestion).where(
                FixSuggestion.finding_id == finding_id, FixSuggestion.model == model,
                FixSuggestion.prompt_version == PROMPT_VERSION))
            if existing and existing.status is FixStatus.failed:
                s.delete(existing)
                s.flush()
                existing = None
            if existing:
                return existing.id, False
            fix = FixSuggestion(finding_id=finding_id, model=model,
                                prompt_version=PROMPT_VERSION,
                                fingerprint=finding.fingerprint)
            s.add(fix)
            s.flush()
            fix_id = fix.id
    except IntegrityError:
        return request_fix(finding_id, enqueue=enqueue)
    if enqueue:
        fix_queue().enqueue(run_fix, fix_id, job_timeout=FIX_JOB_TIMEOUT_S,
                            job_id=f"fix-{fix_id}")
    return fix_id, True


def save_fix(fix: FixSuggestion, outcome: Outcome) -> None:
    fix.status = FixStatus.verified if outcome.verified else FixStatus.rejected
    fix.diff = outcome.diff or None
    fix.source = outcome.by if outcome.verified else None
    fix.explanation = outcome.explanation or None
    fix.log = "\n".join(outcome.log) or None


def run_fix(fix_id: uuid.UUID, model: FixModel | None = None) -> None:
    """The RQ job: fetch the workflow at the scanned commit, ask the model, verify."""
    with SessionLocal() as s:
        fix = s.get(FixSuggestion, fix_id)
        if fix is None:
            return
        fix.status = FixStatus.running
        s.commit()
        finding = fix.finding
        start = time.monotonic()
        try:
            check_path(finding.file_path)
            settings.work_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=settings.work_dir) as tmp:
                root = Path(tmp) / "repo"
                repo = finding.scan.repository
                sparse_clone(repo.owner, repo.name, root, ref=finding.scan.commit_sha)
                content = read_repo_file(root, finding.file_path)
            fix.file_hash = file_hash(content)
            earlier = s.scalar(select(FixSuggestion).where(
                FixSuggestion.id != fix.id, FixSuggestion.fingerprint == fix.fingerprint,
                FixSuggestion.file_hash == fix.file_hash, FixSuggestion.model == fix.model,
                FixSuggestion.prompt_version == fix.prompt_version,
                FixSuggestion.status.in_([FixStatus.verified, FixStatus.rejected]),
            ).limit(1))
            if earlier:  # same problem in an identical file: reuse, don't ask again
                fix.status, fix.diff, fix.explanation, fix.source = (
                    earlier.status, earlier.diff, earlier.explanation, earlier.source)
                fix.log = f"{earlier.log}\n(Reused an identical earlier answer.)"
            else:
                save_fix(fix, suggest(model or fix_model(), category=finding.category,
                                      file_path=finding.file_path, line=finding.line,
                                      content=content,
                                      messages=[src.message for src in finding.sources]))
        except Exception as e:
            fix.status = FixStatus.failed
            fix.error = f"{type(e).__name__}: {e}"[:2000]
        fix.duration_ms = int((time.monotonic() - start) * 1000)
        fix.finished_at = datetime.now(UTC)
        s.commit()
