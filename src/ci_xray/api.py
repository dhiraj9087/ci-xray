import subprocess
import uuid
from collections.abc import Awaitable, Callable, Iterator
from datetime import datetime
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field
from redis import Redis
from sqlalchemy import text
from sqlalchemy.orm import Session

from ci_xray.config import settings
from ci_xray.db import Scan, ScanStatus, SessionLocal
from ci_xray.fetch import parse_repo
from ci_xray.jobs import request_scan

app = FastAPI(title="CI X-ray", version="0.1.0")


@app.middleware("http")
async def no_indexing(request: Request,
                      call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    # Reports describe weaknesses in other people's repos: keep them out of search engines.
    response = await call_next(request)
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    return response


def get_session() -> Iterator[Session]:
    with SessionLocal() as s:
        yield s


SessionDep = Annotated[Session, Depends(get_session)]


class ScanRequest(BaseModel):
    repo: str = Field(examples=["psf/requests"], max_length=200)
    force: bool = False


class ScanCreated(BaseModel):
    scan_id: uuid.UUID
    queued: bool


class ScannerOut(BaseModel):
    scanner: str
    ok: bool
    duration_ms: int
    error: str | None


class ScanOut(BaseModel):
    scan_id: uuid.UUID
    repo: str
    commit_sha: str
    ruleset_version: str
    status: ScanStatus
    score: int | None
    grade: str | None
    error: str | None
    created_at: datetime
    finished_at: datetime | None
    scanners: list[ScannerOut]


class FindingOut(BaseModel):
    category: str
    severity: str
    file: str
    line: int | None
    title: str
    scanners: list[str]


class ReportOut(ScanOut):
    findings: list[FindingOut]


def _load(session: Session, scan_id: uuid.UUID) -> Scan:
    found = session.get(Scan, scan_id)
    if found is None:
        raise HTTPException(404, "scan not found")
    return found


def _scan_out(s: Scan) -> dict[str, object]:
    return {
        "scan_id": s.id, "repo": f"{s.repository.owner}/{s.repository.name}",
        "commit_sha": s.commit_sha, "ruleset_version": s.ruleset_version,
        "status": s.status, "score": s.score, "grade": s.grade, "error": s.error,
        "created_at": s.created_at, "finished_at": s.finished_at,
        "scanners": [ScannerOut(scanner=r.scanner, ok=r.ok, duration_ms=r.duration_ms,
                                error=r.error) for r in s.scanner_runs],
    }


@app.post("/api/v1/scans", status_code=202, response_model=ScanCreated)
def create_scan(body: ScanRequest, response: Response) -> ScanCreated:
    """Queue a scan. A repeat request for the same commit returns the existing scan (200)."""
    try:
        owner, name = parse_repo(body.repo)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    try:
        scan_id, queued = request_scan(owner, name, force=body.force)
    except subprocess.CalledProcessError as e:
        raise HTTPException(404, "repository not found, private, or empty") from e
    if not queued:
        response.status_code = 200
    return ScanCreated(scan_id=scan_id, queued=queued)


@app.get("/api/v1/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: uuid.UUID, session: SessionDep) -> dict[str, object]:
    """Status and grade; poll this until status is done or failed."""
    return _scan_out(_load(session, scan_id))


@app.get("/api/v1/scans/{scan_id}/report", response_model=ReportOut)
def get_report(scan_id: uuid.UUID, session: SessionDep) -> dict[str, object]:
    """Merged findings, worst first. Only available once the scan is done."""
    found = _load(session, scan_id)
    if found.status is not ScanStatus.done:
        raise HTTPException(409, f"scan is {found.status.value}")
    order = ["critical", "high", "medium", "low", "info"]
    rows = sorted(found.findings, key=lambda f: (order.index(f.severity.value),
                                                 f.file_path, f.line or 0))
    return _scan_out(found) | {"findings": [
        FindingOut(category=f.category, severity=f.severity.value, file=f.file_path,
                   line=f.line, title=f.title, scanners=sorted(s.scanner for s in f.sources))
        for f in rows]}


@app.get("/healthz")
def healthz(session: SessionDep) -> dict[str, bool]:
    session.execute(text("select 1"))
    return {"postgres": True, "redis": bool(Redis.from_url(settings.redis_url).ping())}
