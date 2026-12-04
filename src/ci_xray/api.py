import subprocess
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from redis import Redis
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from ci_xray.config import settings
from ci_xray.db import Repository, Scan, ScanStatus, get_session
from ci_xray.fetch import parse_repo
from ci_xray.jobs import request_scan
from ci_xray.render import badge_svg, card_png
from ci_xray.score import RULESET_VERSION
from ci_xray.web import router as web_router

app = FastAPI(title="CI X-ray", version="0.1.0")
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
app.include_router(web_router)

SECURITY_HEADERS = {
    # Reports describe weaknesses in other people's repos: keep them out of search engines.
    "X-Robots-Tag": "noindex, nofollow",
    # Only our own scripts and styles; no inline code, no framing, forms only to us.
    "Content-Security-Policy": ("default-src 'self'; script-src 'self'; style-src 'self'; "
                                "img-src 'self' data:; connect-src 'self'; "
                                "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


@app.middleware("http")
async def security_headers(request: Request,
                      call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
    return response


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


@app.get("/api/v1/scans/{scan_id}/card.png", response_class=Response,
         responses={200: {"content": {"image/png": {}}}})
def get_card(scan_id: uuid.UUID, session: SessionDep) -> Response:
    """The 1200x627 scorecard image, sized for LinkedIn link previews."""
    found = _load(session, scan_id)
    if found.status is not ScanStatus.done or found.grade is None or found.score is None:
        raise HTTPException(409, f"scan is {found.status.value}")
    counts = {sev: sum(1 for f in found.findings if f.severity.value == sev)
              for sev in ("critical", "high", "medium", "low")}
    png = card_png(f"{found.repository.owner}/{found.repository.name}",
                   found.grade, found.score, counts)
    return Response(png, media_type="image/png",
                    headers={"Cache-Control": "public, max-age=86400"})  # a scan never changes


@app.get("/api/v1/repos/{owner}/{name}/badge.svg", response_class=Response,
         responses={200: {"content": {"image/svg+xml": {}}}})
def get_badge(owner: str, name: str, session: SessionDep) -> Response:
    """README badge with the latest grade. Unknown repos get a grey badge, not an error,
    so a README never shows a broken image."""
    grade, points = None, None
    try:
        parse_repo(f"{owner}/{name}")
        latest = session.scalar(
            select(Scan).join(Repository)
            .where(Repository.owner == owner, Repository.name == name,
                   Scan.status == ScanStatus.done, Scan.ruleset_version == RULESET_VERSION)
            .order_by(Scan.finished_at.desc()).limit(1))
        if latest is not None:
            grade, points = latest.grade, latest.score
    except ValueError:
        pass
    return Response(badge_svg(grade, points), media_type="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=3600"})


@app.get("/healthz")
def healthz(session: SessionDep) -> dict[str, bool]:
    session.execute(text("select 1"))
    return {"postgres": True, "redis": bool(Redis.from_url(settings.redis_url).ping())}
