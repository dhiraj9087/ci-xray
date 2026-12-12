"""Server-rendered pages: submit a repo, watch the scan, read the report."""
import hashlib
import html
import subprocess
import uuid
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from ci_xray import ratelimit
from ci_xray.config import settings
from ci_xray.db import FindingRow, FixStatus, FixSuggestion, Scan, ScanStatus, get_session
from ci_xray.explain import Explanation, explain
from ci_xray.fetch import parse_repo
from ci_xray.fixes import FIXABLE, PROMPT_VERSION
from ci_xray.jobs import fix_model_name, request_fix, request_scan

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
templates.env.globals["fixable"] = FIXABLE
# Changes whenever style.css does, so browsers fetch the new file instead of a stale copy.
templates.env.globals["asset_v"] = hashlib.sha256(
    (Path(__file__).parent / "static" / "style.css").read_bytes()).hexdigest()[:10]
router = APIRouter(include_in_schema=False)
ORDER = ["critical", "high", "medium", "low", "info"]
SHOWN_ROWS = 20  # serious rows shown per card before "Show N more"


SessionDep = Annotated[Session, Depends(get_session)]


@dataclass
class Row:
    """One table row. Findings on the same line with the same severity are shown once."""
    finding: FindingRow
    count: int
    scanners: list[str]
    note: str = ""  # the finding's title, shown only when it differs from the card's usual one


def collapse(findings: list[FindingRow]) -> list[Row]:
    rows: dict[tuple[str, int | None, str], Row] = {}
    for f in findings:
        key = (f.file_path, f.line, f.severity.value)
        if key in rows:
            rows[key].count += 1
            rows[key].scanners = sorted({*rows[key].scanners, *(s.scanner for s in f.sources)})
        else:
            rows[key] = Row(f, 1, sorted(s.scanner for s in f.sources))
    return list(rows.values())


@dataclass
class Group:
    category: str
    text: Explanation
    findings: list[FindingRow] = field(default_factory=list)

    @property
    def worst(self) -> str:
        return min((f.severity.value for f in self.findings), key=ORDER.index)

    def _rows(self, low: bool) -> list[Row]:
        usual = Counter(f.title for f in self.findings).most_common(1)[0][0]
        rows = collapse([f for f in self.findings
                         if (f.severity.value in ("low", "info")) == low])
        for r in rows:
            r.note = "" if r.finding.title == usual else r.finding.title
        return rows

    @property
    def serious_rows(self) -> list[Row]:
        return self._rows(low=False)

    @property
    def low_rows(self) -> list[Row]:
        return self._rows(low=True)


def group_findings(findings: list[FindingRow]) -> tuple[list[Group], Group | None]:
    """Categories worst-first; lint separately so it can be folded away."""
    groups: dict[str, Group] = {}
    for f in sorted(findings, key=lambda f: (ORDER.index(f.severity.value), f.file_path,
                                             f.line or 0)):
        groups.setdefault(f.category, Group(f.category, explain(f.category))).findings.append(f)
    lint = groups.pop("lint", None)
    ranked = sorted(groups.values(), key=lambda g: (ORDER.index(g.worst), -len(g.findings)))
    return ranked, lint


@router.get("/", response_class=HTMLResponse)
def index(request: Request) -> Response:
    return templates.TemplateResponse(request, "index.html", {"error": None, "repo": ""})


@router.post("/scan", response_class=HTMLResponse)
def submit(request: Request, repo: Annotated[str, Form(max_length=200)],
           force: Annotated[bool, Form()] = False) -> Response:
    error = None
    try:
        owner, name = parse_repo(repo)
        ratelimit.scans(request)
        scan_id, _ = request_scan(owner, name, force=force)
    except ratelimit.Limited as e:
        return templates.TemplateResponse(request, "index.html", {"error": e.message,
                                          "repo": repo}, status_code=429,
                                          headers={"Retry-After": str(e.retry_after)})
    except ValueError as e:
        error = str(e)
    except subprocess.CalledProcessError:
        error = "That repository doesn't exist, is private, or has no commits."
    if error:
        return templates.TemplateResponse(request, "index.html",
                                          {"error": error, "repo": repo}, status_code=400)
    return RedirectResponse(f"/r/{scan_id}", status_code=303)


def _load(session: Session, scan_id: uuid.UUID) -> Scan:
    found = session.get(Scan, scan_id)
    if found is None:
        raise HTTPException(404, "scan not found")
    return found


@router.get("/r/{scan_id}", response_class=HTMLResponse)
def report_page(request: Request, scan_id: uuid.UUID, session: SessionDep) -> Response:
    scan = _load(session, scan_id)
    groups, lint = group_findings(scan.findings) if scan.status is ScanStatus.done else ([], None)
    counts = {sev: sum(1 for f in scan.findings if f.severity.value == sev) for sev in ORDER}
    return templates.TemplateResponse(request, "scan.html", {
        "scan": scan, "repo": f"{scan.repository.owner}/{scan.repository.name}",
        "groups": groups, "lint": lint, "counts": counts, "shown": SHOWN_ROWS,
        "base": base_url(request), "fixes": _fixes_for(session, scan)})


def base_url(request: Request) -> str:
    """Where this site lives, for share links: the setting, or the visitor's address."""
    return (settings.public_url or str(request.base_url)).rstrip("/")


def _fixes_for(session: Session, scan: Scan) -> dict[int, "FixView"]:
    """Fixes already asked for on this report, so they show without another click."""
    ids = [f.id for f in scan.findings if f.category in FIXABLE]
    if not ids:
        return {}
    rows = session.scalars(select(FixSuggestion).where(
        FixSuggestion.finding_id.in_(ids), FixSuggestion.model == fix_model_name(),
        FixSuggestion.prompt_version == PROMPT_VERSION))
    return {fix.finding_id: FixView.of(fix) for fix in rows}


@dataclass
class DiffLine:
    kind: str   # add, del, hunk, file or ""
    text: str


def diff_lines(diff: str) -> list[DiffLine]:
    def kind(line: str) -> str:
        if line.startswith(("+++", "---")):
            return "file"
        return {"+": "add", "-": "del", "@": "hunk"}.get(line[:1], "")
    return [DiffLine(kind(t), t) for t in diff.splitlines()]


@dataclass
class FixView:
    fix: FixSuggestion
    lines: list[DiffLine]   # the diff, only once verified
    log: list[str]

    @classmethod
    def of(cls, fix: FixSuggestion) -> "FixView":
        verified = fix.status is FixStatus.verified
        return cls(fix, diff_lines(fix.diff or "") if verified else [],
                   (fix.log or "").splitlines())


def _fix_fragment(request: Request, fix: FixSuggestion) -> Response:
    view = FixView.of(fix)
    return templates.TemplateResponse(request, "_fix.html", {
        "fix": view.fix, "lines": view.lines, "log": view.log})


@router.post("/f/{finding_id}/fix", response_class=HTMLResponse)
def ask_for_fix(request: Request, finding_id: int, session: SessionDep) -> Response:
    """The "Suggest a fix" button: queue the fix and show its progress in place."""
    try:
        ratelimit.fixes(request)
    except ratelimit.Limited as e:
        return HTMLResponse(f'<p class="meta">{html.escape(e.message)}</p>', status_code=429,
                            headers={"Retry-After": str(e.retry_after)})
    try:
        fix_id, _ = request_fix(finding_id)
    except LookupError as e:
        raise HTTPException(404, "finding not found") from e
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    fix = session.get(FixSuggestion, fix_id)
    if fix is None:
        raise HTTPException(404, "fix not found")
    return _fix_fragment(request, fix)


@router.get("/x/{fix_id}", response_class=HTMLResponse)
def fix_fragment(request: Request, fix_id: uuid.UUID, session: SessionDep) -> Response:
    """Polled by htmx while a fix is being made."""
    fix = session.get(FixSuggestion, fix_id)
    if fix is None:
        raise HTTPException(404, "fix not found")
    return _fix_fragment(request, fix)


@router.get("/r/{scan_id}/status", response_class=HTMLResponse)
def status_fragment(request: Request, scan_id: uuid.UUID, session: SessionDep) -> Response:
    """Polled by htmx while a scan runs; tells the page to reload once it has finished."""
    scan = _load(session, scan_id)
    if scan.status in (ScanStatus.done, ScanStatus.failed):
        return Response(status_code=200, headers={"HX-Refresh": "true"})
    return templates.TemplateResponse(request, "_status.html", {"scan": scan})
