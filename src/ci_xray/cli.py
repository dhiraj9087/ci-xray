import json
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
from redis import Redis
from rq import SimpleWorker, Worker
from sqlalchemy import create_engine, text

from ci_xray import bench as bench_mod
from ci_xray import export as export_mod
from ci_xray.config import settings
from ci_xray.db import FindingRow, FixStatus, FixSuggestion, Scan, SessionLocal
from ci_xray.fetch import parse_repo, read_repo_file, sparse_clone
from ci_xray.fixes import FIXABLE, PROMPT_VERSION
from ci_xray.jobs import (
    fix_model,
    fix_model_name,
    fix_queue,
    request_fix,
    request_scan,
    run_fix,
    scan_queue,
)
from ci_xray.pipeline import DEFAULT_CATALOG, PARSERS, scan_folder
from ci_xray.score import RULESET_VERSION, score

app = typer.Typer(no_args_is_help=True)


def _fail(message: str, cause: Exception) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(1)


@app.callback()
def main() -> None:
    """CI X-ray: one security report for a repo's GitHub Actions workflows."""


@app.command()
def scan(target: str, catalog: Path = DEFAULT_CATALOG) -> None:
    """Scan a local folder or a public GitHub repo (owner/repo), right now."""
    settings.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=settings.work_dir) as tmp:
        sha = None
        root = Path(target)
        if not root.is_dir():
            root = Path(tmp) / "repo"
            try:
                sha = sparse_clone(*parse_repo(target), root)
            except ValueError as e:
                raise _fail(str(e), e) from e
            except subprocess.CalledProcessError as e:
                raise _fail(f"could not clone {target} (private, missing or renamed?)", e) from e
        results, findings = scan_folder(root, catalog)
    for f in findings:
        if f.category == "uncategorized":
            src = f.sources[0]
            typer.echo(f"warning: add {src.scanner}:{src.rule_id} to the catalog", err=True)
    points, grade = score(findings)
    report = {
        "target": target,
        "commit_sha": sha,
        "ruleset_version": RULESET_VERSION,
        "score": points,
        "grade": grade,
        "scanners": {r.scanner: {"ok": r.ok, "ms": r.duration_ms, "error": r.error}
                     for r in results},
        "findings": [f.model_dump(mode="json", exclude={"sources"}) | {"scanners": f.scanners}
                     for f in findings],
    }
    typer.echo(json.dumps(report, indent=2))


@app.command()
def enqueue(repo: str, force: bool = False) -> None:
    """Queue a scan of a public GitHub repo for the worker."""
    try:
        scan_id, queued = request_scan(*parse_repo(repo), force=force)
    except ValueError as e:
        raise _fail(str(e), e) from e
    except subprocess.CalledProcessError as e:
        raise _fail(f"could not reach {repo} (private, missing or renamed?)", e) from e
    typer.echo(f"{scan_id}  {'queued' if queued else 'already scanned or in progress'}")


@app.command()
def worker(burst: bool = typer.Option(False, help="Exit when the queue is empty.")) -> None:
    """Run scan and fix jobs from the queues (scans first)."""
    queues = [scan_queue(), fix_queue()]
    # macOS can crash forked workers (Objective-C fork safety), so run jobs in-process there.
    worker_class = SimpleWorker if sys.platform == "darwin" else Worker
    worker_class(queues, connection=queues[0].connection).work(burst=burst)


@app.command()
def show(scan_id: uuid.UUID) -> None:
    """Print a stored scan: status, grade and findings per category."""
    with SessionLocal() as s:
        found = s.get(Scan, scan_id)
        if found is None:
            raise _fail(f"no scan {scan_id}", LookupError())
        counts: dict[str, int] = {}
        for f in found.findings:
            counts[f.category] = counts.get(f.category, 0) + 1
        typer.echo(json.dumps({
            "repo": f"{found.repository.owner}/{found.repository.name}",
            "commit_sha": found.commit_sha,
            "status": found.status.value,
            "score": found.score,
            "grade": found.grade,
            "error": found.error,
            "scanners": {r.scanner: r.ok for r in found.scanner_runs},
            "findings_by_category": counts,
        }, indent=2))


@app.command()
def findings(scan_id: uuid.UUID) -> None:
    """List a stored scan's findings with their ids, for `xray fix`."""
    with SessionLocal() as s:
        found = s.get(Scan, scan_id)
        if found is None:
            raise _fail(f"no scan {scan_id}", LookupError())
        for f in sorted(found.findings, key=lambda f: (f.file_path, f.line or 0)):
            typer.echo(f"{f.id:>8}  {f.severity.value:8}  {f.category:24}  "
                       f"{f.file_path}:{f.line or ''}")


@app.command()
def fix(finding_id: int) -> None:
    """Suggest and verify a fix for one finding, right here (no worker needed)."""
    try:
        fix_id, _ = request_fix(finding_id, enqueue=False)
    except (LookupError, ValueError) as e:
        raise _fail(str(e), e) from e
    with SessionLocal() as s:
        queued = s.get(FixSuggestion, fix_id)
        if queued is not None and queued.status is FixStatus.queued:
            run_fix(fix_id)  # otherwise it was done before: just show the stored answer
    with SessionLocal() as s:
        row = s.get(FixSuggestion, fix_id)
        if row is None:
            raise _fail(f"fix {fix_id} disappeared", LookupError())
        seconds = (row.duration_ms or 0) / 1000
        typer.echo(f"status: {row.status.value} ({row.model}, {seconds:.1f} s)")
        for text in (row.error, row.log, row.explanation, row.diff):
            if text:
                typer.echo(f"\n{text}")


@app.command()
def bench(
    scan: Annotated[uuid.UUID | None, typer.Option(
        help="Also try fixable findings from this stored scan (real repos).")] = None,
    limit: Annotated[int, typer.Option(help="Most real findings to try.")] = 20,
) -> None:
    """Measure how often the fix model's answers pass verification."""
    problems = bench_mod.case_problems()
    if scan is not None:
        problems += _scan_problems(scan, limit)
    model, name = fix_model(), fix_model_name()  # model is None with XRAY_AI_FIXES=false
    typer.echo(f"{len(problems)} problems, model {name}, prompt {PROMPT_VERSION}\n")
    results = bench_mod.run(model, problems)
    summary = bench_mod.summary(results)
    typer.echo("\n" + json.dumps(summary, indent=2))
    out = Path("out/bench")
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    path = out / f"{name.replace('/', '_').replace(':', '-')}-{stamp}.json"
    path.write_text(json.dumps({"model": name, "prompt_version": PROMPT_VERSION,
                                "summary": summary, "results": bench_mod.as_json(results)},
                               indent=2))
    typer.echo(f"saved {path}")


def _scan_problems(scan_id: uuid.UUID, limit: int) -> list[bench_mod.Problem]:
    with SessionLocal() as s:
        found = s.get(Scan, scan_id)
        if found is None:
            raise _fail(f"no scan {scan_id}", LookupError())
        repo, sha = found.repository, found.commit_sha
        seen: dict[tuple[str, str], FindingRow] = {}
        for f in sorted(found.findings, key=lambda f: (f.file_path, f.line or 0)):
            if f.category in FIXABLE:
                seen.setdefault((f.file_path, f.category), f)
        picked = list(seen.values())[:limit]
        rows = [(f.file_path, f.category, f.line, [src.message for src in f.sources])
                for f in picked]
    settings.work_dir.mkdir(parents=True, exist_ok=True)
    problems = []
    with tempfile.TemporaryDirectory(dir=settings.work_dir) as tmp:
        root = Path(tmp) / "repo"
        sparse_clone(repo.owner, repo.name, root, ref=sha)
        for path, category, line, messages in rows:
            problems.append(bench_mod.Problem(f"{repo.owner}/{repo.name}: {path}", path,
                                              read_repo_file(root, path), category, line,
                                              messages))
    return problems


@app.command()
def export(
    scan_ids: Annotated[list[uuid.UUID], typer.Argument(help="Finished scans to publish.")],
    out: Annotated[Path, typer.Option(help="Folder for the site (e.g. docs/).")] = Path("site"),
    base: Annotated[str, typer.Option(help="Where the site will live, for link previews.")]
    = "https://dhiraj9087.github.io/ci-xray",
    fix: Annotated[bool, typer.Option(help="First make a fix for every fixable finding.")]
    = False,
) -> None:
    """Save reports as static pages for GitHub Pages: no server needed to view them."""
    base = base.rstrip("/")
    reports = []
    for scan_id in scan_ids:
        if fix:
            _fix_all(scan_id)
        with SessionLocal() as s:
            found = s.get(Scan, scan_id)
            if found is None:
                raise _fail(f"no scan {scan_id}", LookupError())
            try:
                done = export_mod.export_scan(s, found, out, base)
            except ValueError as e:
                raise _fail(str(e), e) from e
            reports.append(done)
            typer.echo(f"{done.repo}: {done.grade} {done.score}/100, {done.fixes} verified "
                       f"fix(es) -> {out}/r/{done.slug}/")
    export_mod.write_site(out, base, reports)
    typer.echo(f"site written to {out}/ ({len(reports)} report(s))")


def _fix_all(scan_id: uuid.UUID) -> None:
    """Make (or reuse) a fix for each fixable finding of a scan, one at a time."""
    with SessionLocal() as s:
        found = s.get(Scan, scan_id)
        ids = [f.id for f in found.findings if f.category in FIXABLE] if found else []
    for n, finding_id in enumerate(ids, 1):
        fix_id, _ = request_fix(finding_id, enqueue=False)
        with SessionLocal() as s:
            row = s.get(FixSuggestion, fix_id)
            pending = row is not None and row.status is FixStatus.queued
        if pending:
            run_fix(fix_id)
        with SessionLocal() as s:
            row = s.get(FixSuggestion, fix_id)
            typer.echo(f"  fix {n}/{len(ids)}: {row.status.value if row else '?'}")


@app.command()
def check() -> None:
    """Check that Postgres, Redis and the four scanners are reachable."""
    ok = True
    try:
        with create_engine(settings.database_url).connect() as conn:
            version: str = conn.execute(text("select version()")).scalar_one()
        typer.echo(f"postgres    ok    {version.split(' on ')[0]}")
    except Exception as e:
        ok = False
        typer.echo(f"postgres    FAIL  {type(e).__name__}: {str(e).splitlines()[0]}")
    try:
        Redis.from_url(settings.redis_url, socket_timeout=3).ping()
        typer.echo("redis       ok")
    except Exception as e:
        ok = False
        typer.echo(f"redis       FAIL  {type(e).__name__}: {e}")
    for name in PARSERS:
        found = shutil.which(name)
        ok = ok and found is not None
        typer.echo(f"{name:11} {'ok    ' + found if found else 'FAIL  not on PATH'}")
    raise typer.Exit(0 if ok else 1)


if __name__ == "__main__":
    app()
