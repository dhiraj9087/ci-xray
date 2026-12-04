import json
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import typer
from redis import Redis
from rq import SimpleWorker, Worker
from sqlalchemy import create_engine, text

from ci_xray.config import settings
from ci_xray.db import Scan, SessionLocal
from ci_xray.fetch import parse_repo, sparse_clone
from ci_xray.jobs import request_scan, scan_queue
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
    """Run scan jobs from the queue."""
    queue = scan_queue()
    # macOS can crash forked workers (Objective-C fork safety), so run jobs in-process there.
    worker_class = SimpleWorker if sys.platform == "darwin" else Worker
    worker_class([queue], connection=queue.connection).work(burst=burst)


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
