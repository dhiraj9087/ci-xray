import json
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import typer

from ci_xray.fetch import parse_repo, sparse_clone
from ci_xray.merge import load_catalog, merge
from ci_xray.runner import run_scanner
from ci_xray.scanners.actionlint import parse_actionlint
from ci_xray.scanners.gitleaks import parse_gitleaks
from ci_xray.scanners.sarif import parse_sarif
from ci_xray.score import RULESET_VERSION, score

app = typer.Typer(no_args_is_help=True)
DEFAULT_CATALOG = Path(__file__).resolve().parents[2] / "rules" / "catalog.yaml"

PARSERS = {
    "zizmor": lambda out: parse_sarif(out, "zizmor"),
    "poutine": lambda out: parse_sarif(out, "poutine"),
    "actionlint": parse_actionlint,
    "gitleaks": parse_gitleaks,
}


@app.callback()
def main() -> None:
    """CI X-ray: one security report for a repo's GitHub Actions workflows."""


@app.command()
def scan(target: str, catalog: Path = DEFAULT_CATALOG) -> None:
    """Scan a local folder or a public GitHub repo (owner/repo)."""
    with tempfile.TemporaryDirectory() as tmp:
        sha = None
        root = Path(target)
        if not root.is_dir():
            root = Path(tmp) / "repo"
            try:
                sha = sparse_clone(*parse_repo(target), root)
            except ValueError as e:
                typer.echo(f"error: {e}", err=True)
                raise typer.Exit(1) from e
            except subprocess.CalledProcessError as e:
                typer.echo(f"error: could not clone {target} (private, missing or renamed?)",
                           err=True)
                raise typer.Exit(1) from e
        with ThreadPoolExecutor(max_workers=len(PARSERS)) as pool:
            results = list(pool.map(lambda name: run_scanner(name, root), PARSERS))
    raw = [f for r in results if r.ok for f in PARSERS[r.scanner](r.output)]
    findings = merge(raw, load_catalog(str(catalog)))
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


if __name__ == "__main__":
    app()