"""Save reports as static pages that GitHub Pages (or any file host) can serve for free.

The live app needs a server: Postgres, Redis, a worker and Docker. A saved report needs
none of that, so a few samples can stay online even when the live app is off. Each report
becomes a folder with index.html, its scorecard, its badge and a .patch file per verified
fix. Only reports of repositories you choose are exported.
"""
import shutil
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy.orm import Session

from ci_xray.db import FixStatus, Scan, ScanStatus
from ci_xray.render import badge_svg, card_png
from ci_xray.web import report_context, severity_counts, templates

STATIC = Path(__file__).parent / "static"


@dataclass
class Exported:
    slug: str
    repo: str
    grade: str
    score: int
    findings: int
    fixes: int
    note: str = ""


def slug_for(scan: Scan) -> str:
    return f"{scan.repository.owner}-{scan.repository.name}".lower()


def export_scan(session: Session, scan: Scan, out: Path, base: str, note: str = "") -> Exported:
    if scan.status is not ScanStatus.done or scan.grade is None or scan.score is None:
        raise ValueError(f"scan {scan.id} isn't finished")
    slug = slug_for(scan)
    folder = out / "r" / slug
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    ctx = report_context(session, scan, base, static_slug=slug)
    (folder / "index.html").write_text(templates.env.get_template("scan.html").render(ctx))
    repo = str(ctx["repo"])
    (folder / "card.png").write_bytes(card_png(repo, scan.grade, scan.score,
                                               severity_counts(scan)))
    (folder / "badge.svg").write_text(badge_svg(scan.grade, scan.score))
    verified = 0
    for finding in scan.findings:
        for fix in finding.fixes:
            if fix.status is FixStatus.verified and fix.diff:
                (folder / f"fix-{finding.id}.patch").write_text(fix.diff)
                verified += 1
                break
    return Exported(slug, repo, scan.grade, scan.score, len(scan.findings), verified, note)


def write_site(out: Path, base: str, reports: list[Exported]) -> None:
    """The index page, the shared assets, and .nojekyll (serve files as they are)."""
    out.mkdir(parents=True, exist_ok=True)
    (out / "static").mkdir(exist_ok=True)
    for name in ("style.css", "favicon.svg"):
        shutil.copy(STATIC / name, out / "static" / name)
    (out / ".nojekyll").write_text("")
    html = templates.env.get_template("samples.html").render(
        reports=reports, base=base, static=True, root="")
    (out / "index.html").write_text(html)
