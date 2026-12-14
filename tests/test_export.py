import uuid
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from ci_xray.db import (
    FindingRow,
    FindingSource,
    FixStatus,
    FixSuggestion,
    Repository,
    Scan,
    ScanStatus,
)
from ci_xray.export import export_scan, write_site
from ci_xray.fixes import PROMPT_VERSION
from ci_xray.jobs import fix_model_name
from ci_xray.models import Severity

BASE = "https://dhiraj9087.github.io/ci-xray"
DIFF = "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n"


def stored(session: Session, status: ScanStatus = ScanStatus.done) -> Scan:
    findings = [FindingRow(fingerprint=uuid.uuid4().hex * 2, category=c, severity=Severity.high,
                           file_path=".github/workflows/ci.yml", line=9, title="t",
                           sources=[FindingSource(scanner="zizmor", rule_id="r", message="m")])
                for c in ("template-injection", "credential-persistence", "dangerous-trigger")]
    scan = Scan(repository=Repository(owner="Octo", name=f"Demo-{uuid.uuid4().hex[:6]}"),
                commit_sha="d" * 40, ruleset_version="2026.11.1", status=status,
                score=40 if status is ScanStatus.done else None,
                grade="D" if status is ScanStatus.done else None, findings=findings)
    session.add(scan)
    session.flush()
    states = (FixStatus.verified, FixStatus.running)  # a fix still being made is left out
    for finding, state in zip(findings, states, strict=False):
        session.add(FixSuggestion(finding_id=finding.id, model=fix_model_name(), status=state,
                                  prompt_version=PROMPT_VERSION, fingerprint="f" * 64,
                                  source="rule", diff=DIFF if state is FixStatus.verified
                                  else None))
    session.flush()
    session.refresh(scan)
    return scan


def test_a_report_becomes_files_that_need_no_server(session: Session, tmp_path: Path) -> None:
    scan = stored(session)
    done = export_scan(session, scan, tmp_path, BASE)
    folder = tmp_path / "r" / done.slug
    assert done.slug == f"octo-{scan.repository.name.lower()}" and done.fixes == 1
    assert {p.name for p in folder.iterdir()} == {
        "index.html", "card.png", "badge.svg", f"fix-{scan.findings[0].id}.patch"}
    html = (folder / "index.html").read_text()
    assert "<script" not in html and "<button" not in html and "hx-" not in html
    assert 'href="../../static/style.css' in html and "/api/v1/" not in html
    assert f'og:image" content="{BASE}/r/{done.slug}/card.png"' in html
    assert f"[![CI X-ray]({BASE}/r/{done.slug}/badge.svg)]({BASE}/r/{done.slug}/)" in html
    assert f'href="fix-{scan.findings[0].id}.patch"' in html
    assert "Working on a fix" not in html  # the unfinished fix isn't shown
    assert "noindex" not in html           # samples may be found by search engines
    assert (folder / f"fix-{scan.findings[0].id}.patch").read_text() == DIFF


def test_the_site_index_lists_the_reports(session: Session, tmp_path: Path) -> None:
    done = export_scan(session, stored(session), tmp_path, BASE)
    write_site(tmp_path, BASE, [done])
    index = (tmp_path / "index.html").read_text()
    assert f'href="r/{done.slug}/"' in index and "1 verified fix" in index
    assert (tmp_path / ".nojekyll").exists() and (tmp_path / "static" / "style.css").exists()


def test_unfinished_scans_are_not_exported(session: Session, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="isn't finished"):
        export_scan(session, stored(session, ScanStatus.running), tmp_path, BASE)


def test_one_fix_for_two_reports_is_shown_once(session: Session, tmp_path: Path) -> None:
    scan = stored(session)
    first, second = scan.findings[0], scan.findings[1]
    second.line = 10
    second.fixes[0].status, second.fixes[0].diff = FixStatus.verified, DIFF  # was running
    session.flush()
    session.refresh(scan)
    done = export_scan(session, scan, tmp_path, BASE)
    html = (tmp_path / "r" / done.slug / "index.html").read_text()
    assert html.count('<pre class="diff">') == 1
    assert f"the same change as the fix for\n      line {first.line} above" in html
