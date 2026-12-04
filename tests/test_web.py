import uuid
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from ci_xray import api, web
from ci_xray.db import FindingRow, FindingSource, Repository, Scan, ScanStatus, get_session
from ci_xray.models import Severity


@pytest.fixture
def client(session: Session) -> Iterator[TestClient]:
    api.app.dependency_overrides[get_session] = lambda: session
    yield TestClient(api.app)
    api.app.dependency_overrides.clear()


def row(category: str, sev: Severity, line: int, title: str = "t") -> FindingRow:
    return FindingRow(fingerprint=uuid.uuid4().hex * 2, category=category, severity=sev,
                      file_path=".github/workflows/ci.yml", line=line, title=title,
                      sources=[FindingSource(scanner="zizmor", rule_id="r", message="msg")])


def stored(s: Session, status: ScanStatus, findings: list[FindingRow]) -> Scan:
    scan = Scan(repository=Repository(owner="octo", name="web"), commit_sha="e" * 40,
                ruleset_version="2026.11.1", status=status, findings=findings)
    if status is ScanStatus.done:
        scan.score, scan.grade = 74, "C"
    s.add(scan)
    s.flush()
    return scan


def test_home_page_has_the_form_and_strict_headers(client: TestClient) -> None:
    r = client.get("/")
    assert r.status_code == 200
    assert 'action="/scan"' in r.text
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Robots-Tag"] == "noindex, nofollow"


def test_submit_redirects_to_the_report(client: TestClient,
                                        monkeypatch: pytest.MonkeyPatch) -> None:
    new_id = uuid.uuid4()
    monkeypatch.setattr(web, "request_scan", lambda owner, name, force: (new_id, True))
    r = client.post("/scan", data={"repo": "psf/requests"}, follow_redirects=False)
    assert (r.status_code, r.headers["location"]) == (303, f"/r/{new_id}")


def test_submit_bad_repo_shows_the_error(client: TestClient) -> None:
    r = client.post("/scan", data={"repo": "evil.com/x/y"})
    assert r.status_code == 400
    assert "Use owner/repo" in r.text


def test_running_scan_polls_then_refreshes(client: TestClient, session: Session) -> None:
    scan = stored(session, ScanStatus.running, [])
    assert 'hx-trigger="every 2s"' in client.get(f"/r/{scan.id}").text
    scan.status = ScanStatus.done
    session.flush()
    assert client.get(f"/r/{scan.id}/status").headers["HX-Refresh"] == "true"


def test_report_groups_worst_first_and_folds_lint(client: TestClient,
                                                  session: Session) -> None:
    scan = stored(session, ScanStatus.done, [
        row("lint", Severity.low, 3),
        row("unpinned-action", Severity.medium, 9),
        row("template-injection", Severity.high, 11),
    ])
    html = client.get(f"/r/{scan.id}").text
    assert html.index("Untrusted input runs as code") < html.index("Action not pinned")
    assert "<details" in html and "Workflow quality issues" in html
    assert f"/blob/{'e' * 40}/.github/workflows/ci.yml#L11" in html
    assert f'og:image" content="http://localhost:8000/api/v1/scans/{scan.id}/card.png"' in html


def test_finding_text_is_escaped(client: TestClient, session: Session) -> None:
    # Two normal findings make the malicious title the odd one out, so it is displayed.
    scan = stored(session, ScanStatus.done, [
        row("excessive-permissions", Severity.high, 1, "normal"),
        row("excessive-permissions", Severity.high, 5, "normal"),
        row("excessive-permissions", Severity.high, 9, "<script>alert(1)</script>"),
    ])
    html = client.get(f"/r/{scan.id}").text
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_long_cards_fold_after_twenty_rows(client: TestClient, session: Session) -> None:
    scan = stored(session, ScanStatus.done,
                  [row("template-injection", Severity.high, n) for n in range(1, 26)])
    html = client.get(f"/r/{scan.id}").text
    assert "Show 5 more" in html


def test_title_shown_only_when_it_differs(client: TestClient, session: Session) -> None:
    scan = stored(session, ScanStatus.done, [
        row("excessive-permissions", Severity.high, 1, "Token has more permissions"),
        row("excessive-permissions", Severity.high, 9, "Token has more permissions"),
        row("excessive-permissions", Severity.high, 20, "Job exposes every repository secret"),
    ])
    html = client.get(f"/r/{scan.id}").text
    assert html.count('class="note"') == 1
    assert "Job exposes every repository secret" in html
