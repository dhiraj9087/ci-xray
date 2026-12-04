import subprocess
import uuid
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from ci_xray import api
from ci_xray.db import FindingRow, FindingSource, Repository, Scan, ScanStatus, get_session
from ci_xray.models import Severity


@pytest.fixture
def client(session: Session) -> Iterator[TestClient]:
    """API client whose database calls go through the rolled-back test session."""
    api.app.dependency_overrides[get_session] = lambda: session
    yield TestClient(api.app)
    api.app.dependency_overrides.clear()


def stored_scan(s: Session, status: ScanStatus) -> Scan:
    repo = s.scalar(select(Repository).where(Repository.owner == "octo",
                                             Repository.name == "api"))
    scan = Scan(repository=repo or Repository(owner="octo", name="api"),
                commit_sha=uuid.uuid4().hex + "0" * 8,  # a distinct commit per scan
                ruleset_version="2026.11.1", status=status)
    if status is ScanStatus.done:
        scan.score, scan.grade = 90, "A"
        scan.findings = [FindingRow(
            fingerprint="d" * 64, category="excessive-permissions", severity=Severity.high,
            file_path=".github/workflows/ci.yml", line=5, title="Token has more permissions",
            sources=[FindingSource(scanner="zizmor", rule_id="excessive-permissions",
                                   message="m")])]
    s.add(scan)
    s.flush()
    return scan


def test_post_queues_a_scan(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    new_id = uuid.uuid4()
    monkeypatch.setattr(api, "request_scan", lambda owner, name, force: (new_id, True))
    r = client.post("/api/v1/scans", json={"repo": "https://github.com/psf/requests"})
    assert r.status_code == 202
    assert r.json() == {"scan_id": str(new_id), "queued": True}
    assert r.headers["X-Robots-Tag"] == "noindex, nofollow"


def test_post_repeat_returns_200(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api, "request_scan", lambda owner, name, force: (uuid.uuid4(), False))
    assert client.post("/api/v1/scans", json={"repo": "psf/requests"}).status_code == 200


def test_post_rejects_bad_input(client: TestClient) -> None:
    assert client.post("/api/v1/scans", json={"repo": "evil.com/x/y"}).status_code == 400


def test_post_unknown_repo_is_404(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(owner: str, name: str, force: bool) -> None:
        raise subprocess.CalledProcessError(128, "git")
    monkeypatch.setattr(api, "request_scan", missing)
    assert client.post("/api/v1/scans", json={"repo": "octo/nope"}).status_code == 404


def test_get_scan_and_report(client: TestClient, session: Session) -> None:
    scan = stored_scan(session, ScanStatus.done)
    r = client.get(f"/api/v1/scans/{scan.id}")
    assert r.status_code == 200
    assert (r.json()["status"], r.json()["grade"]) == ("done", "A")
    report = client.get(f"/api/v1/scans/{scan.id}/report").json()
    assert report["findings"][0]["scanners"] == ["zizmor"]


def test_report_waits_until_done(client: TestClient, session: Session) -> None:
    scan = stored_scan(session, ScanStatus.running)
    assert client.get(f"/api/v1/scans/{scan.id}/report").status_code == 409
    assert client.get(f"/api/v1/scans/{uuid.uuid4()}").status_code == 404


def test_card_png_for_done_scans_only(client: TestClient, session: Session) -> None:
    done = stored_scan(session, ScanStatus.done)
    r = client.get(f"/api/v1/scans/{done.id}/card.png")
    assert r.status_code == 200
    assert r.content[:8] == b"\x89PNG\r\n\x1a\n"
    running = stored_scan(session, ScanStatus.running)
    assert client.get(f"/api/v1/scans/{running.id}/card.png").status_code == 409


def test_badge_shows_latest_grade(client: TestClient, session: Session) -> None:
    stored_scan(session, ScanStatus.done)  # octo/api, grade A, score 90
    r = client.get("/api/v1/repos/octo/api/badge.svg")
    assert r.headers["content-type"].startswith("image/svg+xml")
    assert "A · 90" in r.text
    assert "not scanned" in client.get("/api/v1/repos/octo/never-scanned/badge.svg").text
    assert "not scanned" in client.get("/api/v1/repos/bad%20owner/x/badge.svg").text
