import uuid
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from ci_xray import api, web
from ci_xray.db import (
    FindingRow,
    FindingSource,
    FixStatus,
    FixSuggestion,
    Repository,
    Scan,
    ScanStatus,
    get_session,
)
from ci_xray.fixes import PROMPT_VERSION
from ci_xray.jobs import fix_model_name
from ci_xray.models import Severity

DIFF = """--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -9,1 +9,3 @@
-      - run: echo "${{ github.event.issue.title }}"
+      - run: echo "${ISSUE_TITLE}"
+        env:
+          ISSUE_TITLE: ${{ github.event.issue.title }}
"""


@pytest.fixture
def client(session: Session) -> Iterator[TestClient]:
    api.app.dependency_overrides[get_session] = lambda: session
    yield TestClient(api.app)
    api.app.dependency_overrides.clear()


def finding(category: str) -> FindingRow:
    return FindingRow(fingerprint=uuid.uuid4().hex * 2, category=category,
                      severity=Severity.high, file_path=".github/workflows/ci.yml", line=9,
                      title="t", sources=[FindingSource(scanner="zizmor", rule_id="r",
                                                        message="m")])


@pytest.fixture
def scan(session: Session) -> Scan:
    s = Scan(repository=Repository(owner="octo", name="fixes"), commit_sha="f" * 40,
             ruleset_version="2026.11.1", status=ScanStatus.done, score=60, grade="C",
             findings=[finding("template-injection"), finding("dangerous-trigger")])
    session.add(s)
    session.flush()
    return s


def add_fix(session: Session, finding_id: int, status: FixStatus, **kw: object) -> FixSuggestion:
    fix = FixSuggestion(finding_id=finding_id, model=fix_model_name(), status=status,
                        prompt_version=PROMPT_VERSION, fingerprint="x" * 64, **kw)
    session.add(fix)
    session.flush()
    return fix


@pytest.fixture
def fake_request(session: Session, monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Stands in for request_fix: no Redis, and the row lands in the test's session."""
    asked: list[int] = []

    def request(finding_id: int) -> tuple[uuid.UUID, bool]:
        row = session.get(FindingRow, finding_id)
        if row is None:
            raise LookupError(finding_id)
        if row.category != "template-injection":
            raise ValueError(f"no AI fix for {row.category} findings")
        asked.append(finding_id)
        return add_fix(session, finding_id, FixStatus.queued).id, True
    monkeypatch.setattr(api, "request_fix", request)
    monkeypatch.setattr(web, "request_fix", request)
    return asked


def test_only_fixable_findings_get_a_button(client: TestClient, scan: Scan) -> None:
    page = client.get(f"/r/{scan.id}").text
    fixable, other = scan.findings
    assert f'hx-post="/f/{fixable.id}/fix"' in page
    assert f'/f/{other.id}/fix' not in page


def test_the_button_queues_a_fix_and_polls(client: TestClient, scan: Scan,
                                           fake_request: list[int]) -> None:
    fid = scan.findings[0].id
    r = client.post(f"/f/{fid}/fix")
    assert r.status_code == 200 and fake_request == [fid]
    assert "Working on a fix" in r.text and 'hx-trigger="every 2s"' in r.text


def test_api_refuses_problems_that_need_a_person(client: TestClient, scan: Scan,
                                                 fake_request: list[int]) -> None:
    r = client.post(f"/api/v1/findings/{scan.findings[1].id}/fix")
    assert r.status_code == 422 and "no AI fix" in r.json()["detail"]
    assert client.post("/api/v1/findings/999999999/fix").status_code == 404
    created = client.post(f"/api/v1/findings/{scan.findings[0].id}/fix")
    assert created.status_code == 202 and created.json()["created"] is True


def test_a_verified_fix_shows_the_diff_safely(client: TestClient, scan: Scan,
                                              session: Session) -> None:
    fix = add_fix(session, scan.findings[0].id, FixStatus.verified, source="rule",
                  diff=DIFF + "+<script>alert(1)</script>\n", explanation="Moved it to env:.")
    r = client.get(f"/x/{fix.id}")
    assert "written by a built-in rule" in r.text
    assert '<span class="add">+      - run: echo &#34;${ISSUE_TITLE}&#34;</span>' in r.text
    assert "<script>alert" not in r.text and "&lt;script&gt;" in r.text
    assert "every 2s" not in r.text  # finished: no more polling
    page = client.get(f"/r/{scan.id}").text  # shown on the report without another click
    assert "Verified fix" in page and f'hx-post="/f/{scan.findings[0].id}/fix"' not in page


def test_fix_json_hides_unverified_diffs(client: TestClient, scan: Scan,
                                         session: Session) -> None:
    fix = add_fix(session, scan.findings[0].id, FixStatus.rejected, diff=DIFF,
                  log="'Untrusted input' in that step: 1 before, 1 after.\nStill there.")
    body = client.get(f"/api/v1/fixes/{fix.id}").json()
    assert (body["status"], body["diff"], body["log"][-1]) == ("rejected", None, "Still there.")
    assert client.get(f"/api/v1/fixes/{fix.id}.patch").status_code == 409
    assert "Still there." in client.get(f"/x/{fix.id}").text


def test_patch_download(client: TestClient, scan: Scan, session: Session) -> None:
    fix = add_fix(session, scan.findings[0].id, FixStatus.verified, source="model", diff=DIFF)
    r = client.get(f"/api/v1/fixes/{fix.id}.patch")
    assert r.status_code == 200 and r.text == DIFF
    assert r.headers["content-disposition"] == 'attachment; filename="ci-xray-ci.patch"'
    assert r.headers["x-content-type-options"] == "nosniff"
    assert client.get(f"/api/v1/fixes/{uuid.uuid4()}").status_code == 404


def test_a_failed_fix_offers_a_retry(client: TestClient, scan: Scan, session: Session) -> None:
    fix = add_fix(session, scan.findings[0].id, FixStatus.failed, error="ReadTimeout")
    r = client.get(f"/x/{fix.id}")
    assert "Try again" in r.text and "ReadTimeout" not in r.text  # no internals shown
