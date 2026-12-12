import uuid
from collections.abc import Iterator

import pytest
from conftest import FakeRedis
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from ci_xray import api, web
from ci_xray.config import settings
from ci_xray.db import get_session
from ci_xray.verify import suggest


@pytest.fixture
def client(session: Session, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    api.app.dependency_overrides[get_session] = lambda: session
    monkeypatch.setattr(api, "request_scan", lambda *a, **k: (uuid.uuid4(), True))
    monkeypatch.setattr(web, "request_scan", lambda *a, **k: (uuid.uuid4(), True))
    yield TestClient(api.app)
    api.app.dependency_overrides.clear()


def test_scans_are_limited_per_visitor(client: TestClient,
                                       monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "scans_per_hour", 2)
    for _ in range(2):
        assert client.post("/api/v1/scans", json={"repo": "octo/a"}).status_code == 202
    r = client.post("/api/v1/scans", json={"repo": "octo/a"})
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0
    page = client.post("/scan", data={"repo": "octo/a"}, follow_redirects=False)
    assert page.status_code == 429 and "the most allowed" in page.text


def test_cloudflare_address_is_used_only_when_trusted(client: TestClient,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "scans_per_hour", 1)
    monkeypatch.setattr(settings, "behind_cloudflare", True)
    for ip in ("203.0.113.1", "203.0.113.2"):  # two visitors through the same tunnel
        r = client.post("/api/v1/scans", json={"repo": "octo/a"},
                        headers={"CF-Connecting-IP": ip})
        assert r.status_code == 202
    monkeypatch.setattr(settings, "behind_cloudflare", False)  # header is now ignored
    r = client.post("/api/v1/scans", json={"repo": "octo/a"},
                    headers={"CF-Connecting-IP": "203.0.113.3"})
    assert r.status_code == 202
    r = client.post("/api/v1/scans", json={"repo": "octo/a"},
                    headers={"CF-Connecting-IP": "203.0.113.4"})
    assert r.status_code == 429  # same real address: forged headers don't help


def test_a_long_queue_turns_new_work_away(client: TestClient, fake_redis: FakeRedis,
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    fake_redis.queues["rq:queue:scans"] = settings.max_queued
    r = client.post("/api/v1/scans", json={"repo": "octo/a"})
    assert r.status_code == 429 and "busy" in r.json()["detail"]


def test_with_ai_off_a_problem_no_rule_can_fix_is_explained() -> None:
    wf = "permissions: write-all\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n"
    outcome = suggest(None, category="excessive-permissions",
                      file_path=".github/workflows/a.yml", line=1, content=wf)
    assert not outcome.verified
    assert "AI suggestions are switched off" in outcome.log[-1]
