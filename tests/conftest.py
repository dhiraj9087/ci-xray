from collections.abc import Iterator

import pytest
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from ci_xray import ratelimit
from ci_xray.db import engine


@pytest.fixture
def session() -> Iterator[Session]:
    """A session inside a transaction that is always rolled back, so tests leave no rows."""
    try:
        conn = engine.connect()
    except OperationalError:
        pytest.skip("Postgres not running (docker compose up -d)")
    tx = conn.begin()
    with Session(bind=conn, join_transaction_mode="create_savepoint") as s:
        yield s
    tx.rollback()
    conn.close()


class FakeRedis:
    """Just enough of Redis for the rate limiter, kept in memory: tests don't share
    counters with each other or need a Redis server (GitHub CI has none)."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}
        self.queues: dict[str, int] = {}

    def incr(self, key: str) -> int:
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key]

    def expire(self, key: str, seconds: int) -> None:
        pass

    def llen(self, key: str) -> int:
        return self.queues.get(key, 0)


@pytest.fixture(autouse=True)
def fake_redis(monkeypatch: pytest.MonkeyPatch) -> FakeRedis:
    fake = FakeRedis()
    monkeypatch.setattr(ratelimit, "_redis", lambda: fake)
    return fake
