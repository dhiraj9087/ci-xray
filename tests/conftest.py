from collections.abc import Iterator

import pytest
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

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
