"""The PostgreSQL branch of ``acquire_write_lock`` (the SQLite one is driven by the
/setup race test; the suite has no PostgreSQL server)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

from sqlalchemy.dialects import postgresql

from idraa.db import acquire_write_lock


async def test_postgres_takes_a_transaction_scoped_advisory_lock() -> None:
    db = AsyncMock()
    db.get_bind = MagicMock(return_value=MagicMock(dialect=postgresql.dialect()))

    await acquire_write_lock(db, key=7)

    db.execute.assert_awaited_once()
    statement, params = db.execute.await_args.args
    assert str(statement) == "SELECT pg_advisory_xact_lock(:key)"
    assert params == {"key": 7}
