"""The pre-deploy sweep reports the counts the migration will act on, and never writes."""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import sqlite3
from pathlib import Path
from types import ModuleType

import pytest
import sqlalchemy as sa
from alembic.config import Config
from pytest_alembic import MigrationContext
from sqlalchemy.engine import Engine

import idraa
from tests.migrations.conftest import add_orm_columns_missing_at_old_revision
from tests.migrations.test_prevention_routing_stale_runs import PRE, REV, _seed

_ROOT = Path(idraa.__file__).resolve().parent.parent.parent


def _load_sweep() -> ModuleType:
    path = _ROOT / "scripts" / "sweep_prevention_routing_prod_rows.py"
    spec = importlib.util.spec_from_file_location("_test_sweep_prevention", path)
    assert spec is not None and spec.loader is not None
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


sweep_mod = _load_sweep()


def _db_file(alembic_config: Config) -> Path:
    url = alembic_config.get_main_option("sqlalchemy.url")
    assert url is not None
    return Path(url.split("sqlite+aiosqlite:///", 1)[1])


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def seeded_db(
    alembic_runner: MigrationContext, alembic_config: Config, alembic_engine: Engine
) -> Path:
    alembic_runner.migrate_up_to(PRE)
    add_orm_columns_missing_at_old_revision(alembic_engine)
    url = alembic_config.get_main_option("sqlalchemy.url")
    assert url is not None
    asyncio.run(_seed(url))
    alembic_engine.dispose()
    return _db_file(alembic_config)


def test_prints_exactly_the_four_expected_lines_and_leaves_the_file_unchanged(
    seeded_db: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = _sha(seeded_db)
    assert sweep_mod.main(["sweep", str(seeded_db)]) == 0
    out = capsys.readouterr()
    # 13 completed; 1 already stale; 5 to flag (res, av, det, v1, removed); 1 via the V1 fallback
    # (r_v1_removed is completed but not flagged: its deleted row is no longer a carrier).
    assert out.out == "completed=13\nalready_stale=1\nwould_flag=5\nv1_fallback=1\n"
    assert out.err == ""
    assert _sha(seeded_db) == before


def test_sweep_agrees_with_the_migration(
    seeded_db: Path,
    alembic_runner: MigrationContext,
    alembic_engine: Engine,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert sweep_mod.main(["sweep", str(seeded_db)]) == 0
    would_flag = int(capsys.readouterr().out.split("would_flag=")[1].split("\n")[0])
    alembic_runner.migrate_up_to(REV)
    with alembic_engine.connect() as conn:
        n: int = conn.execute(
            sa.text("SELECT count(*) FROM audit_log WHERE action = 'run.flagged_stale'")
        ).scalar_one()
    assert n == would_flag


def test_connection_is_read_only(seeded_db: Path) -> None:
    conn = sweep_mod.open_readonly(seeded_db)
    try:
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            conn.execute("UPDATE risk_analysis_runs SET is_stale = 1")
    finally:
        conn.close()


def test_missing_file_and_bad_usage_exit_2_without_stdout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert sweep_mod.main(["sweep"]) == 2
    assert sweep_mod.main(["sweep", str(tmp_path / "nope.db")]) == 2
    assert capsys.readouterr().out == ""
