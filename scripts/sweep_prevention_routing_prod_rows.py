# scripts/sweep_prevention_routing_prod_rows.py
"""READ-ONLY pre-deploy sweep: how many runs will migration d5b8f3a1c7e2 flag stale?

Usage: python scripts/sweep_prevention_routing_prod_rows.py <path-to-sqlite-db>

The database is opened read-only (``mode=ro``); only counts are read and printed, never a
snapshot, name or id. Membership uses the migration's own ``run_is_affected``,
``_SUB_FUNCTIONS``, ``CARRIERS_SQL`` and ``CARRIERS_PARAMS`` (loaded by path), so the
sweep and the migration cannot disagree. Prints exactly four ``name=count`` lines:

  completed      COMPLETED runs
  already_stale  COMPLETED runs already flagged stale (untouched by the migration)
  would_flag     COMPLETED, not-yet-stale runs the migration will flag
  v1_fallback    of those, runs flagged only through the V1 fallback
                 (control_ids_used ∩ current carriers), i.e. affected with the real
                 carriers but not with an empty carrier set
"""

from __future__ import annotations

import importlib.util
import sqlite3
import sys
import uuid
from pathlib import Path
from types import ModuleType

_MIGRATION = (
    Path(__file__).resolve().parent.parent
    / "alembic"
    / "versions"
    / "d5b8f3a1c7e2_prevention_per_function_stale_runs.py"
)


def _load_migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("_sweep_mig_d5b8f3a1c7e2", _MIGRATION)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {_MIGRATION}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def open_readonly(db_path: Path) -> sqlite3.Connection:
    # as_uri() percent-escapes the path and yields a cross-platform file: URI.
    return sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)


def _hex(raw: object) -> str | None:
    try:
        return uuid.UUID(str(raw)).hex
    except (ValueError, TypeError, AttributeError):
        return None


def sweep(conn: sqlite3.Connection) -> dict[str, int]:
    mig = _load_migration()
    carriers: set[tuple[str, str]] = set()
    for cid, org_id in conn.execute(mig.CARRIERS_SQL, mig.CARRIERS_PARAMS):
        c, o = _hex(cid), _hex(org_id)
        if c is not None and o is not None:
            carriers.add((o, c))

    completed = 0
    already_stale = 0
    would_flag = 0
    v1_fallback = 0
    # simulation_results is never selected.
    for org_id, raw_ids, raw_snapshot, is_stale in conn.execute(
        "SELECT organization_id, control_ids_used, controls_snapshot, is_stale "
        "FROM risk_analysis_runs WHERE status = 'completed'"
    ):
        completed += 1
        if is_stale:
            already_stale += 1
            continue
        org_hex = _hex(org_id)
        if mig.run_is_affected(raw_snapshot, raw_ids, org_hex, carriers):
            would_flag += 1
            if not mig.run_is_affected(raw_snapshot, raw_ids, org_hex, set()):
                v1_fallback += 1
    return {
        "completed": completed,
        "already_stale": already_stale,
        "would_flag": would_flag,
        "v1_fallback": v1_fallback,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    db_path = Path(argv[1])
    if not db_path.is_file():
        print(f"no such file: {db_path}", file=sys.stderr)
        return 2
    conn = open_readonly(db_path)
    try:
        counts = sweep(conn)
    finally:
        conn.close()
    for name, value in counts.items():
        print(f"{name}={value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
