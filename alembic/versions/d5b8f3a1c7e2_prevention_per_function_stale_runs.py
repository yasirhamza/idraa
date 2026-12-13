"""Flag stale every COMPLETED run whose control set carried a prevention sub-function.

Revision ID: d5b8f3a1c7e2
Revises: a7c2e9f14b63
Create Date: 2026-12-13

Prevention is now routed per function (register C4a): Avoidance and Deterrence reduce
Threat Event Frequency, Resistance reduces Vulnerability. A completed run whose control
set carried ``lec_prev_avoidance``, ``lec_prev_deterrence`` or ``lec_prev_resistance`` was
computed under the old single-group routing, so its stored numbers are not what the
engine would reproduce today.

The criterion is DELIBERATELY A SUPERSET of the runs whose numbers move: membership is
tested on the sub-function name alone (exact string equality, non-string values ignored),
so a run whose prevention row carries zero effectiveness is flagged although its numbers
cannot move. Staleness is advisory: the run stays COMPLETED and visible; the UI prompts a
re-run. Known under-count: a V1 snapshot (no assignment detail) whose prevention row was
deleted after the run cannot be recovered by the fallback.

Membership: decided from the run's OWN ``controls_snapshot`` (V2/V3 shape:
``[{"control_id", "assignments": [{"sub_function", ...}]}]``). For a run whose snapshot
carries no assignment detail (V1 shape, empty, malformed) the fallback is
``control_ids_used`` ∩ the CURRENT carriers, keyed on the run's own ``organization_id``
(``(org_hex, control_hex)`` pairs).

Selection: ``(id, organization_id, control_ids_used, controls_snapshot)`` of
``status = 'completed' AND is_stale = :f`` rows only; ``simulation_results`` is never
selected. Booleans are bound parameters. Carriers are queried with a bound ``IN`` list of
the three names (``CARRIERS_SQL`` / ``CARRIERS_PARAMS``). ``control_ids_used`` stores
HYPHENATED ``str(UUID)`` while ``control_function_assignments.control_id`` is 32-hex, so
every candidate id is normalised through ``uuid.UUID`` first.

Audit: one ``audit_log`` row per flagged run, ``user_id = NULL`` (system actor),
``action = 'run.flagged_stale'``, ``entity_type = 'risk_analysis_run'``, ids bound as the
no-hyphen hex read from the row,
``changes = {"is_stale": [false, true], "reason": ["", "prevention routed per function"]}``.

Idempotent: already-stale runs are neither rewritten nor counted. Downgrade: documented
no-op (the audit rows preserve the transition).

ROLLBACK RULE (spec §11): the container runs ``alembic upgrade head`` on every start, so a
revert must KEEP this file. Roll back by reverting the code and chaining a second revision
onto this one that flags stale every COMPLETED run whose stored ``composition_provenance``
carries the ``lec_prevention_threat_event`` entry and whose snapshot carries a prevention
sub-function, with audit reason ``"prevention routed per function rollback"``. That
revision reads the marker out of the large ``simulation_results`` JSON: extract it with a
database-side JSON expression or stream the rows, never ``fetchall()`` on that column. The
same rollback updates the threat model's list of ``run.flagged_stale`` writers again and
KEEPS the workbook guard, with its test inverted (old-routing runs become the current ones).

``run_is_affected``, ``_SUB_FUNCTIONS``, ``CARRIERS_SQL`` and ``CARRIERS_PARAMS`` are
loaded by path by scripts/sweep_prevention_routing_prod_rows.py, so the pre-deploy sweep
and this migration never disagree.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from alembic import op

revision: str = "d5b8f3a1c7e2"
down_revision: str | Sequence[str] | None = "a7c2e9f14b63"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

logger = logging.getLogger("alembic.runtime.migration")

_SUB_FUNCTIONS: frozenset[str] = frozenset(
    {"lec_prev_avoidance", "lec_prev_deterrence", "lec_prev_resistance"}
)
_ACTION = "run.flagged_stale"
_REASON = "prevention routed per function"

CARRIERS_SQL = (
    "SELECT DISTINCT control_id, organization_id FROM control_function_assignments "
    "WHERE sub_function IN (:a, :d, :r)"
)
CARRIERS_PARAMS: dict[str, str] = {
    "a": "lec_prev_avoidance",
    "d": "lec_prev_deterrence",
    "r": "lec_prev_resistance",
}


def _hex(raw: object) -> str | None:
    try:
        return uuid.UUID(str(raw)).hex
    except (ValueError, TypeError, AttributeError):
        return None


def _json(raw: object) -> Any:
    if raw is None:
        return None
    if not isinstance(raw, str):
        return raw
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def _snapshot_has_prevention(raw_snapshot: object) -> bool | None:
    """True/False when the snapshot carries assignment detail; None when it does not
    (V1 shape, empty list, NULL or malformed) and the caller must fall back."""
    snap = _json(raw_snapshot)
    if not isinstance(snap, list):
        return None
    detail = False
    for control in snap:
        if not isinstance(control, dict):
            continue
        assignments = control.get("assignments")
        if not isinstance(assignments, list) or not assignments:
            continue
        detail = True
        for a in assignments:
            if not isinstance(a, dict):
                continue
            sf = a.get("sub_function")
            if isinstance(sf, str) and sf in _SUB_FUNCTIONS:
                return True
    return False if detail else None


def run_is_affected(
    raw_snapshot: object,
    raw_ids: object,
    org_hex: str | None,
    carriers: set[tuple[str, str]],
) -> bool:
    """Membership: the run's own snapshot decides when it carries assignment detail;
    otherwise control_ids_used ∩ current carriers, keyed on the run's own org."""
    by_snapshot = _snapshot_has_prevention(raw_snapshot)
    if by_snapshot is not None:
        return by_snapshot
    if org_hex is None:
        return False
    ids = _json(raw_ids)
    if not isinstance(ids, list):
        return False
    used = {h for h in (_hex(x) for x in ids) if h is not None}
    return any((org_hex, h) in carriers for h in used)


def upgrade() -> None:
    bind = op.get_bind()
    carriers: set[tuple[str, str]] = set()
    for cid, org_id in bind.execute(sa.text(CARRIERS_SQL), CARRIERS_PARAMS):
        c, o = _hex(cid), _hex(org_id)
        if c is not None and o is not None:
            carriers.add((o, c))

    candidates = bind.execute(
        sa.text(
            "SELECT id, organization_id, control_ids_used, controls_snapshot "
            "FROM risk_analysis_runs WHERE status = 'completed' AND is_stale = :f"
        ),
        {"f": False},
    ).fetchall()
    now = datetime.now(UTC).isoformat(sep=" ")
    flagged = 0
    for run_id, org_id, raw_ids, raw_snapshot in candidates:
        if not run_is_affected(raw_snapshot, raw_ids, _hex(org_id), carriers):
            continue
        bind.execute(
            sa.text("UPDATE risk_analysis_runs SET is_stale = :t WHERE id = :id"),
            {"t": True, "id": run_id},
        )
        bind.execute(
            sa.text(
                "INSERT INTO audit_log "
                "(id, organization_id, entity_type, entity_id, user_id, action, changes, timestamp) "
                "VALUES (:id, :org, 'risk_analysis_run', :eid, NULL, :action, :ch, :ts)"
            ),
            {
                "id": uuid.uuid4().hex,
                "org": org_id,
                "eid": run_id,
                "action": _ACTION,
                "ch": json.dumps({"is_stale": [False, True], "reason": ["", _REASON]}),
                "ts": now,
            },
        )
        flagged += 1

    logger.info(
        "prevention per-function stale runs: controls=%d flagged=%d",
        len({c for _, c in carriers}),
        flagged,
    )


def downgrade() -> None:
    """Documented no-op: staleness is advisory and the audit rows preserve the transition."""
