"""Prevention routed per function: d5b8f3a1c7e2 flags stale every COMPLETED, not-yet-stale
run whose OWN controls_snapshot shows a prevention sub-function (Avoidance, Deterrence or
Resistance), falling back to control_ids_used ∩ current carriers (org-keyed) for runs whose
snapshot carries no assignment detail; one audit_log row per run (user_id NULL, ids no-hyphen
hex). Rows are seeded through the REAL ORM in a separate asyncio.run(); snapshots are built
with the real ControlSnapshotV3 pydantic model."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import uuid
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import sqlalchemy as sa
from alembic.config import Config
from alembic.script import ScriptDirectory
from pytest_alembic import MigrationContext
from sqlalchemy.engine import Engine
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import idraa
from tests.migrations.conftest import add_orm_columns_missing_at_old_revision

_ROOT = Path(idraa.__file__).resolve().parent.parent.parent
_MIGRATION_PATH = (
    _ROOT / "alembic" / "versions" / "d5b8f3a1c7e2_prevention_per_function_stale_runs.py"
)


def _load(path: Path, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


mod = _load(_MIGRATION_PATH, "_test_mig_d5b8f3a1c7e2")
PRE: str = mod.down_revision
REV: str = mod.revision
COUNTER = "prevention per-function stale runs: controls={c} flagged={f}"
NAME_SENTINEL = "ZZ-CONTROL-NAME-SENTINEL"
AV = "lec_prev_avoidance"
DET = "lec_prev_deterrence"
RES = "lec_prev_resistance"
OTHER = "lec_det_visibility"
REASON = "prevention routed per function"


def _v3_snapshot(control_id: uuid.UUID, sub_functions: list[str]) -> dict[str, Any]:
    """A real V3 snapshot dict for one control (the shape run_executor persists)."""
    from idraa.models.enums import SUB_FUNCTION_UNITS, FairCamSubFunction
    from idraa.schemas.run_snapshot import ControlFunctionAssignmentSnapshotDTO, ControlSnapshotV3

    return ControlSnapshotV3(
        snapshot_version=3,
        control_id=str(control_id),
        name=NAME_SENTINEL,
        domains=["loss_event"],
        type="technical",
        assignments=[
            ControlFunctionAssignmentSnapshotDTO(
                sub_function=FairCamSubFunction(sf),
                capability_value=None,
                coverage=0.8,
                reliability=0.8,
                unit_type=SUB_FUNCTION_UNITS[FairCamSubFunction(sf)],
            )
            for sf in sub_functions
        ],
    ).model_dump(mode="json")


def _malformed(sub_function: object) -> list[dict[str, Any]]:
    return [{"control_id": str(uuid.uuid4()), "assignments": [{"sub_function": sub_function}]}]


async def _seed(async_url: str) -> dict[str, str]:
    """Returns hex ids. Controls (org 1): res_ctl (Resistance row), av_ctl, det_ctl,
    other_ctl (non-prevention); foreign_ctl (Resistance row) in org 2. Runs (org 1 unless named):
      r_res / r_av / r_det   COMPLETED, V3 snapshot shows that prevention function -> flagged
      r_other                COMPLETED, V3 snapshot shows only a non-prevention function -> not
      r_lookalike            COMPLETED, sub-function 'lec_prevXavoidance'              -> not
      r_malformed            COMPLETED, sub_function values None / 3 / list / dict     -> not
      r_already              COMPLETED, already stale, shows Resistance        -> untouched
      r_queued/r_running/r_failed  wrong status, shows Resistance               -> not
      r_empty                COMPLETED, empty snapshot, no controls                    -> not
      r_v1                   COMPLETED, V1-shaped snapshot, ids name res_ctl           -> flagged
      r_v1_other             COMPLETED, V1-shaped snapshot, ids name other_ctl         -> not
      r_v1_removed           COMPLETED, V1-shaped snapshot, ids name removed_v1 whose
                             Resistance row is deleted after the run (no longer a
                             carrier, so the fallback finds nothing)                   -> not
      r_foreign              COMPLETED, empty snapshot, ids name org 2's foreign_ctl   -> not
      r_removed              COMPLETED, V3 snapshot shows Resistance on a control whose row
                             is deleted after the run                                  -> flagged
    """
    from idraa.db import _install_sqlite_pragmas, strict_json_dumps
    from idraa.models.control import Control
    from idraa.models.control_function_assignment import ControlFunctionAssignment
    from idraa.models.enums import ControlType, FairCamSubFunction, IndustryType, OrganizationSize
    from idraa.models.organization import Organization
    from idraa.models.risk_analysis_run import RiskAnalysisRun, RunStatus, RunType

    engine = create_async_engine(async_url, json_serializer=strict_json_dumps)
    _install_sqlite_pragmas(engine)
    out: dict[str, str] = {}
    try:
        sm = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        async with sm() as db:
            org = Organization(
                name="prevention probe org",
                industry_type=IndustryType.INFORMATION,
                organization_size=OrganizationSize.MEDIUM,
            )
            org2 = Organization(
                name="prevention probe org 2",
                industry_type=IndustryType.INFORMATION,
                organization_size=OrganizationSize.MEDIUM,
            )
            db.add_all([org, org2])
            await db.flush()

            def _control(owner: Organization) -> Control:
                c = Control(
                    organization_id=owner.id, name=NAME_SENTINEL, type=ControlType.TECHNICAL
                )
                db.add(c)
                return c

            res_ctl, av_ctl, det_ctl = _control(org), _control(org), _control(org)
            other_ctl, removed, foreign = _control(org), _control(org), _control(org2)
            removed_v1 = _control(org)
            await db.flush()
            rows = [
                (res_ctl, FairCamSubFunction.LEC_PREV_RESISTANCE),
                (av_ctl, FairCamSubFunction.LEC_PREV_AVOIDANCE),
                (det_ctl, FairCamSubFunction.LEC_PREV_DETERRENCE),
                (other_ctl, FairCamSubFunction.LEC_DET_VISIBILITY),
                (removed, FairCamSubFunction.LEC_PREV_RESISTANCE),
                (removed_v1, FairCamSubFunction.LEC_PREV_RESISTANCE),
                (foreign, FairCamSubFunction.LEC_PREV_RESISTANCE),
            ]
            for c, sf in rows:
                db.add(
                    ControlFunctionAssignment(
                        control_id=c.id,
                        organization_id=c.organization_id,
                        sub_function=sf,
                        capability_value=None,
                        coverage=0.8,
                        reliability=0.8,
                    )
                )
            await db.flush()

            def _run(
                key: str,
                controls: list[Control],
                status: RunStatus,
                *,
                snapshot: list[dict[str, Any]],
                stale: bool = False,
                owner: Organization = org,
            ) -> None:
                r = RiskAnalysisRun(
                    organization_id=owner.id,
                    scenario_id=None,
                    run_type=RunType.AGGREGATE,
                    status=status,
                    mc_iterations=1000,
                    inputs_hash=f"h-{key}",
                    control_ids_used=[str(c.id) for c in controls],
                    is_stale=stale,
                    controls_snapshot=snapshot,
                )
                db.add(r)
                out[key] = r.id.hex

            snap_res = [_v3_snapshot(res_ctl.id, [RES, OTHER])]
            v1 = [
                {
                    "snapshot_version": 1,
                    "control_id": str(res_ctl.id),
                    "name": NAME_SENTINEL,
                    "control_strength": 0.5,
                    "control_reliability": 0.8,
                    "control_coverage": 0.8,
                    "domain": "loss_event",
                    "function": "prevent",
                    "type": "technical",
                }
            ]
            v1_removed = [{**v1[0], "control_id": str(removed_v1.id)}]
            done = RunStatus.COMPLETED
            _run("r_res", [res_ctl], done, snapshot=snap_res)
            _run("r_av", [av_ctl], done, snapshot=[_v3_snapshot(av_ctl.id, [AV])])
            _run("r_det", [det_ctl], done, snapshot=[_v3_snapshot(det_ctl.id, [DET])])
            _run("r_other", [other_ctl], done, snapshot=[_v3_snapshot(other_ctl.id, [OTHER])])
            _run("r_lookalike", [other_ctl], done, snapshot=_malformed("lec_prevXavoidance"))
            bad = [
                {"control_id": "x", "assignments": [{"sub_function": v}, "not-a-dict"]}
                for v in (None, 3, [RES], {"a": 1})
            ]
            _run("r_malformed", [other_ctl], done, snapshot=bad)
            _run("r_already", [res_ctl], done, snapshot=snap_res, stale=True)
            _run("r_queued", [res_ctl], RunStatus.QUEUED, snapshot=snap_res)
            _run("r_running", [res_ctl], RunStatus.RUNNING, snapshot=snap_res)
            _run("r_failed", [res_ctl], RunStatus.FAILED, snapshot=snap_res)
            _run("r_empty", [], done, snapshot=[])
            _run("r_v1", [res_ctl], done, snapshot=v1)
            _run("r_v1_other", [other_ctl], done, snapshot=v1)
            _run("r_v1_removed", [removed_v1], done, snapshot=v1_removed)
            _run("r_foreign", [foreign], done, snapshot=[])
            _run("r_removed", [removed], done, snapshot=[_v3_snapshot(removed.id, [RES])])
            await db.flush()
            await db.execute(
                sa.delete(ControlFunctionAssignment).where(
                    ControlFunctionAssignment.control_id.in_([removed.id, removed_v1.id])
                )
            )
            await db.commit()
    finally:
        await engine.dispose()
    return out


def _is_stale(engine: Engine, run_hex: str) -> bool:
    with engine.connect() as conn:
        return bool(
            conn.execute(
                sa.text("SELECT is_stale FROM risk_analysis_runs WHERE id = :id"), {"id": run_hex}
            ).scalar_one()
        )


def _audit_rows(engine: Engine) -> list[dict[str, object]]:
    with engine.connect() as conn:
        return [
            dict(r)
            for r in conn.execute(
                sa.text(
                    "SELECT id, organization_id, entity_type, entity_id, user_id, action, changes "
                    "FROM audit_log WHERE action = 'run.flagged_stale' ORDER BY entity_id"
                )
            )
            .mappings()
            .all()
        ]


@pytest.fixture
def seeded(
    alembic_runner: MigrationContext, alembic_config: Config, alembic_engine: Engine
) -> dict[str, str]:
    alembic_runner.migrate_up_to(PRE)
    add_orm_columns_missing_at_old_revision(alembic_engine)
    url = alembic_config.get_main_option("sqlalchemy.url")
    assert url is not None
    return asyncio.run(_seed(url))


FLAGGED_KEYS = ("r_res", "r_av", "r_det", "r_v1", "r_removed")
UNFLAGGED_KEYS = (
    "r_other",
    "r_lookalike",
    "r_malformed",
    "r_queued",
    "r_running",
    "r_failed",
    "r_empty",
    "r_v1_other",
    "r_v1_removed",
    "r_foreign",
)


def test_only_completed_unstale_affected_runs_are_flagged(
    seeded: dict[str, str],
    alembic_runner: MigrationContext,
    alembic_engine: Engine,
    capsys: pytest.CaptureFixture[str],
) -> None:
    capsys.readouterr()
    alembic_runner.migrate_up_to(REV)
    err = capsys.readouterr().err
    for key in FLAGGED_KEYS:
        assert _is_stale(alembic_engine, seeded[key]) is True, key
    for key in UNFLAGGED_KEYS:
        assert _is_stale(alembic_engine, seeded[key]) is False, key
    assert _is_stale(alembic_engine, seeded["r_already"]) is True  # was already stale
    # Current carriers: res_ctl, av_ctl, det_ctl, foreign (removed / removed_v1 lost their
    # rows) -> controls=4;
    # flagged = 5; r_already neither rewritten nor counted.
    assert COUNTER.format(c=4, f=5) in err
    assert NAME_SENTINEL not in err


def test_each_prevention_function_flags_alone(
    seeded: dict[str, str], alembic_runner: MigrationContext, alembic_engine: Engine
) -> None:
    alembic_runner.migrate_up_to(REV)
    for key in ("r_av", "r_det", "r_res"):
        assert _is_stale(alembic_engine, seeded[key]) is True, key


def test_snapshot_membership_survives_a_later_assignment_delete(
    seeded: dict[str, str], alembic_runner: MigrationContext, alembic_engine: Engine
) -> None:
    alembic_runner.migrate_up_to(REV)
    assert _is_stale(alembic_engine, seeded["r_removed"]) is True


def test_fallback_never_matches_a_foreign_org_carrier(
    seeded: dict[str, str], alembic_runner: MigrationContext, alembic_engine: Engine
) -> None:
    alembic_runner.migrate_up_to(REV)
    assert _is_stale(alembic_engine, seeded["r_foreign"]) is False
    assert seeded["r_foreign"] not in {str(r["entity_id"]) for r in _audit_rows(alembic_engine)}


def test_one_audit_row_per_flagged_run_with_system_actor_hex_ids_and_reason(
    seeded: dict[str, str], alembic_runner: MigrationContext, alembic_engine: Engine
) -> None:
    alembic_runner.migrate_up_to(REV)
    rows = _audit_rows(alembic_engine)
    assert len(rows) == len(FLAGGED_KEYS)
    assert {str(r["entity_id"]) for r in rows} == {seeded[k] for k in FLAGGED_KEYS}
    with alembic_engine.connect() as conn:
        run_org = {
            str(r[0]): str(r[1])
            for r in conn.execute(sa.text("SELECT id, organization_id FROM risk_analysis_runs"))
        }
    for row in rows:
        assert row["entity_type"] == "risk_analysis_run"
        assert str(row["organization_id"]) == run_org[str(row["entity_id"])]
        assert row["user_id"] is None
        assert str(row["id"]) == uuid.UUID(hex=str(row["id"])).hex
        assert json.loads(str(row["changes"])) == {
            "is_stale": [False, True],
            "reason": ["", REASON],
        }


def test_second_application_is_idempotent(
    seeded: dict[str, str],
    alembic_runner: MigrationContext,
    alembic_engine: Engine,
    alembic_config: Config,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from alembic import command

    alembic_runner.migrate_up_to(REV)
    assert len(_audit_rows(alembic_engine)) == len(FLAGGED_KEYS)
    command.stamp(alembic_config, PRE)
    capsys.readouterr()
    alembic_runner.migrate_up_to(REV)
    assert COUNTER.format(c=4, f=0) in capsys.readouterr().err
    assert len(_audit_rows(alembic_engine)) == len(FLAGGED_KEYS)


@pytest.mark.parametrize("json_text", ["null", "[]"], ids=["json-null", "json-empty-list"])
def test_run_with_json_null_or_empty_columns_is_ignored(
    seeded: dict[str, str], alembic_runner: MigrationContext, alembic_engine: Engine, json_text: str
) -> None:
    with alembic_engine.begin() as conn:
        conn.execute(
            sa.text(
                "UPDATE risk_analysis_runs SET control_ids_used = :j, controls_snapshot = :j "
                "WHERE id = :id"
            ),
            {"j": json_text, "id": seeded["r_empty"]},
        )
    alembic_runner.migrate_up_to(REV)
    assert _is_stale(alembic_engine, seeded["r_empty"]) is False


def test_no_carriers_and_no_snapshot_hits_means_nothing_flagged(
    alembic_runner: MigrationContext, alembic_engine: Engine, capsys: pytest.CaptureFixture[str]
) -> None:
    alembic_runner.migrate_up_to(PRE)
    capsys.readouterr()
    alembic_runner.migrate_up_to(REV)
    assert COUNTER.format(c=0, f=0) in capsys.readouterr().err
    assert _audit_rows(alembic_engine) == []


def test_downgrade_is_a_documented_noop(
    seeded: dict[str, str], alembic_runner: MigrationContext, alembic_engine: Engine
) -> None:
    alembic_runner.migrate_up_to(REV)
    assert _is_stale(alembic_engine, seeded["r_res"]) is True
    alembic_runner.migrate_down_to(PRE)
    assert _is_stale(alembic_engine, seeded["r_res"]) is True
    assert len(_audit_rows(alembic_engine)) == len(FLAGGED_KEYS)


def test_alembic_heads_is_single(alembic_config: Config) -> None:
    heads = ScriptDirectory.from_config(alembic_config).get_heads()
    assert len(heads) == 1


def test_carrier_query_binds_exactly_the_three_names() -> None:
    assert mod.CARRIERS_PARAMS == {"a": AV, "d": DET, "r": RES}
    assert set(mod.CARRIERS_PARAMS.values()) == set(mod._SUB_FUNCTIONS)
    assert "IN (:a, :d, :r)" in mod.CARRIERS_SQL
    assert "LIKE" not in mod.CARRIERS_SQL.upper()


@pytest.mark.parametrize("value", [None, 3, [RES], {"a": 1}, "lec_prevXavoidance", RES.upper()])
def test_malformed_sub_function_values_do_not_raise_and_do_not_flag(value: object) -> None:
    snap = json.dumps([{"control_id": "x", "assignments": [{"sub_function": value}, "nope", 5]}])
    assert mod.run_is_affected(snap, "[]", uuid.uuid4().hex, set()) is False


def test_run_is_affected_is_pure_and_shape_tolerant() -> None:
    cid, org = uuid.uuid4(), uuid.uuid4()
    carriers = {(org.hex, cid.hex)}
    v3 = json.dumps([{"control_id": str(cid), "assignments": [{"sub_function": RES}]}])
    v3_other = json.dumps([{"control_id": str(cid), "assignments": [{"sub_function": OTHER}]}])
    v1 = json.dumps([{"snapshot_version": 1, "control_id": str(cid)}])
    ids = json.dumps([str(cid)])
    assert mod.run_is_affected(v3, "[]", org.hex, set()) is True  # snapshot alone decides
    assert mod.run_is_affected(v3_other, ids, org.hex, carriers) is False  # detail says no
    assert mod.run_is_affected(v1, ids, org.hex, carriers) is True  # fallback, same org
    assert mod.run_is_affected(v1, ids, uuid.uuid4().hex, carriers) is False  # foreign org
    assert mod.run_is_affected(v1, ids, None, carriers) is False
    assert mod.run_is_affected(None, None, org.hex, carriers) is False
    assert mod.run_is_affected("not json", "not json", org.hex, carriers) is False
    assert mod.run_is_affected("[]", json.dumps([cid.hex]), org.hex, carriers) is True
