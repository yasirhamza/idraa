"""Workbook guard for runs that predate per-function prevention routing.

A run is routing-current iff its stored ``composition_provenance`` carries the
``lec_prevention_threat_event`` entry. An older run that carries a prevention control
must show the stored App residual and the stated reason, never a residual recomposed
under today's routing.
"""

from __future__ import annotations

import io
from typing import Any

import fair_cam.models.sub_function as fc_sf
import openpyxl
import pytest
from fair_cam.risk_engine.group_composition import build_composition_provenance
from openpyxl.worksheet.formula import ArrayFormula

from idraa.services.verification_workbook import (
    _FAIL_LOUD_TEXT,
    _LEGACY_OR_DRIFT_CAUSE,
    _PREDATES_ROUTING_TEXT,
    _residual_reconstructible,
    build_aggregate_let_workbook,
    build_single_run_let_workbook,
    run_is_routing_current,
    snapshot_has_prevention,
)
from tests.services import test_verification_workbook as _base

# The shared fixtures of the sibling module are unannotated; reach them through Any.
_b: Any = _base
_let_run: Any = _b._let_run
_make_aggregate_let_run: Any = _b._make_aggregate_let_run
_make_org: Any = _b._make_org
_scenario_inputs_snapshot: Any = _b._scenario_inputs_snapshot
_v3_assignment: Any = _b._v3_assignment
_v3_control: Any = _b._v3_control

_PREV = ("lec_prev_avoidance", "lec_prev_deterrence", "lec_prev_resistance")


def _snap_resistance() -> list[dict[str, Any]]:
    return [_v3_control("c1", [_v3_assignment("lec_prev_resistance", "probability")])]


def _snap_no_target() -> list[dict[str, Any]]:
    # dsc_prev_communication: empty-target meta leaf -> "no standalone node target" note.
    return [_v3_control("c2", [_v3_assignment("dsc_prev_communication", "probability")])]


def _sheet_strings(wb_bytes: bytes, sheet: str) -> list[str]:
    wb = openpyxl.load_workbook(io.BytesIO(wb_bytes), data_only=False)
    return [c.value for r in wb[sheet].iter_rows() for c in r if isinstance(c.value, str)]


def _formula_cells(wb_bytes: bytes, sheet: str) -> list[str]:
    wb = openpyxl.load_workbook(io.BytesIO(wb_bytes), data_only=False)
    out: list[str] = []
    for r in wb[sheet].iter_rows():
        for c in r:
            v = c.value
            if isinstance(v, ArrayFormula):
                out.append(str(v.text))
            elif c.data_type == "f" and isinstance(v, str):
                out.append(v)
    return out


def _old_single_run(controls: list[dict[str, Any]]) -> Any:
    run = _let_run(controls_snapshot=controls)
    run.weight_robustness = None
    run.simulation_results.pop("composition_provenance", None)
    return run


def ctl(cid: str, *subs: str) -> dict[str, Any]:
    result: dict[str, Any] = _v3_control(cid, [_v3_assignment(s, "probability") for s in subs])
    return result


def test_routing_current_predicate() -> None:
    assert run_is_routing_current(build_composition_provenance()) is True
    assert run_is_routing_current([{"group": "lec_prevention"}]) is False
    assert (
        run_is_routing_current(
            [{"group": "x"}, {"group": "y"}, {"group": "lec_prevention_threat_event"}]
        )
        is True
    )
    bad: object
    for bad in (None, {}, "x", [None, 3, "s"], [{"group": 7}], [{"group": ["a"]}]):
        assert run_is_routing_current(bad) is False


def test_snapshot_has_prevention() -> None:
    # match only in the last assignment of the last of three controls
    snap = [
        ctl("a", "dsc_prev_communication"),
        ctl("b", "lec_det_visibility", "dsc_prev_communication"),
        ctl("c", "lec_det_visibility", "lec_prev_deterrence"),
    ]
    assert snapshot_has_prevention(snap) is True
    for name in _PREV:
        assert snapshot_has_prevention([ctl("x", name)]) is True
    assert (
        snapshot_has_prevention([ctl("a", "dsc_prev_communication", "lec_det_visibility")]) is False
    )
    assert snapshot_has_prevention([]) is False
    bad: object
    for bad in (
        None,
        {},
        "x",
        [None],
        [{"assignments": None}],
        [{"assignments": [3, {"sub_function": ["lec_prev_resistance"]}]}],
        [{"assignments": [{"sub_function": "lec_prev_resistance_x"}]}],
    ):
        assert snapshot_has_prevention(bad) is False


def test_old_prevention_run_is_not_recomposed() -> None:
    assert _residual_reconstructible(_snap_resistance(), routing_current=False) == (
        False,
        None,
        _PREDATES_ROUTING_TEXT,
    )


def test_old_run_without_prevention_recomposes() -> None:
    ok, mults, reason = _residual_reconstructible(_snap_no_target(), routing_current=False)
    assert ok is True and mults is not None and reason is None


def test_current_prevention_run_recomposes() -> None:
    ok, mults, reason = _residual_reconstructible(_snap_resistance(), routing_current=True)
    assert ok is True and mults is not None and reason is None
    assert mults["threat_event_frequency"] == 1.0  # Resistance acts on Vulnerability only
    assert mults["vulnerability"] < 1.0


def test_drifted_snapshot_keeps_the_existing_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    mutated = dict(fc_sf.SUB_FUNCTION_UNITS)
    mutated[fc_sf.FairCamSubFunction("lec_prev_resistance")] = fc_sf.UnitType.ELAPSED_TIME
    monkeypatch.setattr(fc_sf, "SUB_FUNCTION_UNITS", mutated)
    assert _residual_reconstructible(_snap_resistance(), routing_current=False) == (
        False,
        None,
        _FAIL_LOUD_TEXT,
    )


def test_single_run_workbook_old_prevention_run() -> None:
    controls = [
        _v3_control(
            "c1",
            [
                _v3_assignment("lec_prev_avoidance", "probability"),
                _v3_assignment("lec_prev_deterrence", "probability"),
                _v3_assignment("lec_prev_resistance", "probability"),
                _v3_assignment("dsc_prev_communication", "probability"),
            ],
        )
    ]
    out = build_single_run_let_workbook(_old_single_run(controls), _make_org())

    mc = _sheet_strings(out, "MC")
    assert _PREDATES_ROUTING_TEXT in mc
    assert not any("LET(" in f for f in _formula_cells(out, "MC"))
    # the stored app residual is shown (400,000 from the fixture), not a recomposed one
    wb = openpyxl.load_workbook(io.BytesIO(out), data_only=False)
    numbers = [
        c.value for r in wb["MC"].iter_rows() for c in r if isinstance(c.value, (int, float))
    ]
    assert 400_000.0 in numbers

    doc = " ".join(_sheet_strings(out, "Documentation"))
    assert _PREDATES_ROUTING_TEXT in doc
    assert "unit table drifted since execution" not in doc

    ctrl = _sheet_strings(out, "Controls")
    for sf in _PREV:
        rows = [s for s in ctrl if s.startswith(f"  {sf}:") and _PREDATES_ROUTING_TEXT in s]
        assert len(rows) == 1, (sf, rows)
        # no routed formula label or Low/Typical/High row for it
        assert not [s for s in ctrl if s.startswith(f"  {sf} →")]
    assert not any("LET(" in f for f in _formula_cells(out, "Controls"))
    joined = " ".join(ctrl)
    assert "No standalone-formula assignments" not in joined
    assert "(No PROBABILITY assignments with node targets.)" not in joined
    # a non-prevention assignment of the same run keeps its existing note
    assert any(
        s.startswith("  dsc_prev_communication:") and "no standalone node target" in s for s in ctrl
    )


def test_aggregate_workbook_old_run() -> None:
    run, _ = _make_aggregate_let_run(include_nonrecon=False)
    run.simulation_results.pop("composition_provenance", None)
    run.controls_snapshot = [
        _v3_control("cA", [_v3_assignment("dsc_prev_communication", "probability")]),
        _v3_control("cB", [_v3_assignment("dsc_prev_communication", "probability")]),
        _v3_control("cP", [_v3_assignment("lec_prev_resistance", "probability")]),
    ]
    run.aggregate_control_ids_per_scenario = {"s1": ["cA"], "s2": ["cB"], "s3": ["cP"]}
    out = build_aggregate_let_workbook(run, _make_org())

    agg = _sheet_strings(out, "Aggregate")
    anchors = [f for f in _formula_cells(out, "Aggregate") if "LET(" in f]
    assert len(anchors) == 2  # the first two recompose; the third has no block
    # Both cells hold exactly the reason text, so pin them by row: the summary-list entry
    # sits in the row of the excluded scenario (its name in column A, reason in column D);
    # the marker row is a row whose only filled cell is the text itself.
    ws = openpyxl.load_workbook(io.BytesIO(out), data_only=False)["Aggregate"]
    rows = [[c.value for c in r] for r in ws.iter_rows()]
    third = [r for r in rows if r[0] == "Non-recon C"]
    assert len(third) == 1 and third[0][3] == _PREDATES_ROUTING_TEXT
    marker = [r for r in rows if r[0] == _PREDATES_ROUTING_TEXT]
    assert len(marker) == 1 and all(v is None for v in marker[0][1:])
    assert sum(1 for s in agg if _PREDATES_ROUTING_TEXT in s) == 2

    doc = " ".join(_sheet_strings(out, "Documentation"))
    assert _PREDATES_ROUTING_TEXT in doc
    assert "DEGRADED" in doc
    assert "Composition result for this run: FAITHFUL" not in doc

    ctrl = _sheet_strings(out, "Controls")
    assert [
        s for s in ctrl if s.startswith("  lec_prev_resistance:") and _PREDATES_ROUTING_TEXT in s
    ]
    assert not [s for s in ctrl if s.startswith("  lec_prev_resistance →")]


def test_aggregate_documentation_degraded_on_drift_and_faithful_when_all_recompose() -> None:
    # One non-scalable (legacy/drift family) exclusion: DEGRADED with that cause.
    run, _ = _make_aggregate_let_run(include_nonrecon=True)
    doc = " ".join(_sheet_strings(build_aggregate_let_workbook(run, _make_org()), "Documentation"))
    assert "Composition result for this run: DEGRADED" in doc
    assert "legacy/non-V3 snapshot, unit-table drift or non-scalable input" in doc
    assert (
        _PREDATES_ROUTING_TEXT
        not in doc.split("COMPOSITION AS INPUT")[1].split("For the residual")[0]
    )

    run, _ = _make_aggregate_let_run(include_nonrecon=False)
    doc = " ".join(_sheet_strings(build_aggregate_let_workbook(run, _make_org()), "Documentation"))
    assert "Composition result for this run: FAITHFUL" in doc


def test_aggregate_marker_rows_one_per_cause() -> None:
    run, _ = _make_aggregate_let_run(include_nonrecon=True)  # s3: BETA TEF, non-scalable
    run.simulation_results.pop("composition_provenance", None)
    run.controls_snapshot = [
        _v3_control("cP", [_v3_assignment("lec_prev_avoidance", "probability")])
    ]
    run.aggregate_control_ids_per_scenario = {"s1": [], "s2": ["cP"], "s3": []}
    out = build_aggregate_let_workbook(run, _make_org())
    agg = _sheet_strings(out, "Aggregate")
    assert sum(1 for s in agg if s == _PREDATES_ROUTING_TEXT) == 2  # list entry + marker
    assert sum(1 for s in agg if s == _FAIL_LOUD_TEXT) == 1  # one marker, one per cause
    doc = " ".join(_sheet_strings(out, "Documentation"))
    assert "DEGRADED" in doc
    assert _PREDATES_ROUTING_TEXT in doc
    assert "legacy/non-V3 snapshot, unit-table drift or non-scalable input" in doc


def test_aggregate_unit_table_drift_cause_is_distinct_from_routing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # s1 is excluded because the unit table drifted (a non-prevention control, so only
    # drift can explain it); s2 carries a prevention control on a run that predates routing.
    mutated = dict(fc_sf.SUB_FUNCTION_UNITS)
    mutated[fc_sf.FairCamSubFunction("dsc_prev_communication")] = fc_sf.UnitType.ELAPSED_TIME
    monkeypatch.setattr(fc_sf, "SUB_FUNCTION_UNITS", mutated)
    run, _ = _make_aggregate_let_run(include_nonrecon=False)
    run.simulation_results.pop("composition_provenance", None)
    run.controls_snapshot = [
        _v3_control("cD", [_v3_assignment("dsc_prev_communication", "probability")]),
        _v3_control("cP", [_v3_assignment("lec_prev_resistance", "probability")]),
    ]
    run.aggregate_control_ids_per_scenario = {"s1": ["cD"], "s2": ["cP"], "s3": []}
    out = build_aggregate_let_workbook(run, _make_org())
    agg = _sheet_strings(out, "Aggregate")
    # one marker row per cause
    assert sum(1 for s in agg if s == _PREDATES_ROUTING_TEXT) == 2  # list entry + marker
    assert sum(1 for s in agg if s == _FAIL_LOUD_TEXT) == 1
    doc = " ".join(_sheet_strings(out, "Documentation"))
    assert "DEGRADED" in doc
    assert _PREDATES_ROUTING_TEXT in doc
    assert _LEGACY_OR_DRIFT_CAUSE in doc  # the drift cause keeps its existing wording


def test_formula_build_failure_keeps_the_fail_loud_text() -> None:
    run = _let_run(controls_snapshot=_snap_no_target())
    run.weight_robustness = None
    scen = _scenario_inputs_snapshot()
    scen["scenarios"][0]["threat_event_frequency"] = {
        "distribution": "beta",
        "alpha": 2.0,
        "beta": 5.0,
    }
    run.scenario_inputs_snapshot = scen
    out = build_single_run_let_workbook(run, _make_org())
    mc = _sheet_strings(out, "MC")
    assert _FAIL_LOUD_TEXT in mc
    assert _PREDATES_ROUTING_TEXT not in mc


def test_current_run_workbook_has_no_routing_note() -> None:
    run = _let_run(controls_snapshot=_snap_resistance())
    run.weight_robustness = None
    out = build_single_run_let_workbook(run, _make_org())
    for sheet in ("MC", "Documentation", "Controls"):
        assert not [s for s in _sheet_strings(out, sheet) if _PREDATES_ROUTING_TEXT in s]
