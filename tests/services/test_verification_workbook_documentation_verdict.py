"""#330: the Documentation sheet's composition verdict follows every fail-loud cell.

The verdict used to come from the snapshot-level reconstructible result only, so a snapshot
that recomposed cleanly but whose formula could not be built still read FAITHFUL while the
data sheet carried a labelled fail-loud cell instead of the formula.
"""

from __future__ import annotations

import io
import re
from typing import Any

import openpyxl
import pytest

import idraa.services.verification_workbook_let as vwl
from idraa.services.verification_workbook import (
    build_aggregate_let_workbook,
    build_single_run_let_workbook,
)
from tests.services import test_verification_workbook as _base

# The shared fixtures of the sibling module are unannotated; reach them through Any.
_b: Any = _base
_let_run: Any = _b._let_run
_make_aggregate_let_run: Any = _b._make_aggregate_let_run
_make_org: Any = _b._make_org
_v3_snap_dict: Any = _b._v3_snap_dict

_FAITHFUL_LINE = (
    "Composition result for this run: FAITHFUL — the residual block was re-derived from "
    "the frozen control snapshot and matches what the engine applied."
)
_LEGACY_DEGRADED_LINE = (
    "Composition result for this run: DEGRADED — the residual block could NOT be "
    "re-derived (legacy/non-V3 snapshot or the fair_cam unit table drifted since "
    "execution); the App residual value is shown instead of an in-Excel residual MC."
)


def _strings(wb_bytes: bytes, sheet: str) -> list[str]:
    wb = openpyxl.load_workbook(io.BytesIO(wb_bytes), data_only=False)
    return [c.value for r in wb[sheet].iter_rows() for c in r if isinstance(c.value, str)]


def _composition_line(wb_bytes: bytes) -> str:
    lines = [
        s
        for s in _strings(wb_bytes, "Documentation")
        if s.startswith("Composition result for this run:")
    ]
    assert len(lines) == 1, lines
    return lines[0]


def _let_anchor_count(wb_bytes: bytes, sheet: str) -> int:
    wb = openpyxl.load_workbook(io.BytesIO(wb_bytes), data_only=False)
    return sum(
        1
        for r in wb[sheet].iter_rows()
        for c in r
        if "LET" in (getattr(c.value, "text", None) or "")
    )


def _beta_tef_single_run() -> Any:
    """Snapshot recomposes cleanly (no legacy/drift) but a BETA in the TEF slot is not
    param-scalable, so ``scenario_let_formula`` raises and the MC sheet degrades."""
    run = _let_run(controls_snapshot=[_v3_snap_dict()])
    run.scenario_inputs_snapshot["scenarios"][0]["threat_event_frequency"] = {
        "distribution": "beta",
        "alpha": 2.0,
        "beta": 5.0,
    }
    return run


def test_degraded_when_the_single_run_formula_fails_to_build() -> None:
    out = build_single_run_let_workbook(_beta_tef_single_run(), _make_org())
    # Precondition: the labelled fail-loud cell IS on the MC sheet and no LET was emitted.
    assert "not reconstructible" in " ".join(_strings(out, "MC")).lower()
    assert _let_anchor_count(out, "MC") == 0

    line = _composition_line(out)
    assert line.startswith("Composition result for this run: DEGRADED")
    assert "FAITHFUL" not in line
    # The cause names what failed, not the snapshot (which did recompose).
    assert "Monte Carlo formula could not be built" in line


def test_degraded_when_only_the_worked_example_fails_to_build(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_invcdf = vwl._invcdf

    def _fail_on_cell_refs(
        dist_dict: dict[str, Any], uniform_var: str, u_sel: str | None = None
    ) -> str:
        # The worked example passes a scalar cell ref ("A12"); the LET passes its own
        # variable names, so only the worked example fails.
        if re.fullmatch(r"[A-Z]{1,3}\d+", uniform_var):
            raise ValueError("forced worked-example failure")
        return str(real_invcdf(dist_dict, uniform_var, u_sel))

    monkeypatch.setattr(vwl, "_invcdf", _fail_on_cell_refs)
    out = build_single_run_let_workbook(_let_run(), _make_org())
    assert _let_anchor_count(out, "MC") == 1, "the LET itself must still build in this case"
    assert "worked example unavailable" in " ".join(_strings(out, "MC")).lower()

    line = _composition_line(out)
    assert line.startswith("Composition result for this run: DEGRADED")
    assert "worked example could not be built" in line


def test_degraded_when_an_aggregate_scenario_fails_to_emit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run, info = _make_aggregate_let_run(include_nonrecon=False)
    real = vwl.scenario_let_formula
    fail_name = info["names"][1]

    def _raising(scenario: dict[str, Any], mults: dict[str, float], n: int) -> str:
        if str(scenario.get("scenario_name")) == fail_name:
            raise ValueError("forced emit failure")
        return real(scenario, mults, n)

    monkeypatch.setattr(vwl, "scenario_let_formula", _raising)
    out = build_aggregate_let_workbook(run, _make_org())
    # Precondition: the emit-fail row is on the Aggregate sheet.
    assert "let emit failed at build" in " ".join(_strings(out, "Aggregate")).lower()

    line = _composition_line(out)
    assert line.startswith("Composition result for this run: DEGRADED")
    assert "FAITHFUL" not in line
    assert "1 scenario(s) passed the re-derivation gate" in line
    assert "Monte Carlo formula could not be built" in line


def test_faithful_and_legacy_degraded_wording_unchanged() -> None:
    # FAITHFUL stays exactly as before for single-run and aggregate runs that build everything.
    assert _composition_line(build_single_run_let_workbook(_let_run(), _make_org())) == (
        _FAITHFUL_LINE
    )
    run, _ = _make_aggregate_let_run(include_nonrecon=False)
    assert _composition_line(build_aggregate_let_workbook(run, _make_org())) == _FAITHFUL_LINE

    # A legacy snapshot keeps its existing DEGRADED sentence and gains no build-failure clause.
    legacy = {
        "snapshot_version": 1,
        "control_id": "c1",
        "control_strength": 0.5,
        "control_reliability": 0.9,
        "control_coverage": 1.0,
    }
    line = _composition_line(
        build_single_run_let_workbook(_let_run(controls_snapshot=[legacy]), _make_org())
    )
    assert line == _LEGACY_DEGRADED_LINE
