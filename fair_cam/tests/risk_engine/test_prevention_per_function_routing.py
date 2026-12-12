"""Prevention routed per function (register C4a).

Avoidance and Deterrence reduce Threat Event Frequency only; Resistance reduces
Vulnerability only. ``LEC_PREVENTION`` is a target-less OR composite of the two
leaf groups, so the reported ``E_prev`` is still the three-way OR.

Hand-math, weights 0.8 (TEF) / 0.9 (Vulnerability):
  one function at E = 0.9 * 1.0 * 0.9 = 0.81:
      TEF side   1 - 0.8 * 0.81 = 0.352        Resistance  1 - 0.9 * 0.81 = 0.271
  Avoidance 0.5 + Deterrence 0.5: OR = 0.75 -> 1 - 0.8 * 0.75 = 0.4
  Avoidance 0.5 + Resistance 0.5: 1 - 0.4 = 0.6 and 1 - 0.45 = 0.55; E_prev 0.75
  golden fixture a = d = r = 0.9: 1 - 0.8 * 0.99 = 0.208 and 1 - 0.81 = 0.19
"""

from __future__ import annotations

import copy

import numpy as np
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from fair_cam.composition import or_compose
from fair_cam.models.composition_topology import (
    GROUP_MEMBERSHIP,
    GROUP_NODE_MAPPING,
    GROUP_TYPE,
    OR_COMPOSITE_GROUPS,
    OR_COMPOSITE_RECIPES,
    PAIR_GROUPS,
    GroupType,
    sub_function_to_group,
)
from fair_cam.models.composition_topology import BooleanGroup as G
from fair_cam.models.control import Control
from fair_cam.models.sub_function import FairCamSubFunction
from fair_cam.risk_engine.control_attribution import reduction_from_composition
from fair_cam.risk_engine.control_aware import _group_comp_to_node_multipliers
from fair_cam.risk_engine.group_composition import (
    build_composition_provenance,
    build_group_effectiveness_reports,
    compose_groups,
    finalize_composition,
    precompose_parts,
)
from fair_cam.risk_engine.group_composition_batched import (
    _batched_lec_group_effectiveness,
    finalize_reduce_batched,
    stack_node_weight_arrays,
)
from fair_cam.tests.risk_engine._helpers import make_control

SF = FairCamSubFunction

_TEF = "threat_event_frequency"
_VULN = "vulnerability"
_PREVENTION = (SF.LEC_PREV_AVOIDANCE, SF.LEC_PREV_DETERRENCE, SF.LEC_PREV_RESISTANCE)
# (tef, vuln, primary, secondary, ale) with ale = tef * vuln * (pl + sl) = 1.0,
# so v(S) is a fraction of base ALE.
_UNIT_BASE = (1.0, 1.0, 1.0, 0.0, 1.0)


def _c(
    cid: str, sf: SF, capability: float, coverage: float = 1.0, reliability: float = 1.0
) -> Control:
    return make_control(
        control_id=cid,
        assignments=[(sf.value, "probability", capability)],
        coverage=coverage,
        reliability=reliability,
    )


def _mults(controls: list[Control]) -> dict[str, float]:
    return _group_comp_to_node_multipliers(compose_groups(controls))


def _v(controls: list[Control]) -> float:
    return reduction_from_composition(_UNIT_BASE, compose_groups(controls))


# ----------------------------------------------------------------- pins ---- #


def test_resistance_only_leaves_tef_untouched() -> None:
    m = _mults([_c("r", SF.LEC_PREV_RESISTANCE, 0.9, 1.0, 0.9)])
    assert m[_TEF] == 1.0
    assert m[_VULN] == pytest.approx(0.271, rel=1e-12)


def test_avoidance_only_leaves_vulnerability_untouched() -> None:
    m = _mults([_c("a", SF.LEC_PREV_AVOIDANCE, 0.9, 1.0, 0.9)])
    assert m[_VULN] == 1.0
    assert m[_TEF] == pytest.approx(0.352, rel=1e-12)


def test_deterrence_only_leaves_vulnerability_untouched() -> None:
    m = _mults([_c("d", SF.LEC_PREV_DETERRENCE, 0.9, 1.0, 0.9)])
    assert m[_VULN] == 1.0
    assert m[_TEF] == pytest.approx(0.352, rel=1e-12)


def test_avoidance_and_deterrence_or_on_tef() -> None:
    m = _mults([_c("a", SF.LEC_PREV_AVOIDANCE, 0.5), _c("d", SF.LEC_PREV_DETERRENCE, 0.5)])
    assert m[_TEF] == pytest.approx(0.4, rel=1e-12)
    assert m[_VULN] == 1.0


def test_avoidance_and_resistance_split() -> None:
    controls = [_c("a", SF.LEC_PREV_AVOIDANCE, 0.5), _c("r", SF.LEC_PREV_RESISTANCE, 0.5)]
    comp = compose_groups(controls)
    m = _group_comp_to_node_multipliers(comp)
    assert m[_TEF] == pytest.approx(0.6, rel=1e-12)
    assert m[_VULN] == pytest.approx(0.55, rel=1e-12)
    assert comp.group_effectiveness[G.LEC_PREVENTION] == pytest.approx(0.75, rel=1e-12)
    assert comp.group_effectiveness[G.LEC_PREVENTION_THREAT_EVENT] == pytest.approx(0.5, rel=1e-12)
    assert comp.group_effectiveness[G.LEC_PREVENTION_RESISTANCE] == pytest.approx(0.5, rel=1e-12)


def test_golden_fixture_multipliers() -> None:
    m = _mults([_c(sf.value, sf, 0.9) for sf in _PREVENTION])
    assert m[_TEF] == pytest.approx(0.208, rel=1e-12)
    assert m[_VULN] == pytest.approx(0.19, rel=1e-12)


def test_no_prevention_controls_gives_zero_not_none() -> None:
    comp = compose_groups([])
    for g in (G.LEC_PREVENTION, G.LEC_PREVENTION_THREAT_EVENT, G.LEC_PREVENTION_RESISTANCE):
        assert comp.group_effectiveness[g] == 0.0
    m = _group_comp_to_node_multipliers(comp)
    assert m[_TEF] == 1.0
    assert m[_VULN] == 1.0


def test_attributed_share_can_rise_counter_example() -> None:
    """Spec section 6: the total and each standalone reduction never rise, but an
    attributed value can (the double credit used to saturate the second control).
    Old routing: v({A}) = v({R}) = 0.9468, v({A,R}) = 0.977328, if-removed 0.030528."""
    a = _c("a", SF.LEC_PREV_AVOIDANCE, 0.9)
    r = _c("r", SF.LEC_PREV_RESISTANCE, 0.9)
    assert _v([a]) == pytest.approx(0.72, rel=1e-12)
    assert _v([r]) == pytest.approx(0.81, rel=1e-12)
    assert _v([a, r]) == pytest.approx(0.9468, rel=1e-12)
    assert _v([a, r]) - _v([a]) == pytest.approx(0.2268, rel=1e-9)  # if-removed value of R
    assert (_v([r]) + _v([a, r]) - _v([a])) / 2 == pytest.approx(0.5184, rel=1e-9)  # Shapley of R


# ------------------------------------------------------------- topology ---- #


def test_topology_pins() -> None:
    assert GROUP_MEMBERSHIP[G.LEC_PREVENTION] == set()
    assert GROUP_MEMBERSHIP[G.LEC_PREVENTION_THREAT_EVENT] == {
        SF.LEC_PREV_AVOIDANCE,
        SF.LEC_PREV_DETERRENCE,
    }
    assert GROUP_MEMBERSHIP[G.LEC_PREVENTION_RESISTANCE] == {SF.LEC_PREV_RESISTANCE}
    for g in (G.LEC_PREVENTION, G.LEC_PREVENTION_THREAT_EVENT, G.LEC_PREVENTION_RESISTANCE):
        assert GROUP_TYPE[g] == GroupType.OR

    assert GROUP_NODE_MAPPING[G.LEC_PREVENTION].targets == ()
    assert GROUP_NODE_MAPPING[G.LEC_PREVENTION].weights == {}
    tef = GROUP_NODE_MAPPING[G.LEC_PREVENTION_THREAT_EVENT]
    assert tef.targets == (_TEF,)
    assert tef.weights == {_TEF: 0.8}
    res = GROUP_NODE_MAPPING[G.LEC_PREVENTION_RESISTANCE]
    assert res.targets == (_VULN,)
    assert res.weights == {_VULN: 0.9}
    for g in (G.LEC_PREVENTION, G.LEC_PREVENTION_THREAT_EVENT, G.LEC_PREVENTION_RESISTANCE):
        assert GROUP_NODE_MAPPING[g].weights_provenance == "implementation-calibration"

    assert OR_COMPOSITE_RECIPES == {
        G.LEC_PREVENTION: (G.LEC_PREVENTION_THREAT_EVENT, G.LEC_PREVENTION_RESISTANCE)
    }
    assert frozenset(OR_COMPOSITE_RECIPES) == OR_COMPOSITE_GROUPS
    assert OR_COMPOSITE_GROUPS.isdisjoint(PAIR_GROUPS)


def test_every_prevention_sub_function_maps_to_exactly_one_leaf() -> None:
    assert sub_function_to_group(SF.LEC_PREV_AVOIDANCE) == G.LEC_PREVENTION_THREAT_EVENT
    assert sub_function_to_group(SF.LEC_PREV_DETERRENCE) == G.LEC_PREVENTION_THREAT_EVENT
    assert sub_function_to_group(SF.LEC_PREV_RESISTANCE) == G.LEC_PREVENTION_RESISTANCE
    for sf in _PREVENTION:
        assert sum(sf in members for members in GROUP_MEMBERSHIP.values()) == 1


def test_no_node_is_fed_by_two_prevention_groups() -> None:
    """The defect this change removes: one function credited on two nodes."""
    prevention = (G.LEC_PREVENTION, G.LEC_PREVENTION_THREAT_EVENT, G.LEC_PREVENTION_RESISTANCE)
    targets = [t for g in prevention for t in GROUP_NODE_MAPPING[g].targets]
    assert sorted(targets) == [_TEF, _VULN]


def test_composite_has_no_sub_function_entry_but_its_report_lists_all_three() -> None:
    controls = [_c(sf.value, sf, 0.5) for sf in _PREVENTION]
    comp = compose_groups(controls)
    assert G.LEC_PREVENTION not in comp.sub_function_effectiveness
    assert comp.contributing_control_ids[G.LEC_PREVENTION] == sorted(sf.value for sf in _PREVENTION)

    report = build_group_effectiveness_reports(controls)[G.LEC_PREVENTION]
    assert set(report.sub_function_effectivenesses) == set(_PREVENTION)
    assert report.group_effectiveness == pytest.approx(1 - 0.5**3, rel=1e-12)
    assert report.group_type == GroupType.OR


def test_provenance_emits_the_composite_and_both_leaves() -> None:
    by_group = {e["group"]: e for e in build_composition_provenance() if "group" in e}
    assert "not applied to any node" in by_group["lec_prevention"]["rule_provenance"]
    assert "Threat Event Frequency" in by_group["lec_prevention_threat_event"]["citation"]
    assert "Vulnerability" in by_group["lec_prevention_resistance"]["citation"]
    for key in ("lec_prevention", "lec_prevention_threat_event", "lec_prevention_resistance"):
        assert by_group[key]["rule"] == "or"


# ----------------------------------------------------------- properties ---- #

_eff = st.floats(min_value=0.0, max_value=1.0, allow_nan=False)
_maybe = st.one_of(st.none(), _eff)


def _controls_for(a: float | None, d: float | None, r: float | None) -> list[Control]:
    spec = ((SF.LEC_PREV_AVOIDANCE, a), (SF.LEC_PREV_DETERRENCE, d), (SF.LEC_PREV_RESISTANCE, r))
    return [_c(sf.value, sf, x) for sf, x in spec if x is not None]


@given(e=_eff, which=st.sampled_from(_PREVENTION))
@settings(max_examples=200, deadline=None)
def test_single_function_reduction_bounded_by_max_weight(e: float, which: SF) -> None:
    m = _mults([_c("c", which, e)])
    assert 1 - m[_TEF] * m[_VULN] <= 0.9 * e + 1e-12


@given(a=_maybe, d=_maybe, r=_maybe)
@settings(max_examples=300, deadline=None)
def test_routing_properties(a: float | None, d: float | None, r: float | None) -> None:
    comp = compose_groups(_controls_for(a, d, r))
    m = _group_comp_to_node_multipliers(comp)
    e_prev = (
        or_compose([x for x in (a, d, r) if x is not None]) if (a, d, r) != (None,) * 3 else 0.0
    )

    # Never more credit than the old routing gave (both nodes saw E_prev).
    assert m[_TEF] >= (1 - 0.8 * e_prev) - 1e-12
    assert m[_VULN] >= (1 - 0.9 * e_prev) - 1e-12
    # The composite is the flat three-way OR.
    assert comp.group_effectiveness[G.LEC_PREVENTION] == pytest.approx(e_prev, rel=1e-12, abs=1e-15)
    # Weighted form never below the unit-weight identity, by at most 0.20.
    gap = m[_TEF] * m[_VULN] - (1 - e_prev)
    assert -1e-12 <= gap <= 0.20 + 1e-12
    # Exact routing.
    tef_side = or_compose([x for x in (a, d) if x is not None]) if (a, d) != (None, None) else 0.0
    assert m[_TEF] == pytest.approx(1 - 0.8 * tef_side, rel=1e-12, abs=1e-15)
    assert m[_VULN] == pytest.approx(1 - 0.9 * (r or 0.0), rel=1e-12, abs=1e-15)


def test_scalar_and_batched_agree_on_prevention_sets() -> None:
    rng = np.random.default_rng(20261212)
    base = (10.0, 0.3, 100_000.0, 200_000.0, 900_000.0)
    k = 3
    kappa = rng.uniform(0.0, 1.0, size=k)
    draws = []
    for _ in range(k):
        nm = copy.deepcopy(GROUP_NODE_MAPPING)
        for mapping in nm.values():
            for target in mapping.targets:
                mapping.weights[target] = float(rng.uniform(0.01, 0.99))
        draws.append(nm)
    weight_arrs = stack_node_weight_arrays(draws)
    meta = make_control(
        control_id="meta",
        assignments=[("dsc_prev_incentives", "probability", 0.8)],
        reliability=0.9,
    )
    for a, d, r in ((0.5, None, None), (None, 0.4, None), (None, None, 0.7), (0.5, 0.4, 0.7)):
        spec = (
            (SF.LEC_PREV_AVOIDANCE, a),
            (SF.LEC_PREV_DETERRENCE, d),
            (SF.LEC_PREV_RESISTANCE, r),
        )
        controls = [
            _c(sf.value, sf, x, coverage=0.9, reliability=0.6) for sf, x in spec if x is not None
        ]
        controls.append(meta)
        parts = precompose_parts(controls)
        batched = finalize_reduce_batched(parts, base, kappa, weight_arrs)
        batched_eff = _batched_lec_group_effectiveness(parts, kappa)
        for i in range(k):
            comp = finalize_composition(parts, float(kappa[i]))
            scalar = reduction_from_composition(base, comp, draws[i])
            assert batched[i] == pytest.approx(scalar, rel=1e-12, abs=1e-9)
            # No node reads the composite, so the reduction alone cannot see the
            # batched pass 3: compare the group values themselves.
            for g in (G.LEC_PREVENTION, G.LEC_PREVENTION_THREAT_EVENT, G.LEC_PREVENTION_RESISTANCE):
                arr = batched_eff[g]
                assert arr is not None
                assert float(arr[i]) == pytest.approx(
                    comp.group_effectiveness[g], rel=1e-12, abs=1e-15
                )
