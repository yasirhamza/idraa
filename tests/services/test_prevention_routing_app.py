"""App-side pins for prevention routed per function (register C4a, owner ruling R3).

The ensemble keeps the parameter keys ``prevention.tef`` and ``prevention.vuln``
but samples them independently: each prevention function moves one node through
one weight, so the within-function tie has no prevention pair left to hold.

``_legacy_draw`` is a test-local copy of the sampler loop as it was BEFORE this
change (one variate each for prevention, magnitude, meta, in that order; the two
prevention weights shared the first). The comparisons below run both samplers in
one process from equal seeds, so no literal depends on the hash seed or libm.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import numpy as np
import pytest
from fair_cam.models.composition_topology import BooleanGroup as G
from fair_cam.models.composition_topology import NodeMapping
from fair_cam.models.control import Control
from fair_cam.risk_engine.control_attribution import reduction_from_composition
from fair_cam.risk_engine.control_aware import _group_comp_to_node_multipliers
from fair_cam.risk_engine.fair_core import DistributionType, FAIRDistribution, FAIRParameters
from fair_cam.risk_engine.group_composition import compose_groups
from fair_cam.risk_engine.native_control_aware import NativeControlAwareRiskCalculator
from fair_cam.tests.risk_engine._helpers import make_control

from idraa.services import run_executor as rex
from idraa.services.control_library_scoring import scores_standalone
from idraa.services.weight_robustness import (
    CANONICAL_PARAM_SLOTS,
    CORRELATION_GROUPS,
    FINALIZE_TO_COMPOSE_COST_RATIO,
    KAPPA_PARAM_KEY,
    _apply_param_values,
    _expit,
    _logit,
    canonical_param_values,
    sample_ensemble_draw,
)

_TEF = "threat_event_frequency"
_VULN = "vulnerability"
_SIGMA = 0.6
# (tef, vuln, primary, secondary, ale) with ale = 1.0: v(S) is a fraction of base ALE.
_UNIT_BASE = (1.0, 1.0, 1.0, 0.0, 1.0)
_Draw = tuple[dict[G, NodeMapping], float]

_LEGACY_GROUPS: tuple[tuple[str, ...], ...] = (
    ("prevention.tef", "prevention.vuln"),
    ("magnitude.secondary", "magnitude.primary"),
    (KAPPA_PARAM_KEY,),
)


def _legacy_values(rng: np.random.Generator, sigma: float) -> dict[str, float]:
    canon = canonical_param_values()
    drawn: dict[str, float] = {}
    for keys in _LEGACY_GROUPS:
        z = float(rng.standard_normal())
        for key in keys:
            drawn[key] = _expit(_logit(canon[key]) + sigma * z)
    return drawn


def _legacy_draw(rng: np.random.Generator, sigma: float = _SIGMA) -> _Draw:
    drawn = _legacy_values(rng, sigma)
    kappa = drawn.pop(KAPPA_PARAM_KEY)
    return _apply_param_values(drawn), kappa


def _values(draw: _Draw) -> dict[str, float]:
    mapping, kappa = draw
    out = {key: mapping[g].weights[node] for key, ((g, node),) in CANONICAL_PARAM_SLOTS.items()}
    out[KAPPA_PARAM_KEY] = kappa
    return out


def _prev(cid: str, *sub_functions: str, capability: float = 0.9) -> Control:
    return make_control(
        control_id=cid,
        assignments=[(sf, "probability", capability) for sf in sub_functions],
    )


def _width(values: list[float]) -> float:
    p5, p95 = np.percentile(np.asarray(values), [5.0, 95.0])
    return float(p95 - p5)


# -------------------------------------------------------------- structure -- #


def test_param_keys_and_slots() -> None:
    assert set(canonical_param_values()) == {
        "prevention.tef",
        "prevention.vuln",
        "magnitude.secondary",
        "magnitude.primary",
        "meta.kappa",
    }
    assert CANONICAL_PARAM_SLOTS["prevention.tef"] == [(G.LEC_PREVENTION_THREAT_EVENT, _TEF)]
    assert CANONICAL_PARAM_SLOTS["prevention.vuln"] == [(G.LEC_PREVENTION_RESISTANCE, _VULN)]
    assert canonical_param_values()["prevention.tef"] == 0.8
    assert canonical_param_values()["prevention.vuln"] == 0.9


def test_correlation_groups_split_prevention() -> None:
    assert CORRELATION_GROUPS == {
        "prevention_frequency": ["prevention.tef"],
        "prevention_resistance": ["prevention.vuln"],
        "magnitude": ["magnitude.secondary", "magnitude.primary"],
        "meta": ["meta.kappa"],
    }


def _mapping_with(**overrides: float) -> dict[G, NodeMapping]:
    values = {k: v for k, v in canonical_param_values().items() if k != KAPPA_PARAM_KEY}
    values.update({k.replace("_", "."): v for k, v in overrides.items()})
    return _apply_param_values(values)


def test_vuln_weight_does_not_move_tef() -> None:
    """Resistance-only set, E = 0.9 * 1.0 * 0.9 = 0.81; prevention.vuln = 0.5."""
    comp = compose_groups(
        [
            make_control(
                control_id="r",
                assignments=[("lec_prev_resistance", "probability", 0.9)],
                reliability=0.9,
            )
        ]
    )
    m = _group_comp_to_node_multipliers(comp, _mapping_with(prevention_vuln=0.5))
    assert m[_TEF] == 1.0
    assert m[_VULN] == pytest.approx(1 - 0.5 * 0.81, rel=1e-12)


def test_tef_weight_does_not_move_vuln() -> None:
    """Avoidance-only set, E = 0.81; prevention.tef = 0.5."""
    comp = compose_groups(
        [
            make_control(
                control_id="a",
                assignments=[("lec_prev_avoidance", "probability", 0.9)],
                reliability=0.9,
            )
        ]
    )
    m = _group_comp_to_node_multipliers(comp, _mapping_with(prevention_tef=0.5))
    assert m[_VULN] == 1.0
    assert m[_TEF] == pytest.approx(1 - 0.5 * 0.81, rel=1e-12)


@pytest.mark.parametrize(
    "sub_function", ["lec_prev_avoidance", "lec_prev_deterrence", "lec_prev_resistance"]
)
def test_each_prevention_function_still_scores_standalone(sub_function: str) -> None:
    """Each leaf is an OR group with a node target, so a single member scores."""
    assert scores_standalone(sub_function) is True


# ---------------------------------------------------------------- sampler -- #


def test_group_draws_are_independent() -> None:
    canon = canonical_param_values()
    keys = ("prevention.tef", "prevention.vuln", "magnitude.secondary", "meta.kappa")
    rng = np.random.default_rng(20261212)
    z: dict[str, list[float]] = {k: [] for k in keys}
    for _ in range(4000):
        vals = _values(sample_ensemble_draw(rng, sigma=_SIGMA))
        for k in keys:
            z[k].append((_logit(vals[k]) - _logit(canon[k])) / _SIGMA)
    for k in keys:
        assert np.std(z[k]) == pytest.approx(1.0, rel=0.05), k
    for i, a in enumerate(keys):
        for b in keys[i + 1 :]:
            r = float(np.corrcoef(z[a], z[b])[0, 1])
            assert abs(r) < 0.1, (a, b, r)


def test_magnitude_weights_still_share_one_draw() -> None:
    canon = canonical_param_values()
    rng = np.random.default_rng(3)
    for _ in range(50):
        vals = _values(sample_ensemble_draw(rng, sigma=_SIGMA))
        shift_sec = _logit(vals["magnitude.secondary"]) - _logit(canon["magnitude.secondary"])
        shift_pri = _logit(vals["magnitude.primary"]) - _logit(canon["magnitude.primary"])
        assert shift_sec == pytest.approx(shift_pri, rel=1e-9, abs=1e-12)


def test_legacy_stream_preserved_per_draw() -> None:
    """The caller's generator yields the same variates to prevention.tef, the
    magnitude weights and kappa as before: the new prevention.vuln variate comes
    from a spawned child stream, which does not advance the parent."""
    new_rng = np.random.default_rng(99)
    old_rng = np.random.default_rng(99)
    differing = 0
    for _ in range(200):
        new = _values(sample_ensemble_draw(new_rng, sigma=_SIGMA))
        old = _legacy_values(old_rng, _SIGMA)
        for key in ("prevention.tef", "magnitude.secondary", "magnitude.primary", "meta.kappa"):
            assert new[key] == old[key], key
        differing += new["prevention.vuln"] != old["prevention.vuln"]
    assert differing == 200  # the vulnerability weight really has its own variate


def test_sampler_is_reproducible_from_a_seed() -> None:
    a = np.random.default_rng(np.random.SeedSequence(5, spawn_key=(7,)).spawn(1)[0])
    b = np.random.default_rng(np.random.SeedSequence(5, spawn_key=(7,)).spawn(1)[0])
    for _ in range(20):
        assert _values(sample_ensemble_draw(a, sigma=_SIGMA)) == _values(
            sample_ensemble_draw(b, sigma=_SIGMA)
        )


# --------------------------------------------------- band trade (R3) ------- #


def _paired_draws(n: int, seed: int) -> tuple[list[_Draw], list[_Draw]]:
    new_rng = np.random.default_rng(seed)
    old_rng = np.random.default_rng(seed)
    new = [sample_ensemble_draw(new_rng, sigma=_SIGMA) for _ in range(n)]
    old = [_legacy_draw(old_rng) for _ in range(n)]
    return new, old


def test_mixed_control_band_is_narrower_than_under_the_tie() -> None:
    """One control with Avoidance 0.9 and Resistance 0.9, standing alone: its
    reduction 1 - (1 - 0.9 w_tef)(1 - 0.9 w_vuln) depends on both weights, which no
    longer move together, so its p5-p95 band is narrower (toy check: about 0.65)."""
    comp = compose_groups([_prev("both", "lec_prev_avoidance", "lec_prev_resistance")])
    new, old = _paired_draws(4000, 11)
    ratio = _width([reduction_from_composition(_UNIT_BASE, comp, nm) for nm, _ in new]) / _width(
        [reduction_from_composition(_UNIT_BASE, comp, nm) for nm, _ in old]
    )
    assert 0.5 < ratio < 0.8, ratio


def test_single_sided_bands_are_wider_than_under_the_tie() -> None:
    """Avoidance-only and Resistance-only controls in one scenario: each one's
    two-player Shapley value is measured against what the other leaves, so it
    depends on both weights. Under the tie the two partly cancelled; independent
    draws widen both bands (toy check: about 1.6x and 11x)."""
    a = _prev("a", "lec_prev_avoidance")
    r = _prev("r", "lec_prev_resistance")
    comp_a, comp_r, comp_ar = compose_groups([a]), compose_groups([r]), compose_groups([a, r])

    def _shapley(draws: list[_Draw]) -> tuple[list[float], list[float]]:
        phi_a, phi_r = [], []
        for nm, _kappa in draws:
            v_a = reduction_from_composition(_UNIT_BASE, comp_a, nm)
            v_r = reduction_from_composition(_UNIT_BASE, comp_r, nm)
            v_ar = reduction_from_composition(_UNIT_BASE, comp_ar, nm)
            phi_a.append(0.5 * (v_a + v_ar - v_r))
            phi_r.append(0.5 * (v_r + v_ar - v_a))
        return phi_a, phi_r

    new, old = _paired_draws(4000, 11)
    new_a, new_r = _shapley(new)
    old_a, old_r = _shapley(old)
    assert _width(new_a) / _width(old_a) > 1.2
    assert _width(new_r) / _width(old_r) > 1.2


# ------------------------------------------- no-prevention bit-identity ---- #


def _params() -> FAIRParameters:
    return FAIRParameters(
        threat_event_frequency=FAIRDistribution(
            DistributionType.PERT, {"low": 2.0, "mode": 6.0, "high": 12.0}
        ),
        vulnerability=FAIRDistribution(
            DistributionType.PERT, {"low": 0.05, "mode": 0.15, "high": 0.35}
        ),
        primary_loss=FAIRDistribution(
            DistributionType.PERT, {"low": 50_000.0, "mode": 200_000.0, "high": 900_000.0}
        ),
        secondary_loss=FAIRDistribution(
            DistributionType.PERT, {"low": 10_000.0, "mode": 80_000.0, "high": 400_000.0}
        ),
    )


def _no_prevention_controls() -> list[Control]:
    return [
        make_control(
            control_id="det",
            assignments=[
                ("lec_det_visibility", "probability", 0.7),
                ("lec_det_monitoring", "elapsed_time", 24.0),
                ("lec_det_recognition", "probability", 0.8),
            ],
            coverage=0.9,
            reliability=0.8,
        ),
        make_control(
            control_id="resp",
            assignments=[
                ("lec_resp_event_termination", "elapsed_time", 10.0),
                ("lec_resp_resilience", "probability", 0.6),
            ],
            coverage=0.85,
            reliability=0.7,
        ),
        make_control(
            control_id="resp2",
            assignments=[("lec_resp_resilience", "probability", 0.4)],
            coverage=0.8,
            reliability=0.75,
        ),
        make_control(
            control_id="meta",
            assignments=[("vmc_prev_reduce_variance_prob", "percent_reduction", 0.7)],
            coverage=0.8,
            reliability=0.85,
        ),
    ]


def _run_ensemble() -> dict[str, Any]:
    controls = _no_prevention_controls()
    universe = [c.control_id for c in controls]
    calculator = NativeControlAwareRiskCalculator(controls=controls, n_simulations=100)
    inputs = [("s1", "one", _params()), ("s2", "two", _params())]
    per_scenario_dict = {"s1": universe, "s2": universe}
    by, _ = rex._compute_shapley_by_scenario(
        calculator, inputs, per_scenario_dict, universe, statistic="mean"
    )
    band = {
        "logit_sigma": _SIGMA,
        "distribution": "logit_normal",
        "seed": 11,
        "draws": 48,
        "eval_budget": 10_000_000,
        "min_draws": 4,
        "shapley_permutations": None,
        "cost_model": "cache_credited",
        "finalize_cost_ratio": FINALIZE_TO_COMPOSE_COST_RATIO,
    }
    return rex._build_weight_robustness(
        calculator=calculator,
        universe=universe,
        control_names={cid: cid for cid in universe},
        per_scenario_inputs=inputs,
        per_scenario_dict=per_scenario_dict,
        canonical_values=rex._aggregate_clean(by),
        canonical_values_typical=None,
        persisted={"band": band},
        random_seed=11,
        compute_rank_stability=True,
    )


def test_no_prevention_set_ensemble_is_bit_identical(monkeypatch: pytest.MonkeyPatch) -> None:
    """A control set with no prevention function gets the SAME ensemble output as
    before this change: the magnitude and kappa variates are unshifted, and the
    vulnerability weight that now has its own variate reaches no control here."""
    shipped = _run_ensemble()

    calls = 0
    legacy: Callable[..., _Draw] = _legacy_draw

    def _recording_legacy(rng: np.random.Generator, sigma: float = _SIGMA) -> _Draw:
        nonlocal calls
        calls += 1
        return legacy(rng, sigma)

    # run_executor imported the name: patching the weight_robustness module would
    # not reach it.
    monkeypatch.setattr(rex, "sample_ensemble_draw", _recording_legacy)
    under_legacy = _run_ensemble()

    assert calls > 0
    assert shipped["state"] == "ok"
    assert shipped["draws_used"] == 48
    # the fixture is not degenerate: the weights really move the values
    for cid, pc in shipped["per_control"].items():
        assert pc["reduction_p5"] < pc["reduction_p95"], cid
    assert shipped == under_legacy
