# Control-Weight Robustness (Rank-Stability)

**Issue:** #419
**Spec:** internal design doc 2026-06-25-control-weight-robustness-design (untracked; not public — the public rationale is this file plus `control-weight-identifiability.md`)
**Identifiability rationale:** `docs/reference/control-weight-identifiability.md` (tracked reconstruction of the 2026-06-25 identifiability audit)
**Code:** `src/idraa/services/weight_robustness.py`

---

## Why this feature exists

FAIR-CAM's composition weights are **not statistically identifiable** from any
single organisation's loss data — by ~3–5 orders of magnitude. No per-org
calibration layer changes that; it relocates the guess. The honest move is to
**propagate the weights' uncertainty through the model** and report how stable
the control decisions are under that uncertainty. This is a decision-aid, not a
validated measurement.

## 1 — The perturbation kernel (band model)

The weight-robustness ensemble perturbs each canonical weight in **logit space**
using a logit-normal kernel:

```
w_draw = expit(logit(w) + σ · Z),   Z ~ N(0,1)
```

This is **a perturbation kernel CENTERED on the unvalidated canonical guess** —
it is not a non-informative prior (Meth-I1). True ignorance over a bounded
proportion would be uniform or Jeffreys-Beta, not a distribution centred on the
SME value. The feature tests rank-stability *under perturbation*, not Bayesian
ignorance about the weights.

### Why logit space?

`expit` / `logit` is the natural link for a proportion `w ∈ (0,1)`. The
logit-normal kernel has no atom at 0 or 1 and no hard clamp, and it gives
**equal dispersion in logit (relative) space** across all five canonical
parameters (four node-mapping weights + the `meta.kappa` coupling gain).

Earlier band shapes were rejected for worse, removable artifacts:
- Pre-truncation over `[w/2, 2w]` shifted the centre down ~25%
  (false under-crediting of Prevention controls).
- A hard clamp at 1 created a `w=1` atom that compressed LEF variance ~60–74%
  while magnitude parameters lost none (an asymmetric artificial artefact).

### Absolute-vs-logit caveat (Meth-B7)

Equal dispersion is in **logit (relative) space, not absolute-`w` or
ALE-effect space**. Because the engine multiplier `1 - E·w` (`1 − E·w`) is linear
in absolute `w`, near-ceiling weights (e.g., prevention.vuln = 0.9) swing less
in absolute `w` (p5–p95 abs-Δw ≈ 0.19) than mid-range weights (e.g.,
magnitude.secondary = 0.5, ≈ 0.46). Controls dominated by near-ceiling weights
will therefore read as somewhat more rank-stable. This is a **genuine consequence
of bounded uncertainty** (logit is the natural metric for a bounded proportion),
NOT an artifact to remove.

### σ=0.6 is not validated (Meth-I2)

The default logit-space perturbation width σ=0.6 is an engineering choice,
**not validated** against empirical calibration data (none exists at single-org
scale). It may be too narrow to honour the identifiability review's "wide
plausibility" mandate. A σ-sensitivity fixture (σ ∈ {0.6, 1.0, 1.5}) is part
of the test harness; the rank-stability verdict is documented as **conditional
on σ**. Widening σ only makes verdicts more pessimistic (the safe direction).

## 2 — Co-variation: the distinct-canonical-parameter set

The engine-applied `(group, node)` slots collapse to **four distinct node-weight
parameters** (Slice 2 #439/D1 retired the VMC/DSC direct node targets, leaving the two
prevention leaf groups `LEC_PREVENTION_THREAT_EVENT` and
`LEC_PREVENTION_RESISTANCE` plus `LEC_RESPONSE`; `LEC_PREVENTION` itself is a
target-less composite of the two leaves); the fifth canonical parameter is
`meta.kappa`, the meta→reliability coupling gain, which is **not** a
`(group, node)` slot at all. Each node-weight parameter is sampled once per draw
and broadcast to all its slots. Within a FAIR-CAM function whose weights drive
the same control's reduction through two slots (Response: `magnitude.secondary`
and `magnitude.primary`), the weights **co-vary** (share ONE logit-space draw
`Z`). Sampling them independently would understate instability (overstate
apparent stability) via partial cancellation: two same-function weights moving
in opposite directions partially cancel each other's contribution to the
control's total reduction, narrowing the draw-to-draw band and making rank
fluctuations appear smaller than they truly are.

Prevention no longer has such a pair. Since register C4a, Avoidance and
Deterrence act on Threat Event Frequency only (`prevention.tef`) and Resistance on
Vulnerability only (`prevention.vuln`), so each prevention function moves one
node through one weight and the two prevention weights draw **independently**
(owner ruling R3, 2026-12-12).

| Canonical parameter | Canonical value | Slots driven |
|---|---|---|
| `prevention.tef` | 0.8 | `LEC_PREVENTION_THREAT_EVENT.threat_event_frequency` (Avoidance, Deterrence) |
| `prevention.vuln` | 0.9 | `LEC_PREVENTION_RESISTANCE.vulnerability` (Resistance) |
| `magnitude.secondary` | 0.5 | `LEC_RESPONSE.secondary_loss` |
| `magnitude.primary` | 0.2 | `LEC_RESPONSE.primary_loss` |
| `meta.kappa` | 0.5 (`KAPPA_META_RELIABILITY`) | none — coupling gain, not a node-weight slot; threaded as the second member of the `(node_mapping, kappa)` `EnsembleDraw` |

`magnitude.*` co-variation is unambiguous — each group receives a
`dict(_MAGNITUDE_WEIGHTS)` COPY (not a live shared reference) in
`fair_cam/models/composition_topology.py`, so each group owns its own mutable
weights dict that the sampler's `_apply_param_values` can overwrite
independently. Since Slice 2 (#439) only `LEC_RESPONSE` reaches the
`magnitude.*` keys (the DSC groups' direct magnitude targets were retired); the
shared keys are kept even at N=1 slots for forward-compat. **Falsifier:** if a
future group re-targets magnitude with a canonical literal that DIVERGES from
`LEC_RESPONSE`'s, the shared `magnitude.*` key must be split into independent
parameters.

**`meta.kappa` anchor:** kappa enters via
`r_eff = r0 + (1 − r0) · κ · E_meta` — half of composed meta strength converts
to recovery of the `(1 − r0)` reliability headroom at the canonical 0.5. It has
its **own correlation group** (`"meta"`), so it draws an independent `Z` from
the prevention and magnitude weight groups. It is perturbed with the SAME
logit-sigma as the node-mapping weights — a convenience convention (reusing a
routing-weight sigma for a coupling gain), not a calibrated choice; do NOT
introduce per-param sigma (#419 discipline).

### Retired parameters (history)

`vmc.vuln` (canonical 0.3; drove `VMC_VARIANCE_PREVENTION.vulnerability` +
`VMC_IDENTIFICATION_CORRECTION_PAIR.vulnerability`) was **RETIRED by #439**
(Slice 2 D1): the VMC/DSC direct FAIR-node targets were removed on §2.2 p.5
"Indirectly Affect Risk" grounds, and meta value now flows exclusively through
the `meta.kappa` reliability coupling. The old falsifier ("split `vmc.vuln` if
the two 0.3 literals ever diverge") is obsolete with the parameter.

### Within-function vs across-function independence (Meth-I4/N4)

**Within** a function that drives one control's reduction through two weights
(the magnitude pair), the parameters share ONE logit-Z: they **co-vary** by
construction. **Across** functions the parameters are sampled independently
(`meta.kappa` is a single-member group, so its independent `Z` is the whole story
for kappa). Since register C4a the two prevention weights are separate groups
(`"prevention_frequency": ["prevention.tef"]`, `"prevention_resistance":
["prevention.vuln"]`), each with its own draw; `"magnitude"` and `"meta"` are
unchanged.

**Ensemble rationale (R3).** Each prevention *function* now moves one node
through one weight, so the within-function tie (Meth-I5 of #419) no longer has a
prevention pair to hold together. It still holds the two magnitude weights.
Different functions are independent everywhere else in the ensemble. The trade:

- Ranking a frequency-side control against a resistance-side control becomes more
  cautious: the shared draw suppressed their rank flips.
- The portfolio headline of a run with both sides depends on both weights. Its
  p5–p95 band is narrower than under the tie, by up to about 40 % (toy check,
  σ = 0.6, not the production ensemble: 35 % at effectiveness 0.9 on both sides,
  near zero when one side is much weaker than the other). The same holds for a
  control that carries both sides (10 of the 63 seed library entries on
  2026-12-12) when it stands alone. The earlier statement that independence is
  band-widening and conservative holds for rankings and for single-sided
  controls; it does **not** hold for the headline of a run with both sides, and
  the cancellation is not second-order there.
- In a scenario with both sides, each prevention control's attributed value
  (Shapley, if-removed) depends on both weights, because it is measured against
  what the other controls leave. A single-sided control's band is wider than
  under the tie, where the two weights partly cancelled; the band of a control
  with both sides can be narrower or wider.

All of this describes the sampled ensemble. An aggregate run that cannot afford the
minimum number of draws (`weight_ensemble_min_draws`, 32 by default) uses three
evaluations that move every weight together (`band_endpoint_draws`, §7), so the
independence above does not reach it. A single-sided control's range is then
narrower than the sampled band would be when the other side is strong (as little as
about 0.12× in a toy check) and can be somewhat wider (up to about 1.25×, same toy
check) when the other side is weak. Whether to change that path is a separate
question, outside the per-function routing change.

The ensemble draws the prevention-resistance group from a child stream
(`rng.spawn(1)`, which does not advance the parent), so for a control set with no
prevention function the output is bit-identical to the output before the change;
for a set with prevention functions the bands and flip rates change by design.

### LEC_RESPONSE vs Detection-Response pair (Arch-I5)

The engine reads LEC_RESPONSE's **weights** for the magnitude multiplier `1 − E·w`
(the `E` comes from the D/R-pair effectiveness, but `w` comes from the
`LEC_RESPONSE` entry in the `node_mapping`). The `LEC_DETECTION_RESPONSE_PAIR`
group is **skipped** as a standalone application; its weights in the node_mapping
are never read. The ensemble therefore only perturbs `LEC_RESPONSE` weights (not
the D/R-pair entry), and a contract test (`test_drpair_weights_are_inert`) guards
this invariant.

## 3 — Ensemble and rank-stability metrics

K draws (default 256) per run. Each draw:
1. Sample each of the five canonical parameters logit-normal (one Z per correlation
   group: the two magnitude weights share one; each prevention weight and kappa
   gets its own independent Z).
2. Build the sampled `(node_mapping, kappa)` `EnsembleDraw` via
   `sample_ensemble_draw(rng)` — the live sampler (it replaced the pre-Slice-2
   weights-only `sample_node_mapping`, deleted by #439).
3. Recompute per-control risk-reduction-$ via the same closed-form value function
   Shapley uses (the two-phase `precompose_parts` / `finalize_composition(κ)` +
   `reduction_from_composition` split of `subset_reduction_closed_form`).
4. Record the control ranking for this draw.

Aggregate across K draws:

**Per control:**
- `reduction_p5 / p50 / p95` — the stochastic dollar range.
- `rank_p50 / rank_min / rank_max` — rank distribution.
- `stability_class` (`stable` / `unstable` / `not_applicable` / `not_assessed`):
  fraction of draws where the control's rank is **within ±1 of its canonical rank**
  (Meth-I4 — exact rank-hold is too strict for dense middle-ranking controls).
  `stability_class` is a **SECONDARY signal**; the primary decision-relevant
  verdicts are top-k preservation and pairwise indistinguishability.

**Per pair / overall:**
- `indistinguishable_pairs` — ordered pairs where the canonical order flips in
  ≥ 10% of draws (default threshold). Pairs near this boundary carry ~±few% MC
  error at K=256 — treat them as "borderline" (Meth-N6).
- `kendall_tau_p50` — Kendall τ-a (no tie correction). Exact ties are common, not
  negligible: a control worth exactly $0 in a draw ties every other such control
  (for example inherited organization-wide variants on a scenario with no Loss-Event
  control). Tie-break rule: each draw's ranking is a stable sort by value descending
  over the canonical (displayed) order, so exactly equal values keep their canonical
  order and count as concordant, never as flips. Near-ties (close but unequal values)
  that swap DO count as discordances; that is intentional for surfacing
  indistinguishability (Meth-N2).
- `topk_preservation_k / topk_preservation_prob` — fraction of draws where the
  top-k set is identical to canonical.

### Stability-boundary MC noise (Meth-N10)

The 0.90 stable-fraction threshold is unvalidated. `held_fraction` is a
K-dependent MC estimate (~±2 pp at K=256, ~±5 pp at K_min). Controls near 0.90
are "borderline"; top-k and pairwise are the primary signals.

## 4 — Representative-value basis and the mean/median gap (Meth-B1/I3)

The displayed control ranking lives in **representative-value (PERT mode /
lognormal median) space** — the same closed-form `subset_reduction_closed_form`
basis that Shapley uses. The ensemble perturbs weights inside that same closed
form, so the rank-stability verdict is **faithful to the displayed ranking by
construction**.

This is **NOT** a claim that the closed-form scalar equals the MC-mean ALE delta.
The Monte-Carlo mean is higher than the closed-form median for skewed losses by a
factor of `exp(σ²/2)` (where σ is the lognormal shape parameter of the loss
distribution). For cyber losses with moderate to high skew, this gap can be **3–23×**
or larger. The representative-value ranges therefore sit below the MC-mean headline;
both figures are presented on the surface with explicit labels.

Concretely, `fair_cam/risk_engine/control_attribution.py:representative_value`
defines the per-distribution scalar (PERT mode for PERT/Triangular inputs, lognormal
median for lognormal inputs, mean for Normal, midpoint for Uniform). The displayed
control ranking is ordered by `displayed_control_order` in
`src/idraa/services/aggregate_run_view_model.py`, which uses these same
representative values as the sort key.

## 5 — SINGLE-scenario: ranges only (Meth-B6)

**SINGLE** scenario runs get per-control dollar ranges and a headline range.
Rank-stability verdicts and indistinguishable-pair markers are **not shown**.
The SINGLE displayed order is effectiveness-sorted (not the Shapley attribution
basis the ensemble ranks), so a stability badge against a different ranking
basis would be misleading. `rank_stability_available = False` and
`stability_class = "not_applicable"` on all per-control entries.

## 6 — Calibrated ≠ validated (honest disclosure)

The canonical weights are **calibrated** (grounded in SME judgment and the
FAIR-CAM standard), but **not validated** against org-specific loss outcome data
— because validation in that sense is infeasible at single-org scale (see
`docs/reference/control-weight-identifiability.md`). This feature
does not change what the weights mean; it propagates their irreducible uncertainty
into the outputs so consumers can see whether their decisions are robust to it.

Dollar figures produced by the model are **model-relative ranges under
composition-weight uncertainty, not validated estimates of realized loss
reduction**. Controls flagged *indistinguishable* cannot be ordered given that
uncertainty.

## 7 — Performance and determinism

The ensemble runs as a synchronous in-process closed-form loop after the main
Monte Carlo and Shapley pass. `asyncio.to_thread` is used for responsiveness
only — it is GIL-bound, not parallel. Wall-clock ≈ (1+K) × the canonical pass.

**Budget and degradation:**
- `K_effective = min(K_target, eval_budget // C)` where C is the realized per-draw
  Shapley cost (capped at the 2M inner limit). Large portfolios whose canonical
  pass saturates the 2M cap get `K_effective ≈ 5` at the default 10M budget —
  `state="insufficient_budget"` and the deterministic band-endpoint envelope
  is the expected outcome for large-portfolio runs. On that envelope every weight
  moves together, so the two prevention weights are NOT varied independently
  there (§2, last paragraph of the prevention rationale).
- Below `weight_ensemble_min_draws` (default 32), no stability verdict is emitted;
  `state="insufficient_budget"` surfaces as "robustness not assessed (K=n)".

**Determinism:** the ensemble RNG is a `SeedSequence` child spawned from the run
seed using a distinct spawn key (`WEIGHT_ROBUSTNESS_SPAWN_DOMAIN`) so it is
decorrelated from the main MC stream. The band config (logit_sigma, draws, seed)
is snapshotted into `weight_robustness.band` and re-read by the sampler on
re-run, so settings changes between run and report regeneration cannot alter
already-issued ranges.

## 8 — Phase-2 roadmap: full-MC tail bands

Phase-2 extends the same band model, sampler, and parameter grouping (§2) to put
uncertainty bands on the loss-exceedance / VaR tail by running a full per-iteration
MC per draw (heavier: minutes-to-more, needs background orchestration). The
deterministic band endpoints from §5 of the spec are the natural stepping stone
(the extremes of the same band the ensemble samples). Not built in v1.

## See Also

- `docs/reference/product-form-tail-approximation.md` — the product-form LEF×LM
  tail approximation disclosure; note the mean/median gap (`exp(σ²/2)`) that
  separates the representative-value ranges from the MC-mean headline.
- `docs/reference/vulnerability-semantics.md` — semantics of the `vulnerability`
  node that the `prevention.vuln` parameter targets (`vmc.vuln` retired by
  #439 — see "Retired parameters" above).
- internal design doc 2026-06-25-control-weight-robustness-design — full
  design spec with §2 co-variation table, §4 data contract, §7 perf/budget, and
  the full plan-gate decision log.
- `docs/reference/control-weight-identifiability.md` — the tracked record of
  the identifiability audit that motivated this feature and retired absolute
  ROI point claims (the original 2026-06-25 audit was an untracked design doc).
- `docs/reference/fair-departures-register.md` — entries C4 and C7 list the
  weights and κ as CALIBRATION with this doc as their defence.
- `src/idraa/services/weight_robustness.py` — logit-normal sampler, co-variation
  resolver, ensemble runner, and `WEIGHT_ROBUSTNESS_KEYS` (the persisted key
  contract).
