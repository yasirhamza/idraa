---
title: "Register of departures from FAIR and FAIR-CAM"
status: living — every entry must stay in sync with the code it cites
last_reviewed: 2026-09-07
governs: Jones & Freund, *Measuring and Managing Information Risk*, 2nd ed. (Butterworth-Heinemann/Elsevier, 2026, ISBN 978-0-443-13484-5), ch. 3 p. 42 — "be extremely careful and prepared to defend your decision" on any change to the model's branches, relationships, or weights
---

# Register of departures from FAIR and FAIR-CAM

## Why this register exists

Jones & Freund close their description of the FAIR model with a warning
(ch. 3, p. 42): teams that added a branch, deleted a branch, changed a
relationship, or added weighted values usually broke the model, so anyone
who changes it must be "extremely careful and prepared to defend" the change,
and improvements should be "tested and evaluated in an open forum."

Idraa does change the model in places. Each change is labelled at the point
in the code where it happens, but until this register the labels were
scattered across docstrings, topology tables, and a dozen reference docs, so
nobody could answer "where does Idraa differ from the book and the Standard?"
in one place. This document is that place. The repository is public, which
makes evaluation in an open forum possible (publication is not itself
evaluation); this register covers the "prepared to defend" half.

**Scope rule.** An entry belongs here when Idraa's engine or authoring model
does something the FAIR Standard (Open FAIR risk taxonomy / analysis
standards), the FAIR-CAM Standard V1.0, or the Jones & Freund text either
prescribes differently, leaves unspecified, or does not contain at all.
Citations refer to the Second Edition (Jones & Freund, Butterworth-Heinemann/
Elsevier, 2026, ISBN 978-0-443-13484-5), whose cover lists Jones first; page
numbers are from that edition, not the 2015 first edition.
Things the Standard prescribes and Idraa follows are not listed (the code
labels those `PRESCRIBED` with a section citation). Removed contamination is
recorded in `fair-cam-methodology.md` ("What is NOT in FAIR / FAIR-CAM") and
is not repeated here.

## Provenance classes

Every entry carries one primary class, plus a secondary class where a
separable sub-part (a numeric value, a second operator, or an authoring
level) has its own provenance. The classes are ordered from
most to least consequential.

| Class | Meaning |
|---|---|
| **DEPARTURE** | A branch, relationship, or operator differs from what the Standard or the book prescribes. The page-42 case. Needs a rationale, a bound on the error, and a test. |
| **ADDED RELATIONSHIP** | A relationship the Standard describes only qualitatively, or not at all where Idraa introduces a non-neutral constraint such as the B2 revenue bound, is given an explicit functional form. The book's "changed the relationships" case. (Where the Standard is silent and Idraa adopts a neutral assumption such as independence, the entry is IMPLEMENTATION-DEFINED.) |
| **CALIBRATION** | A numeric value the Standard does not supply. The book's "added weighted values" case. Must say whether the value is cited, calibrated, or a convention, and whether it is identifiable. *Cited* = taken from a named source as published; *calibrated* = fitted to data by a stated procedure; *convention* = chosen by the curator and stated as such. |
| **IMPLEMENTATION-DEFINED** | The Standard gives a semantic but no formula; Idraa chose one. Must be property-tested against the semantic. |
| **ESTIMATION LEVEL** | Which node of the tree the analyst authors. The book explicitly allows estimating at any level; listed for transparency, not as a deviation. |
| **VIEW-MODEL DERIVATION** | Not FAIR at all. Lives outside the FAIR math; the attribution table carries a modelled-estimates disclaimer on screen and its "not FAIR-grounded" note in the help, the others are documented in this register and the help (CLAUDE.md "No portfolio-finance overclaim"). |

Each entry has: what the Standard or book says; what Idraa does; the class;
the rationale; where it lives; how to evaluate it.

---

## A. The FAIR risk tree

### A1. Secondary Loss is applied on every loss event (no Secondary Loss Event Frequency branch)

- **Standard / book.** Secondary risk is `SLEF × SLM`, where the Secondary
  Loss Event Frequency is `LEF × P(secondary loss | primary loss event)`.
  The book treats that conditional probability as its own estimate.
- **Idraa.** Loss Magnitude per event is `Primary Loss + Secondary Loss`,
  sampled independently and summed on every simulated loss event
  (`fair_cam/risk_engine/fair_core.py`, `loss_magnitude = primary + secondary`).
  There is no secondary-loss probability field anywhere in the scenario
  model, the wizard, or the engine.
- **Class.** DEPARTURE (deleted branch).
- **Rationale, as it stands.** Until this register, nothing in the product
  told the analyst to discount for a conditional probability: the wizard
  only said to zero the range when secondary consequences are "negligible or
  unknown" (zeroing an unknown is the anti-conservative direction). The
  scenario-building help now says to scale the range by how often a loss
  event triggers secondary reactions and never to zero an unknown. Even with
  that guidance the model replaces a two-point mixture (nothing, or a
  secondary loss) with a smoothed range, which understates dispersion, and it
  assumes `P(secondary) = 1` whenever the analyst does not scale. This entry
  was **unlabelled until this register was written**; it is the item here
  whose defence is least complete. The #175 regulator-and-judgment reaction
  rule moved 0.03–0.13 of response budget onto Secondary Loss on 24 library
  entries (B5), so the error this departure introduces binds harder there:
  under a standard SLEF branch the reclassification would lower inherent ALE
  by a further 2.2%–14.9% at q = 0.5. Tracked with #173.
- **Where.** `fair_cam/risk_engine/fair_core.py`; scenario form and
  `templates/help/articles/build-a-scenario.html` ("Secondary Loss"). Since
  #174 the scaling instruction is also visible copy on the Secondary loss
  footer of `templates/scenarios/form.html` and on the wizard's SL fieldset
  (`templates/scenarios/wizard/_fair_params_form_inner.html`), pinned by
  `tests/services/test_wizard_questions.py`; the node-teaching article
  `templates/help/articles/fair-in-idraa-terms.html` (§4, Loss Magnitude)
  states the missing secondary frequency inline and links here.
- **Evaluate.** Compare a scenario authored with a discounted SL range
  against the same scenario run with an explicit `P(secondary)` and a
  Bernoulli gate on SL. Follow-up: **issue #173** (an optional
  secondary-loss probability defaulting to 1.0 would restore the branch
  without changing any existing run).

### A2. Vulnerability is authored directly; Threat Capability vs Resistance Strength is not elicited

- **Standard / book.** `Vulnerability = P(Threat Capability > Resistance
  Strength)` (older Open FAIR text says Control Strength; the help uses that
  name); the book allows the analyst to estimate at the Vulnerability level
  directly and skip the sub-branch.
- **Idraa.** The wizard authors the **inherent, control-naive** Vulnerability
  as a bounded probability; the `threat_capability` / `resistance_strength`
  fields exist on the engine's parameter dataclass but are never populated by
  the app. Controls then reduce Vulnerability in the simulation.
  The threat-community profiles show a Threat Capability landmark (a
  percentile-rank band, labelled 5th · most likely · 95th); it is displayed
  beside the profile and is never converted into Vulnerability or read by
  the engine, because Resistance Strength is not authored.
- **Class.** ESTIMATION LEVEL. Not a deviation; the book's own option.
- **Rationale.** Control credit must not be counted twice (once in the
  authored figure, once in the FAIR-CAM layer). The inherent framing is the
  only one compatible with the sample-level multiplier mechanism.
- **Where.** `fair-cam-methodology.md` ("Vulnerability anchor: control-naive
  inherent"), `vulnerability-semantics.md`.
- **Evaluate.** Guarded by the library audit heuristic in
  `vulnerability-semantics.md` and the legacy-residual banner (riskflow#343).

### A3. Per-iteration product form `risk = LEF × LM`

- **Standard / book.** This IS the canonical form (and pyfair's).
- **Idraa.** Same. Listed only because its tail statistics are an
  approximation once LEF exceeds 1, which is a **disclosure, not a
  departure**. See `product-form-tail-approximation.md`.

### A4. Aggregate runs sum independent scenarios

- **Standard / book.** FAIR defines per-scenario risk; it does not prescribe
  a portfolio aggregation rule.
- **Idraa.** An aggregate run sums the per-scenario annual-loss samples with
  no correlation structure between scenarios.
- **Class.** IMPLEMENTATION-DEFINED (independence assumption).
- **Rationale.** Independence is the only assumption that adds nothing the
  analyst did not author. It understates the tail of the sum when scenarios
  share a driver (one ransomware campaign hitting several assets), which the
  help article states plainly. No portfolio-finance correction is applied,
  by policy.
- **Where.** `fair_cam/risk_engine/native_control_aware.py` (the aggregate
  rollup sums independent scenario streams); `services/run_executor.py`;
  `templates/help/articles/run-and-read-analyses.html`.
- **Evaluate.** Raw-sample export lets a reader re-sum with any correlation
  they prefer.
- **Note (Range-lumping not adopted).** The book allows lumping threat
  communities into one scenario by combining their ranges. Idraa does not:
  a scenario names at most one community, pinned by a composite foreign key
  to one community version (a scenario carried over without one names none
  and is reported under "Needs review / unassigned", D10), and an aggregate
  run sums scenarios as A4 states. Class IMPLEMENTATION-DEFINED. Evaluate:
  the composite FK `fk_scenario_threat_community` and the both-or-neither
  CHECK `ck_scenario_threat_community_pair` on `scenarios`, and the
  migration invariant tests in
  `tests/migrations/test_threat_communities_migration.py`.

### A5. Primary and Secondary Loss are sampled independently within one event

- **Standard / book.** FAIR sums the forms of loss per event; it does not
  say whether primary and secondary magnitudes co-vary.
- **Idraa.** Per iteration, Primary Loss and Secondary Loss are drawn
  independently and summed.
- **Class.** IMPLEMENTATION-DEFINED (independence assumption), and
  **anti-conservative**: for an archetype whose loss is split comparably
  across both sides, the sum's variance is roughly half what perfect
  co-variation would give (the ratio is `(a² + b²)/(a + b)²`, which
  approaches 1 as one side dominates; `loss-form-share-rubric.md` §1 records
  the direction), so the per-event tail is understated.
- **Rationale.** Same as A4: independence adds nothing the analyst did not
  author. The library's share rubric was tuned knowing this. The #175
  regulator-and-judgment reaction rule (B5) moved 17 of its 24 renumbered
  entries toward the Σp ≈ Σs point where this understatement is largest —
  the ratio falls by up to 0.160 on
  `telecom-lawful-intercept-nationstate-compromise` (0.668 → 0.508) and five
  entries now sit within 0.01 of the 0.5 floor — while 7 move away from it
  (up to +0.145). The direction is recorded, not claimed away.
- **Where.** `fair_cam/risk_engine/fair_core.py` (`loss_magnitude = primary +
  secondary`); `loss-form-share-rubric.md` §1.
- **Evaluate.** Compare the sampled per-event p95 against a comonotone
  (rank-correlated) re-sum from the raw-sample export.

---

## B. Distribution and calibration choices

> **Threat-community landmarks (default ranges).** Each canonical threat
> community carries numeric TEF and TCap defaults that are landmarks for the
> analyst, not inputs to the engine. Every landmark carries a `basis_class`:
> `cited` ↔ this register's "cited"; `derived` ↔ a cited base statistic carried
> through stated steps, some of which are curator conventions named on the
> profile (the community share where the source publishes none, every conversion
> rate, the spread factor k) — never "calibrated", which this register reserves
> for values fitted to data; `convention` ↔ "convention". A TEF landmark
> recovered from an incident or loss statistic divides by `assumed_conversion`,
> the controlled-world attempt→source-event conversion rate matching
> `source_event_level` (attempt→incident or attempt→loss event), which is a
> curator convention and **not** the inherent Vulnerability of A2 (for a
> loss-event source, the same `TEF = LEF / vuln` translation as
> `fair-cam-methodology.md`, with this community's own controlled-world
> conversion rate in place of the IRIS industry vulnerability; for an incident
> source, the attempt→incident analogue). A derived landmark is a MEAN rate placed as the PERT mean
> (mode solved from it, spread by a stated curator factor); it is biased LOW by
> at least five mechanisms: the p→λ = −ln(1−p) step assumes Poisson-distributed
> counts and under-states the mean under clustering
> (`industry_calibration.py:46,48` is the identity in fair_cam); λ from a
> population-mean p under-states the mean λ across heterogeneous organisations
> (−ln(1−·) is convex, Jensen); a conversion value that omits TEF-side
> prevention (C4) over-states the conversion; and dividing by a single point
> value of an uncertain conversion under-states the result (1/c is convex). The
> fifth dominates the other four and is not quantified: the IRIS probability
> counts public-record loss events, an event threshold far above the loss event
> a scenario counts, so a landmark recovered from it can sit one to more than
> two orders of magnitude below a well-estimated scenario TEF — the shipped library's own
> entries routinely place their most-likely TEF above their community's landmark
> 95th percentile. A scenario TEF above the landmark is therefore not, by
> itself, extreme. The p→λ step is NOT a probability↔frequency conversion in the
> sense §E forbids — p is P(N ≥ 1) of the same annual count variable whose mean
> is λ, so §E ("neither is converted into the other", Vulnerability ↔ TEF) still
> holds. The landmarks are not identifiable from any organisation's data; in P1
> they are display-only and enter no calculation. P3 (wizard landmark → row)
> must add the CALIBRATION entry and resolve this scale gap before any landmark
> is wired into the wizard. Where: `data/seed_threat_communities.json`,
> `schemas/threat_community.py`, `tests/unit/test_threat_community_seed.py`
> (tripwires).

### B1. Lognormal elicitation collapsed to a capped PERT for sampling

- **Standard / book.** Open FAIR and pyfair sample TEF and loss magnitude
  from a BetaPERT on (min, most likely, max). The book elicits calibrated
  90% ranges and does not mandate a family.
- **Idraa.** The analyst's low/high are read as the 5th/95th percentiles of
  a lognormal; the fit is then converted to a **bounded PERT** whose `high`
  is the 95th percentile of that lognormal, so the analyst's high estimate is
  a hard ceiling of the sampled values. For the library the analytic
  lognormal mode falls below `low` for every capped entry, so the PERT is
  `Beta(2/3, 10/3)` with density rising toward `low`.
- **Class.** IMPLEMENTATION-DEFINED (a change of sampling family with a
  hard ceiling), with a CALIBRATION sub-part (reading low/high as the 5th
  and 95th percentiles, `Z = 1.6449`). The library's TEF path is a slightly
  different convention: the curator's p5/p95 are promoted directly to the
  PERT's hard bounds (`tef-representation.md`). Whether the collapse lands
  in the `Beta(2/3, 10/3)` regime depends on σ exceeding `Z`, which is why
  the σ default (B3) carries a precondition tied to this entry.
- **Rationale.** A runtime clip of a lognormal dumps its tail mass into a
  spike at the cap; a bounded family avoids the artefact. The cost is a
  documented drop in expected loss relative to the uncapped lognormal
  (1.6× to 8.2× by sector), accepted on the argument that the removed tail
  was economically impossible for a single organisation.
- **Where.** `loss-representation.md`, `tef-representation.md`,
  `fair_cam/quantile_pooling/`.
- **Evaluate.** `tests/integration/test_library_loss_differentiation.py`
  pins that every capped entry reconstructs from its cited envelope.

### B2. Catastrophic losses keep the lognormal, bounded at organisational capacity

- **Standard / book.** No capacity concept.
- **Idraa.** Entries curated as catastrophic sample a right-truncated
  lognormal on `[0, k × annual revenue)` with `k = 1.0` by default
  (`Settings.capacity_k`); truncation is by inverse CDF, not clipping. When
  revenue is unknown there is no cap and no quantile fallback.
- **Class.** CALIBRATION (`k` is a convention) plus ADDED RELATIONSHIP (the
  revenue bound).
- **Rationale.** A single loss component larger than a year of revenue is
  not a modelled outcome for the owning organisation; a quantile-based cap
  would remove the same tail slice from every scenario regardless of size.
  The cap bounds the *inherent* component: control multipliers scale the
  cap along with the distribution, so residual loss is bounded below
  `k × revenue`, not at it.
- **Where.** `services/loss_capacity.py`, `fair_cam/risk_engine/_truncation.py`.
- **Evaluate.** The truncation formula is verified three ways in the module
  docstring; the `max > p95` floor is enforced by the validator, not the minter.

### B3. Within-scenario loss dispersion default σ = 1.7

- **Standard / book.** Not supplied.
- **Idraa.** When no analyst pins a dispersion, loss magnitude carries
  σ = 1.7 in log space: a round number above the IRIS event-type-conditioned
  reads and below every size-conditioned read.
- **Class.** CALIBRATION (convention, not a measurement). IRIS never
  publishes the single-firm × single-scenario joint distribution. The value
  must stay above `Z = 1.6449` because B1's PERT collapse relies on the
  lognormal mode clamping to `low` (precondition noted in
  `services/calibration.py`).
- **Where.** `services/calibration.py` (`WITHIN_SCENARIO_SIGMA_DEFAULT`);
  `within-scenario-sigma-calibration.md`.
- **Evaluate.** The derivation table in that doc; the σ-recalibration
  tripwire and pin/readout surfaces (#126).

### B4. Multiple expert estimates pooled as a mixture

- **Standard / book.** The book discusses calibrated estimation and
  reconciling experts but prescribes no pooling arithmetic.
- **Idraa.** Each expert's fitted distribution is kept as a component of a
  mixture (a port of the MIT-licensed evaluator/collector R package), rather
  than averaging the ranges before fitting.
- **Class.** IMPLEMENTATION-DEFINED.
- **Rationale.** Averaging ranges first destroys between-expert
  disagreement; a mixture preserves it.
- **Where.** `fair_cam/quantile_pooling/`.
- **Evaluate.** Fixture parity against the pinned upstream commit in
  `fair_cam/tests/quantile_pooling/`.
- **See also.** A4's "Range-lumping not adopted" note: pooling is per
  scenario across experts, never across threat communities.

### B5. Library loss magnitudes = sector envelope × per-archetype form shares

- **Standard / book.** The six forms of loss are FAIR's; the book gives no
  arithmetic for building a magnitude from them.
- **Idraa.** Each library entry's `primary_loss` and `secondary_loss` are
  `E_sector × Σ(active primary-form shares)` and `E_sector × Σ(active
  secondary-form shares)`, with shares per (form, kind) assigned by an
  analyst-judged rubric under a `Σ(all shares) ≤ 1` coherence bound. The
  shares are self-described as "analyst judgment, vulnerability-grade, no
  per-value citation."
- **Class.** CALIBRATION (added weighted values), applied on top of the
  cited sector envelope.
- **Rationale.** Differentiates archetypes within a sector by which forms
  of loss they fire, instead of flattening every archetype to the sector
  envelope. The envelope citation survives the split (guarded).
- **Where.** `loss-form-share-rubric.md`, `loss-magnitude-forms.md`,
  `data/seed_library_entries*.json` (`loss_form_profile`).
- **Evaluate.** `tests/integration/test_library_loss_differentiation.py`
  pins reconstruction from envelope × shares;
  `tests/integration/test_loss_form_stakeholder_test.py` guards the
  regulator-and-judgment reaction conformance below.
- **Regulator-and-judgment reaction conformance (2026-09, issue #175).**
  Response is split across the primary/secondary boundary by the rule in
  `loss-form-share-rubric.md` §4: every entry firing a `fines` share (a
  regulator, court or counterparty reaction) carries a `response/secondary`
  share of 1/3 of its response budget (3/7 where the threat type resolves to
  the `data_disclosure` default: `data_disclosure` and `social_engineering`)
  (checked exactly on the 24 rule-derived entries against their pre-split
  response budgets; the 7 legacy authored `data_disclosure` splits, six of
  which rubric §4 per-entry adjustment moved, e.g. 0.22 P / 0.14 S, are held
  within ±0.04 of 3/7 with 0.0003 of headroom at the three entries splitting
  0.22 P / 0.14 S (0.14 of a 0.36 budget)), reclassified within the budget so
  Σshares and the inherent PL+SL mean are unchanged (PL falls, SL rises).
  Mean-neutrality holds under Idraa's model, in which Secondary Loss is
  applied on every loss event (departure A1); under a standard SLEF branch
  with q = P(secondary | primary event) the same reclassification would lower
  inherent ALE by `s(1−q)/(Σp₀ + q·Σs₀)`, 2.2%–14.9% at q = 0.5, so A1's error
  bound binds harder on these 24 entries (recorded in A1). Three judgment
  calls in the basis strings: `healthcare-record-alteration` takes the
  proceeding string although its bucket also includes reportable-use patient
  notification, `generative-ai-prompt-injection`'s data-obligation basis is
  inferred from its `fines` share rather than a named statute, and
  `edge-ransomware-perimeter-gateway`'s proceeding basis is inferred from its
  `fines` share on an entry whose description names no exfiltration, regulated
  data or proceeding (its `fines` 0.06 is a §4-trimmed reading of the
  `ransomware` §3 default's "PII churn/fines *if data involved*" row, which
  carries 0.10 — a curation gap, #181 §2); none affects the numbers (the
  fraction is selected by threat type). The fractions are conventions of the
  same grade as the shares, not identifiable from the corpus (no observable
  separates IR-of-the-event cost from forced-response cost per entry),
  selected by threat type: 3/7 for `data_disclosure` (whose default already
  splits response 0.20 P : 0.15 S) and for `social_engineering`
  phishing→breach entries (routed to that default by the rubric), 1/3 for
  every other type (whose default carries response as primary-only).
  Consequences, stated so a reader can check them: residual ALE on an affected
  scenario falls between 0.37% and 8.9% at Response effectiveness between 0.3
  and 0.9 (about 10% at full effectiveness; a scenario carrying a
  currency-valued loss-reduction control, C10, falls further, outside the top
  of that band), because Idraa routes Response onto Secondary Loss at weight
  0.5 vs Primary at 0.2 (`composition_topology.py` `_MAGNITUDE_WEIGHTS`; C4:
  implementation-calibration, not identifiable — FAIR-CAM §3.3.3 grounds the
  direction, not the numbers, so every figure in this bullet is a point
  estimate that moves with the weight-robustness ensemble; the bands scale
  linearly in the fraction up to 2-dp rounding — at f = 1/2 a 1/3 entry's
  figure is ×1.5 and a 3/7 entry's ×7/6, moving the band to 0.6%–11.3% (the
  top entry changes with the fraction, since 1/3 entries gain more than 3/7
  ones: `law-enforcement-records-extortion-breach` goes 8.9% → 10.3% and
  `k12-edtech-vendor-breach` overtakes it at 11.3%) — and 1/3 sits on the
  conservative side of §3.3.3's "predominantly secondary" reading: less
  control credit, residual higher); since inherent ALE is unchanged, the
  modelled control benefit rises by exactly that amount on an uncapped/PERT
  scenario and the reported ROI (risk reduction ÷ control cost, D6) in the
  same proportion (+4% to +26% on a Response-only posture, less when other
  groups also reduce risk) — for a scenario once it carries the new split;
  runs already stored are computed from the scenario's own distributions and
  do not change until it is repaired, refreshed or re-adopted; the per-event
  tail narrows for 17 entries and widens for 7 (for those 7 the split moves
  |Σp − Σs| further from zero; for the 17 it moves toward zero, where the
  independent sum's variance is minimal at a fixed total); one new
  cross-sector curve coincidence appears
  (`tolling-plant-ransomware-customer-liability` Σp 0.70 → 0.62 now matches
  `third-party-processor-breach`'s node on the shared envelope) and one new
  within-sector coincidence on Secondary Loss (`healthcare-record-alteration`
  and `ransomware-on-ehr` both land on Σs = 0.33 — 0.26 + 0.22/3 and 0.25 +
  0.25/3 each evaluate to exactly 1/3 (3·Σs₀ + t = 1.00 for both entries, a
  coincidence of the pre-split numbers, not a rule) — so their SL nodes
  coincide on the healthcare envelope; allowlisted in `_SL_ALLOWLIST` rather
  than nudged, since nudging either off the uniform rule would be a hidden
  per-entry adjustment, and PL (Σp 0.40 vs 0.64), TEF and vulnerability still
  separate them), while one pre-existing within-sector PL tie dissolves
  (`edge-ransomware-perimeter-gateway` / `ransomware-on-fileshare`,
  professional_services, Σp 0.70 → 0.62 vs 0.70) and its `_PL_ALLOWLIST` row
  is removed; an adopted scenario on one of the four catastrophic entries
  carries a capacity cap and samples the truncated lognormal, whose mean is
  concave in the split, so its inherent mean rises (up to ≈ 7.1% on
  `telecom-lawful-intercept…` as the cap approaches the capacity floor (B2:
  `max` must exceed the field's p95); ≈ 6.5% at 1.5× the floor) and its
  residual can rise instead of falling (up to ≈ 5.4% at Response effectiveness
  0.3; ≈ 4.5% at 1.5× the floor), an effect below 0.15% once the cap exceeds
  ~100× the entry's pre-change PL p95; and 17 entries move toward the Σp ≈ Σs
  point where A5's independence understatement is largest. This pass covers
  the regulator-and-judgment sub-case only: the 39 remaining entries firing
  `reputation` without `fines` are not audited here (follow-up issue #181).
  Competitive-advantage rows stay primary with a per-entry justification on
  the market-position definition (the compromised asset is the differentiator
  itself; the exploiting party is the threat agent), a placement Jones &
  Freund, 2nd ed. (2026), Ch. 3 (the six forms of loss) treats as nuanced but
  mainly primary for the trade-secret case, that the FAIR Institute's
  loss-magnitude map allows for either side
  (https://www.fairinstitute.org/blog/fair-risk-basics-what-is-loss-magnitude,
  accessed 2026-09-18), and that its Crash Course lists among the typically
  secondary forms
  (https://www.fairinstitute.org/blog/a-crash-course-on-capturing-loss-magnitude-with-the-fair-model,
  accessed 2026-09-18). Mean-neutrality is a property of the canonical entry:
  an org holding a per-field `ScenarioLibraryOverride` on only one of
  `primary_loss` / `secondary_loss` for a renumbered entry is not mean-neutral
  — the canonical side moves and the overridden side does not, shifting that
  org's adopted or refreshed PL+SL mean by the transferred share; such
  overrides must be re-authored, and the sweep counts them
  (`override_one_sided`) rather than classifying them. Audit baseline: 24
  entries renumbered (23 firing `fines` plus one notification-bearing
  `data_disclosure` entry with no `fines` share, rubric §4), 5 justified.
  Adopted scenarios are not rewritten by the migration; a read-only sweep
  classifies them, and any pristine or copy-stale scenario triggers a separate
  repair PR. Epic F (2026-09-29, #192): `accidental-insider-exposure` moved
  `insider_misuse` → `data_disclosure`, so its fraction moved 1/3 → 3/7 (0.06
  → 0.08 of its 0.18 budget; PL share 0.12 → 0.10, SL 0.28 → 0.30); it
  remains one of the 24 rule-derived entries (its per-rubric
  reputation/fines re-judgement under `data_disclosure` is deferred, owner
  decision O7, tracked in #198). Two of the 24
  (`data-breach-notification-regulatory-tail`,
  `chemical-process-safety-attack`) are deprecated by Epic F merges and stay
  in these statistics because they stay in the seed.

### B6. Qualitative likelihood and impact bands map to FAIR ranges

- **Standard / book.** Open FAIR's risk-analysis standard gives estimation
  guidance for converting qualitative registers but publishes no frequency
  example scale.
- **Idraa.** The qualitative-register converter maps each likelihood band to
  a frequency range (for example, very low = 0.01 to 0.1 events per year)
  and each impact band to a loss range, with the mode at the band's
  geometric midpoint. Structurally, a register likelihood is read as the
  **loss-event frequency**, bypassing the TEF × Vulnerability split. The
  band is ordinal and is interpreted as a frequency from the outset (the
  seed anchors on once-in-X-years matrix semantics); no annual probability
  is rescaled into a rate, so the frequency/probability separation in §E is
  preserved.
- **Class.** CALIBRATION (the band tables are a v3 convention, labelled so
  in the seed data) plus ESTIMATION LEVEL (authoring at LEF).
- **Rationale.** The bands are priors for calibrated review, not empirical
  claims; every converted scenario is flagged for analyst confirmation.
- **Where.** `data/seed_qualitative_bands.json`; the converter service.
- **Evaluate.** The seed file records the scale's provenance; converted
  scenarios carry their origin so a reviewer can re-elicit.

### B7. Overlays pre-fill the wizard with multiplicative adjustments

- **Standard / book.** Not a FAIR concept.
- **Idraa.** Named overlays (for example, critical infrastructure) carry
  multiplicative deltas on FAIR parameters. Since the 2026-05 cleanup they
  are **wizard-time pre-fill only**: applying one edits the form values the
  analyst then owns; nothing multiplies at run time.
- **Class.** CALIBRATION (the deltas), confined to authoring.
- **Rationale.** Keeps the stored scenario the single source of truth, so a
  run never depends on a calibration layer that could change under it.
- **Where.** `services/overlays.py`, `_starter_overlays_seed_data.py`;
  `fair-cam-methodology.md` ("What was excised in PR π").
- **Evaluate.** Every overlay row carries a methodology note (fail-loud on
  missing); runtime independence is guarded by the PR π deletion record.

---

## C. The FAIR-CAM control layer

FAIR-CAM V1.0 gives the three control domains, their sub-functions, the
units each sub-function is measured in, the Boolean topology within most
groups, and qualitative statements about how the domains affect risk. It
gives **no numeric weights and, for several groups, no operator formula**.
Everything numeric in this section is therefore Idraa's.

### C1. Operational effectiveness = capability × coverage × reliability

- **Standard.** §2.4 names the three factors; no combining rule.
- **Idraa.** Multiplicative, per assignment.
- **Class.** IMPLEMENTATION-DEFINED.
- **Where.** `fair_cam/composition.py`.
- **Evaluate.** `fair_cam/tests/test_composition_operators.py` and
  `fair_cam/tests/composition/`; `TIME_UNIT_EXCLUDED` sub-functions take the
  elapsed-time branch (C2) or the currency path (C10) instead.

### C2. Elapsed-time sub-functions normalised by `exp(−t/τ)`

- **Standard.** §2.3 leaves time-unit normalisation to implementations; the
  alignment audit lists exponential decay as one option with no
  recommendation.
- **Idraa.** `opeff = exp(−elapsed_time / τ_sf)` with a per-sub-function τ
  table, each τ traced to a primary citation under a cite-or-drop rule.
- **Class.** IMPLEMENTATION-DEFINED (the form) + CALIBRATION (the τ table).
- **Distribution assumption.** Two of the three canonical τ values are
  anchored on a published **mean** (`τ = mean`), which equals the decay
  constant only under an exponential (constant-hazard) time-to-detect or
  time-to-contain distribution. Cyber dwell times are better described as
  lognormal or Weibull, so those two τ values carry a shape assumption the
  citation does not itself support; the third is median-anchored
  (`τ = median / ln 2`), which needs no shape assumption for the half-life
  point. The table records which anchor each value uses.
- **Where.** `elapsed-time-tau-calibration.md`,
  `fair_cam/calibration/elapsed_time_taus.py`.
- **Evaluate.** The riskflow#131 precedent (means plugged into a median-half-life
  formula) is exactly the failure this table's methodology section guards.

### C3. Missing capability defaults to 0.5

- **Standard.** Silent.
- **Idraa.** A `NULL` capability value contributes `0.5 × coverage` (times
  reliability). For elapsed-time sub-functions this is the algebraic
  half-life point `exp(−ln 2)`.
- **Class.** CALIBRATION (safe default).
- **Where.** `fair_cam/composition.py`.
- **Evaluate.** The identity `exp(-ln 2) = 0.5` is stated in the docstring;
  `fair_cam/tests/models/test_assignment_optional_capability.py::test_null_capability_value_accepted`
  covers the NULL branch, which the riskflow#131 reclassified sub-functions
  exercise by legitimately storing no capability value.

### C4. FAIR-axis routing weights (the page-42 "added weighted values")

- **Standard.** Says Prevention reduces loss-event likelihood (§3.1 p. 9)
  and Response limits loss magnitude (§3.3 p. 18); gives no magnitudes.
- **Idraa.** Group effectiveness `E` reaches a FAIR node as the multiplier
  `1 − E·w`, with canonical weights:

  | parameter | value | node |
  |---|---|---|
  | `prevention.tef` | 0.8 | Threat Event Frequency (Avoidance, Deterrence) |
  | `prevention.vuln` | 0.9 | Vulnerability (Resistance) |
  | `magnitude.secondary` | 0.5 | Secondary Loss |
  | `magnitude.primary` | 0.2 | Primary Loss |

  Every entry in the topology table is labelled `implementation-calibration`.
- **Class.** CALIBRATION, **not identifiable** at single-organisation scale
  (see `control-weight-identifiability.md`).
- **Rationale and defence.** The values are SME-anchored, not validated, and
  cannot be validated from one organisation's loss history. Rather than
  present them as facts, the weight-robustness ensemble perturbs all four
  (plus κ, C7) and reports control value as a **range** and control ranking
  with a **stability verdict**. Per-organisation calibration of these weights
  is refused by policy because it would relocate the guess, not remove it.
- **Where.** `fair_cam/models/composition_topology.py` (`GROUP_NODE_MAPPING`);
  `services/weight_robustness.py`; `control-weight-robustness.md`. If two
  groups ever target the same node their multipliers are applied as a
  product (currently inert: only the two prevention leaves
  (`lec_prevention_threat_event`, `lec_prevention_resistance`) and Response
  carry targets, on disjoint nodes). How prevention reaches its two nodes is
  C4a.
- **Dead code removed (#177, 2026-09).** `fair_cam/models/control.py` once
  carried a deprecated `get_fair_impact_factor` method with a second,
  contradictory, unlabelled weight table (0.8 / 0.7 / 0.6 / 0.5 / 0.4 / 0.9)
  and the `fair_cam_mappings` / `FairCamMapping` surface that fed it; all of
  it had zero callers and was deleted (cleanup record:
  `fair-cam-methodology.md`, "What is NOT in FAIR / FAIR-CAM").
  `GROUP_NODE_MAPPING` is now the only FAIR-axis routing-weight table; the κ
  coupling constant (C7) is named and pinned separately.
- **Evaluate.** `fair_cam/tests/test_composition_topology.py` pins the
  values; the ensemble's σ-sensitivity fixture shows how verdicts move.

### C4a. Prevention routed per function (Avoidance, Deterrence → TEF; Resistance → Vulnerability)

- **Standard.** FAIR-CAM V1.0 defines each prevention function at a different step.
  Avoidance (§3.1.1 pp. 9–10): "Reduce the frequency of contact between threat agents
  and the assets they could adversely affect." Deterrence (§3.1.2 pp. 11–12): "Reduce the
  probability of potentially harmful actions after a threat agent has come into contact
  with an asset." Resistance (§3.1.3 pp. 12–13): "Reduce the likelihood that a threat
  agent's action(s) will result in a loss event." Each function has a Boolean OR
  relationship with the other two, the probability of a loss event "is reduced
  accordingly", and the effect of several controls is "cumulative" (Avoidance pp. 9–10,
  Deterrence p. 11, Resistance p. 12). The Standard names no FAIR nodes.
- **Idraa.** Idraa's reading of the definitions against the FAIR tree, where Threat Event
  Frequency = Contact Frequency × Probability of Action and Vulnerability = the
  probability a threat event becomes a loss event: Avoidance acts on Contact Frequency
  and Deterrence on Probability of Action, both factors of TEF; Resistance acts on
  Vulnerability. Two leaf groups carry the node targets: `lec_prevention_threat_event`
  (Avoidance, Deterrence; OR; TEF; weight 0.8) and `lec_prevention_resistance`
  (Resistance; single-member OR; Vulnerability; weight 0.9). `lec_prevention` is a
  target-less OR composite of the two, `E_prev = OR(E_threat_event, E_resistance)`, kept
  so the composed prevention value is still reported; it is never applied to a node.
  The multipliers are `m_TEF = 1 − 0.8·OR(avoidance, deterrence)` and
  `m_Vuln = 1 − 0.9·resistance`. Until this change (through 2026-12) the one composed
  value `E_prev = OR(a, d, r)` was sent to BOTH nodes, so every function was credited
  twice.
- **Class.** IMPLEMENTATION-DEFINED (the node reading) and CALIBRATION (the weights:
  convention, not identifiable, as C4).
- **Unit-weight identity and the weighted form.** Because LEF = CF × PoA × Vuln,
  reducing the three factors by `a`, `d`, `r` gives
  `LEF × (1−a)(1−d)(1−r) = LEF × (1 − OR(a, d, r))`: each function applied once, on its
  own factor. The identity is exact only at unit weights. With the retained weights the
  shipped multiplier is `m_LEF = (1 − 0.8·OR(a, d)) · (1 − 0.9·r)`, which is never below
  the unit-weight form and exceeds it by `0.2·A + 0.1·r − 0.28·A·r` with `A = OR(a, d)`:
  at most 0.20 of base LEF (at A = 1, r = 0), always in the cautious direction (residual
  risk overstated, never understated). Example: Resistance alone at E = 0.81 moved from
  a loss-event-frequency multiplier of 0.352 × 0.271 = 0.095392 to
  1 × (1 − 0.9·0.81) = 0.271; Avoidance alone at E = 0.81 from 0.095392 to
  (1 − 0.8·0.81) × 1 = 0.352.
- **Rationale.** The weights are kept although each now acts on fewer functions: 0.8 is
  the weight of contact-and-action reduction on TEF, 0.9 the weight of resistance on
  Vulnerability. Re-deriving them would relocate an unidentifiable guess, which the
  C4 policy refuses.
- **Direction and attributed values.** For any control set `OR(a, d) ≤ E_prev` and
  `r ≤ E_prev`, so both node multipliers are at least their old values: the total
  reduction of a control set and the standalone reduction of a single control never
  rise. Attributed shares can rise: removing the double credit also removes the
  saturation that hid a second control's marginal effect. One Avoidance and one
  Resistance control, both E = 0.9 (fractions of base ALE): the Shapley value of the
  Resistance control moves 0.4887 → 0.5184 and its if-removed value 0.0305 → 0.2268.
- **Ensemble (owner ruling R3, also D3).** Each prevention function now moves one node
  through one weight, so the within-function tie (Meth-I5 of #419) no longer has a
  prevention pair to hold together; it still holds the two magnitude weights. The two
  prevention weights draw independently (`CORRELATION_GROUPS`: `prevention_frequency`,
  `prevention_resistance`); parameter keys `prevention.tef` and `prevention.vuln` are
  unchanged. The trade: ranking a frequency-side control against a resistance-side
  control becomes more cautious; the portfolio headline of a run with both sides depends
  on both weights and its p5–p95 band is narrower than under the tie by up to about 40 %
  (toy check, σ = 0.6, not the production ensemble); each prevention control's attributed
  value (Shapley, if-removed) depends on both weights; a single-sided control's band is
  wider than under the tie. An aggregate run that cannot afford the minimum number of
  draws uses three evaluations that move every weight together, so R3 does not reach it:
  there a single-sided control's range is narrower than the sampled band when the other
  side is strong (as little as about 0.12×, toy check) and can be somewhat wider (up to
  about 1.25×, toy check) when the other side is weak. For a control set with no prevention function the ensemble output is
  bit-identical to the output before the change (the new draw comes from a child stream).
  Full text: `control-weight-robustness.md` §2.
- **Old runs.** No stored run JSON is rewritten. The verification workbook recomposes
  node multipliers from the frozen control snapshot with today's engine, so for a
  completed run made before this change (its stored `composition_provenance` lacks the
  `lec_prevention_threat_event` entry) that carries a prevention control it does not
  recompose: the residual block shows the stored app residual and the reason, the
  Controls sheet writes a note row per prevention assignment, and an aggregate workbook
  lists the scenario summary-only and reports DEGRADED.
- **Where.** `fair_cam/models/composition_topology.py` (`GROUP_NODE_MAPPING`,
  `OR_COMPOSITE_RECIPES`; the audit comment "routed PER FUNCTION");
  `fair_cam/risk_engine/group_composition.py` and `group_composition_batched.py`
  (composite pass); `src/idraa/services/weight_robustness.py` (`CORRELATION_GROUPS`,
  module docstring); `src/idraa/services/verification_workbook.py`
  (`run_is_routing_current`, `snapshot_has_prevention`).
- **Evaluate.** `fair_cam/tests/risk_engine/test_prevention_per_function_routing.py`
  (a Deterrence-only set leaves the Vulnerability multiplier at exactly 1.0; Avoidance
  and Deterrence OR on TEF; `test_routing_properties` pins the exact routing, that
  `E_prev` equals `OR(a, d, r)` within `rel=1e-12, abs=1e-15`, that neither multiplier
  falls below its old value, and that the weighted form exceeds the unit-weight
  identity by at most 0.20; `test_scalar_and_batched_agree_on_prevention_sets`);
  `fair_cam/tests/test_composition_topology.py::test_prevention_routed_per_function_with_current_weights`;
  `tests/contracts/test_weight_robustness_covariation.py::test_prevention_tef_and_vuln_draw_independent_logit_z`;
  `tests/services/test_verification_workbook_routing_guard.py`. Data legacy: every
  COMPLETED run whose control snapshot carried a prevention sub-function was flagged
  stale by migration `d5b8f3a1c7e2` (audit reason "prevention routed per function"); a
  deliberate superset (a prevention row with zero effectiveness is flagged although its
  numbers cannot move); staleness is advisory; a V1 snapshot (no assignment detail) whose
  prevention control was deleted after the run is the known, unrecoverable under-count.
  The pre-deploy sweep is `scripts/sweep_prevention_routing_prod_rows.py`.

### C5. Weak-AND operator = equal-weighted arithmetic mean

- **Standard.** §3.3.1–3.3.3 gives the *semantic*: a deficient Response
  sub-function diminishes but does not eliminate the group. No formula.
- **Idraa.** `mean(x_i)`, property-proven (bounded, non-inhibiting,
  monotone, idempotent, distinct from weak-OR).
- **Class.** IMPLEMENTATION-DEFINED. The code's provenance constant says
  "NOT Standard-grounded" about the formula.
- **Where.** `fair_cam/composition.py` (`WEAK_AND_OPERATOR_PROVENANCE`).

### C6. DSC Prevention composed by best-coherent-subset mean, not Boolean AND

- **Standard.** §5.1.x (pp. 36–45) prescribes AND across the nine Decision
  Support prevention sub-functions.
- **Idraa.** First relaxed to weak-AND (a strict AND makes any organisation
  without all nine functions score zero decision support), then to the
  **best-coherent-subset mean** (max over k of the top-k mean) because the
  plain mean is non-monotone in coalition membership and produced negative
  Shapley values on a production run (riskflow#453). Because prefix means of a
  descending sequence never increase, this is **identically `max` of the
  present member effectivenesses**: one strong decision-support function
  scores the whole group at its own level. The code says so; the register
  says so here.
  Several controls on the same DSC sub-function OR first (C11) and `max` then takes
  the OR, so `E_dsc` can exceed the strongest single control's claim: two 0.448
  carriers of `dsc_prev_ensure_capability` give 0.695296, not 0.448 (rubric §2.7
  tables the LEC effect through κ).
- **Class.** DEPARTURE (changed relationship), labelled at the site.
- **Rationale.** Decision-support quality is read as the strongest coherent
  subset of present functions; a weaker extra function neither helps nor
  dilutes. Known cost: a max-aggregator overstates `E_dsc` whenever the
  other present functions are weaker, most of all for sparse authoring; the
  overstatement's effect on any Loss Event Control's reliability is bounded by
  `κ · (1 − r0)`, a per-member bound and not a bound on risk (C7 "Bound").
- **Where.** `fair_cam/risk_engine/group_composition.py` (`precompose_parts`).
- **Evaluate.** Monotonicity is the property the change exists to restore;
  the negative-Shapley regression from riskflow#453 is the test case.

### C7. Meta-controls act through a reliability coupling, `r_eff = r0 + (1 − r0)·κ·E_meta`, κ = 0.5

- **Standard.** §2.2 p. 5, §2.3 pp. 5–6, §4 p. 21: VMC and DSC affect risk
  *indirectly*, by changing the reliability of other controls; no
  functional form.
- **Idraa.** VMC/DSC groups carry **no direct FAIR-node targets** (retired in
  riskflow#439 on §2.2 "indirectly affect risk" grounds). Their composed strength
  `E_meta` recovers a fraction κ of every co-present Loss Event Control's
  reliability headroom. `E_vmc`, `E_dsc`, and `E_meta = OR(E_vmc, E_dsc)`
  are cross-family fusions with no Standard-prescribed operator. The DSC
  contribution is a **proxy**: the Standard frames DSC as improving
  decisions, not reliability. Meta-on-meta uplift is not modelled.
- **Entry convention.** An assignment's authored reliability `r0` is the
  control's standalone reliability: its expected reliability with no
  co-present VMC or DSC control. Analysts estimate VMC and DSC controls
  separately and the coupling adds their effect. A VMC or DSC assignment's
  own reliability is how consistently that activity is carried out; it is used
  as authored (no meta-on-meta uplift), so the double-count concern applies to
  Loss Event Control assignments only. The Standard's own
  description of reliability (§2.4.3 p. 7) counts upkeep inside it ("a backup
  system with regular testing and validation has higher reliability"), so
  asking for the standalone figure is an Idraa authoring convention, needed
  because the coupling models that upkeep explicitly. A figure measured in an
  environment whose VMC/DSC controls are also entered already includes their
  effect, and the coupling then counts it twice; the overstatement is bounded
  per member as below.
- **Class.** ADDED RELATIONSHIP (the form) + CALIBRATION (κ, midpoint by
  symmetry, non-identifiable, perturbed by the ensemble as `meta.kappa`).
- **Bound.** Per LEC member, `r_eff − r0 ≤ κ·(1 − r0)`: 0.1 absolute at
  r0 = 0.8, a ratio of 1.125 (the ratio is `1 + κ·E_meta·(1 − r0)/r0`, so it
  is larger at lower r0: 1.5 at r0 = 0.5). The bound is per member, not on
  risk. Members multiply through the AND gates, so the ratio compounds: the
  Detection ∧ Response pair is the product of the three Detection members
  (Visibility, Monitoring, Recognition; AND) and the Response group value
  (weak-AND, C5: the mean of its present Event Termination and Resilience
  members, so one reliability-bearing factor), four factors in all, giving up
  to 1.125⁴ ≈ 1.60 on the pair's composed effectiveness at r0 = 0.8,
  E_meta = 1 (0.8⁴ = 0.4096 → 0.9⁴ = 0.6561 at full capability and coverage).
  The two prevention leaves are OR groups and Response alone is a mean, so
  each moves by at most the largest single-member ratio; the Loss Reduction
  currency subtractor is uplifted per assignment by the same ratio. Because
  `E_dsc = OR(E_dsc_prev, E_dsc_id∧corr)` and `E_dsc_prev` is the `max` of the
  present DSC prevention functions (C6), one DSC prevention function at full
  strength (capability × coverage × reliability = 1) sets `E_meta = 1` by
  itself.
- **Where.** `fair_cam/models/composition_topology.py`
  (`KAPPA_META_RELIABILITY`), `group_composition.py` (`finalize_composition`).
  A stale docstring in `control_aware.py` still describes the pre-riskflow#439 direct
  VMC node target; the topology table, not that docstring, is the source of
  truth (cleanup tracked on issue #177).
- **Evaluate.** `test_kappa_meta_reliability_pin`; the max-aggregation fix
  (riskflow#455) and the open attribution investigation (riskflow#434) are the live
  evaluation record. `C7a` carries the #299 inheritance evaluation.

#### C7a. Organization-wide meta controls are an applicability default (issue #299)

- **Standard.** §4 p. 21 scopes VMC to "the Operational Performance of other
  controls" it governs; the Standard does not say which Loss Event Controls a given
  meta control governs.
- **Idraa.** A control flagged organization-wide contributes its VMC/DSC assignments
  to **every** scenario as a meta-filtered variant (`<id>:meta`), composed by the
  same within-sub-function OR as any linked control; an explicit scenario link
  supersedes the variant (full control, no double count; cost counted once per base
  control). The coupling form, κ and the C6/C8/C11/C12 operators are unchanged — the
  inheritance decides only **which controls are co-present**, overriding the
  analyst-led applicability default (controls act only where linked) by owner ruling
  D1/D2 (spec 2026-10-29). The `r0` entry convention (standalone reliability,
  C7 "Entry convention") therefore becomes the default case for every scenario in an organization
  with org-wide controls. A variant composes exactly as an explicit link of the same
  rows would: the VMC Identification × Correction pair (C8) forms across all
  co-present controls, inherited or linked, so an Identification-only or
  Implementation-only variant contributes only where a co-present control supplies
  the other half; Treatment Selection stays label-only (C8).
- **Class.** IMPLEMENTATION-DEFINED (applicability default).
- **Bound.** A wrongly inherited meta control moves any LEC assignment's effective
  reliability by at most `κ·(1−r0)·E_meta ≤ κ·(1−r0)` = 0.1 absolute at the
  library's r0 = 0.8 (same bound family as C6/C8). The meta assignment's `coverage`
  is the authored lever for how much of the organization's LEC population the
  control governs.
- **Where.** `src/idraa/services/inherited_controls.py` (`inherits_assignment`,
  variant ids), `services/runs.py` (freeze), `run_executor.py`
  (`_build_active_control_plan`, `_v3_to_fair_cam_control(meta_only=True)`).
- **Evaluate.** `fair_cam/tests/risk_engine/test_inherited_meta_equivalence_pin.py`
  (hand-math anchor: variant ≡ twin; LEC row acts only when linked),
  `tests/contracts/test_inherited_variant_adapter.py`,
  `tests/contracts/test_issue_299_inherited_meta_coupling.py` (same-scenario
  same-seed bit-identity; two attribution players with Σφ = v(N) on the closed-form
  typical-basis game —
  `test_explicit_link_supersedes_inheritance_cost_once_two_attribution_rows`, v(N)
  from `subset_reduction_closed_form`, two-player anchor φ_meta ≈ 449.82 at the
  factory defaults; cost once).

### C8. VMC Correction is implementation-anchored; Treatment Selection is label-only; VMC Identification pair uses OR

- **Standard.** §4.3.1–4.3.2 (p. 28) prescribes AND(Treatment Selection,
  Implementation) and says Treatment Selection "is primarily served by Decision
  Support Controls", its "Example Controls: Decision Support Controls (e.g.,
  expectations, data, risk analysis, etc.)"; §4.3.2 calls Implementation "the
  final step". §4.2 (p. 25) names Threat Intelligence and Controls Monitoring but
  prescribes no operator between them.
- **Idraa.** The AND is retained in the topology (`GROUP_TYPE`, membership,
  provenance) and **not realised numerically**: `E_corr` = the Implementation
  member's effectiveness when Implementation is present, 0 when it is absent.
  Treatment Selection is composed and recorded (it appears in the sub-function
  effectiveness map and in `contributing`) but is **score-neutral — label-only**.
  Idraa credits decision-support quality only
  additively, through `E_dsc` (C6, C7), when decision-support functions are
  authored; nothing here penalises poor selection. Identification pair → OR, since
  the two members cover different variance sources. Org-wide inheritance (#299, C7a)
  does not change this: an inherited variant composes like an explicit link —
  Treatment Selection stays score-neutral, and the Identification × Correction pair
  forms across all co-present controls, inherited or linked.
- **Class.** DEPARTURE (AND retained in topology, not realised; riskflow#199 slice 1)
  and IMPLEMENTATION-DEFINED (the OR).
- **Rationale.** Realising the product made the group non-monotone in membership:
  a truthful Treatment Selection claim beside Implementation lowered `E_corr`
  (Patch Management + monitoring: `E_corr` 0.32 → 0.14336, `E_meta` 0.14336 →
  0.06422528), the riskflow#453 defect class. `E_corr = Implementation` is the least
  monotone majorant of the former gate: it agrees with it on every set without
  both members, is monotone, and introduces no constant. The rejected alternative,
  a strict AND with an absent selection padded to 0, is Standard-faithful and
  monotone but zeroes Correction for every Implementation-only set (all five
  library Implementation carriers) and makes authoring
  `vmc_corr_treatment_selection` a score lever (rubric §3, §6.4). The Standard
  locates selection quality in a deployment's Decision Support Controls — §4.3.1
  p. 28's example controls are DSCs ("expectations, data, risk analysis") and poor
  selection is the consequence of DSCs "missing or performing poorly" — which is
  where Idraa credits it, additively, when authored.
- **Bound.** Against the prescribed product, `E_corr` is overstated by
  `i · (1 − t) ≤ i` whenever a selection claim with `t < 1` is present (by `i`
  against a strict AND when selection is absent). Through the pair
  (`× E_id`), the two OR fusions (each 1-Lipschitz) and the κ coupling (C7), every
  LEC assignment's effective reliability is overstated by at most
  `κ · (1 − r0) · E_id · i · (1 − t) ≤ κ · (1 − r0)` — 0.1 absolute at the library's
  r0 = 0.8. Attained with `E_vp = E_dsc = 0`: Patch Management 0.32, monitoring
  0.448, selection at 0.1 gives `ΔE_meta = 0.448 · 0.32 · 0.9 = 0.129024`
  (`E_meta` 0.014336 → 0.14336). With selection absent the result equals the
  former gate.
- **Where.** `fair_cam/risk_engine/group_composition.py` (`precompose_parts`,
  VMC_CORRECTION override); `fair_cam/composition.py` (`and_compose` docstring);
  emitted provenance (`vmc_correction.rule_provenance`,
  `reliability_coupling.structure_provenance`); the label-only reason in
  `src/idraa/services/_view_model_helpers.py` and the controls-form helper text in
  `src/idraa/models/enums.py`.
- **Evaluate.** `fair_cam/tests/risk_engine/test_meta_reliability_coupling.py`:
  implementation-anchored pin, Treatment-Selection-value invariance on `E_corr`
  and on `E_meta` / co-present LEC scores (score-neutrality), and the
  membership-monotonicity property test; `fair_cam/tests/test_composition_topology.py`
  pins the retained AND label. Data legacy: runs whose snapshot carried Treatment
  Selection were flagged stale at deploy (scores can only rise) — a deliberate
  superset: a snapshot carrying Treatment Selection without Implementation or
  without an Identification member is flagged although its numbers cannot change;
  staleness is advisory; a V1 snapshot whose selection row was deleted after the
  run is the known, unrecoverable under-count.

### C9. Detection has no standalone node; Response acts on magnitude only

- **Standard.** §3.2 (pp. 15–17): Detection enables Response; §3.3 (p. 18):
  Response limits loss; §3.3.2 (p. 19): availability events manifest
  themselves.
- **Idraa.** Detection alone applies no multiplier (it gates the
  Detection∧Response pair); the pair's effect is routed to Primary and
  Secondary Loss only, not to frequency (riskflow#130 D4 re-route, fixing a
  double-count). **Availability bypass:** when the scenario's effect is
  Availability, the Detection gate is treated as intrinsically satisfied and
  the raw Response effectiveness is credited with no Detection control
  present. The §3.3.2 text grounds the direction; the mapping from the
  scenario's `effect = AVAILABILITY` to "self-detecting" is Idraa's.
- **Class.** IMPLEMENTATION-DEFINED (gate and routing), grounded in
  §3.2–3.3; ADDED RELATIONSHIP (the availability bypass).
- **Where.** `composition_topology.py` (`LEC_DETECTION`, `LEC_RESPONSE`);
  `fair_cam/risk_engine/control_aware.py` (`availability_self_detection`),
  wired from `services/run_executor.py` on `ScenarioEffect.AVAILABILITY`.
- **Evaluate.** `tests/contracts/test_weight_robustness_covariation.py::test_drpair_weights_are_inert`
  (the pair entry's weights are never read) and the riskflow#130 double-count
  regression; the availability path is exercised in
  `fair_cam/tests/risk_engine/` and the verification workbook mirrors it.

### C10. Currency-valued Loss Reduction is a per-event subtractor on Secondary Loss

- **Standard.** Loss Reduction is measured in currency (§2.4); no
  application rule.
- **Idraa.** Subtracted from each secondary-loss sample before flooring at
  zero; Primary Loss untouched.
- **Class.** IMPLEMENTATION-DEFINED (riskflow#130 D3).
- **Where.** `fair_core.py` (`secondary_loss_subtractor`).
- **Evaluate.** `fair_cam/tests/risk_engine/test_native_engine_subtractor.py`
  (`test_subtractor_shifts_then_floors_at_zero`,
  `test_subtractor_floors_negative_at_zero`); the subtractor is validated
  finite and non-negative at the engine boundary; the partial-floor and
  full-collapse regimes are described in `fair-cam-standard-alignment.md`
  (§ on per-event dollar reduction).

### C11. Several controls on one sub-function combine as independent OR

- **Standard.** Silent on how two controls fulfilling the same sub-function
  combine, and on how a single control's several assignments combine.
- **Idraa.** Both use `1 − Π(1 − x_i)`, the probability that at least one
  succeeds under independence (the same operator the Standard prescribes for
  the Prevention trio, but applied here without a prescription).
- **Class.** IMPLEMENTATION-DEFINED (independence across controls).
- **Rationale.** Independence is the neutral choice; correlated failure
  (two controls sharing a dependency) would make the OR optimistic. The
  Standard's own dependency statement (§2.3) is what the κ coupling (C7)
  models instead.
  Known instances: a SIEM re-ingests the telemetry of co-deployed Visibility carriers
  (EDR, NDR, HIDS, NIDS, firewall, WAF, APM), and secure remote access plus
  data-in-transit encryption (Resistance controls) can defeat one interception; each pair
  acts on the same evidence or defeats the same interception, so their failures are
  correlated and the independent OR is optimistic. At library defaults the size of the
  optimism for SIEM is bounded by EDR + SIEM + IR Detection being +55.2 % over no SIEM
  Visibility (0.1674584261 → 0.2598954772, pinned in
  `tests/unit/test_epic_f_control_scores.py`), the double credit when SIEM's Visibility
  fully duplicates EDR's. The overlap is environment-dependent, so
  it is handled by the analyst's coverage (rubric §2.2: lower the overlapping control's
  coverage to the share unique in the environment), not by the engine. Library SIEM
  coverage is the uniform 0.8.
- **Where.** `fair_cam/composition.py` (`or_compose`, "within-sub-function
  across controls" and "per-control Layer-2 squash").
- **Evaluate.** `fair_cam/tests/test_composition_operators.py`.

### C12. Correcting Misaligned Decisions fulfilled by a linked correction / response assignment

- **Standard.** §5.3 (pp. 49–50): Correcting Misaligned Decisions "is fulfilled
  by controls within other functions" — Variance Correction or LEC Response —
  and is "wholly dependent upon those other functions"; "there are no distinct
  controls that serve this function". Its measure is the elapsed time between
  when a misaligned decision was recognised and when it was corrected. §5.2 and
  §5.3 are in a strict AND. The Standard does not say which other-function
  control fulfils the role in a given deployment, and gives §5.3 no calibration
  of its own.
- **Idraa.** `dsc_corr_misaligned` exists only as a DERIVED row on a control:
  a link (`derived_from_assignment_id`) to one of the SAME control's own
  assignments whose sub-function is in the closed set `DERIVABLE_SOURCES` =
  {`vmc_corr_implementation`, `lec_resp_event_termination`,
  `lec_resp_resilience`} — the opeff-bearing members of Variance Correction ∪
  LEC Response. At scoring time the link is resolved
  (`resolve_derived_assignments`) into a PROBABILITY-unit assignment
  (`derive_virtual_assignment`) that carries the source's unit-converted
  capability (`capability_opeff`: `exp(−t/τ)` for the two ELAPSED_TIME sources,
  the probability itself for Resilience; a NULL capability stays NULL so the
  consumer applies the same 0.5 anchor), the source's coverage and the source's
  AUTHORED reliability r0 — not the κ-uplifted r_eff. Its operational
  effectiveness therefore equals the source's bit-for-bit. The derived row
  lands in the DSC Identification∧Correction leaf AND (absent member padded 0;
  each member OR-pooled across the run's controls, C11); `E_dsc = OR(E_dsc_prev,
  E_pair)`, `E_meta = OR(E_vmc, E_dsc)`, and every LEC assignment's `r_eff = r0
  + (1 − r0)·κ·E_meta` (C7) — including the source's own LEC row when the source
  is a Response member (self-uplift of the carrying control). Composition, κ
  and the C6/C7/C8/C11 operators are unchanged; a run with no derived row is
  bit-identical to one before the link existed. Only `dsc_id_misaligned`
  identifies for the DSC pair (a `vmc_id_*` row does not). Stored scalars on the
  derived row are sentinels (`NULL`, 0.0, 0.0), never inputs and never
  displayed; a consumer that ignores the link scores 0, not the 0.5 anchor.
  Org-wide inheritance (#299, C7a): a derived Correcting-Misaligned-Decisions row is
  inherited only when its source is itself a meta sub-function (today
  `vmc_corr_implementation`). An LEC-sourced link (`lec_resp_event_termination` /
  `lec_resp_resilience`) is **not** inherited: the process it credits is the carrying
  control's Response process, which under the meta-only rule needs an explicit
  scenario link — so the link is dropped together with its source rather than
  resolved against a row the variant does not carry. One predicate
  (`inherits_assignment`) decides eligibility and the variant filter, so a control
  whose only DSC credit is an LEC-sourced derived row is ineligible for the flag.
- **Class.** PRESCRIBED dependency (§5.3 p. 50: the function is fulfilled by
  correction/response controls) realised as IMPLEMENTATION-DEFINED (the derived
  row takes the source's operational effectiveness; the Standard gives no
  formula for "fulfilled by"); the `lec_resp_resilience` source is a labelled
  PROXY (below). The same provenance label is in the
  `derive_virtual_assignment` docstring.
- **Rationale.** A correction or response process that also re-aligns
  decision-makers is one process credited under two sub-functions (owner ruling:
  a multi-function control is, in effect, several controls, each credited
  separately). Same-process assumption: for the two ELAPSED_TIME sources the
  process's own time-to-correct (variance implementation, event termination)
  stands in for §5.3's "elapsed time between when a misaligned decision was
  recognized and corrected"; for `lec_resp_resilience` (PROBABILITY) §5.3's
  elapsed-time measure is replaced by a probability of successful recovery — a
  weaker proxy, labelled as such. The derived row inherits the source's τ and
  its anchor philosophy (Event Termination τ = 64 d is a MEAN anchor, IBM CODB
  MTTC; Implementation τ = 79.3 d is a MEDIAN anchor, DBIR/CISA KEV 55 d ÷ ln 2;
  C2) — §5.3 has no calibration of its own to prefer. Using the authored r0
  rather than r_eff mirrors how every meta opeff is computed (C7: meta uses raw
  r0 precisely to avoid a fixed point); the price is the self-uplift above,
  which is the existing hybrid-control behaviour, not a new coupling.
  `vmc_corr_treatment_selection` is excluded as a source because C8 commits
  Treatment Selection to be score-neutral in every composition and pins
  Treatment-Selection-value invariance on `E_corr` and `E_meta`; a TS-sourced
  derived row would make TS move `E_meta` and break that pin (TS is also a
  probability of choosing the right treatment, not a corrective process with an
  elapsed time). `lec_resp_loss_reduction` is CURRENCY and has no operational
  effectiveness. Same-control placement is what lets Shapley / if-removed (D1,
  D2) credit the control that does the work; scoring is scenario-wide
  regardless. Display-only consequence, consistent with per-sub-function
  crediting: the per-control "effectiveness" squash
  (`calculate_risk_reduction_factor`, an OR over all of a control's assignments
  shown on the run page, in the PDF and in the effectiveness chart; not risk
  math) counts the derived row beside its source, so a linked control whose only
  opeff-bearing assignment is its source `b` displays `1 − (1 − b)²` rather than
  `b`.
- **Bound.** The derived row and its source are the same process, yet the two
  pairs that contain Implementation enter `E_meta` as independent OR operands.
  With VMC pair `a·i` and DSC pair `b·i` sharing implementation value `i`
  (`a` = VMC Identification OR, `b` = DSC Identification OR) and the other
  members of each family composed as `E_vp`, `E_dp`, the independent OR gives
  `1 − (1−E_vp)(1−E_dp)(1−a·i)(1−b·i)` where the fully dependent value is
  `1 − (1−E_vp)(1−E_dp)(1 − i·(a + b − a·b))`; the overstatement is
  `(1−E_vp)(1−E_dp)·a·b·i·(1−i) ≤ a·b·i·(1−i) ≤ 1/4`, attained at `E_vp = E_dp =
  0`, `a = b = 1`, `i = 1/2`. Additional unlinked Implementation carriers (pooled
  value `u`) raise only the VMC-side value: with linked implementation value
  `i_d` and VMC-side value `i_v = OR(i_d, u) ≥ i_d`, the overstatement is
  `(1−E_vp)(1−E_dp)·a·b·i_d·(1−i_v) ≤ a·b·i_d·(1−i_d) ≤ 1/4`, so the bound still
  holds. All of these are absolute differences in `E_meta`, not relative. Through
  the κ coupling any LEC reliability moves by at most `κ·(1 − r0)` times that:
  0.025 absolute at κ = 0.5, r0 = 0.8. For a Response-sourced link the shared
  process is the control's own LEC row, which is on the other side of the
  coupling, so no such double count arises.
- **Where.** `fair_cam/composition.py` (`capability_opeff`,
  `derive_virtual_assignment`, `resolve_derived_assignments`, `DERIVABLE_SOURCES`
  imported there); `src/idraa/services/run_executor.py`
  (`_v3_to_fair_cam_control`, ORM rows → the resolver; the derived row adds no
  control to Shapley / if-removed / ensemble paths);
  `src/idraa/services/verification_workbook.py`
  (`snapshot_to_fair_cam_controls`, V3 snapshots → the same resolver, so mapper
  and workbook cannot disagree); `src/idraa/services/_view_model_helpers.py`
  (derived rows display their source's values; the run-scoped zero-value reasons
  for an unpaired identifying or correcting control; `dsc_id_misaligned` left
  the label-only set).
- **Evaluate.**
  `fair_cam/tests/test_derive_virtual_assignment.py::test_derived_assignment_scores_bit_identical_to_source`
  (exact `==` over every source, capability, coverage and reliability on the
  grid, NULL anchor included);
  `fair_cam/tests/risk_engine/test_meta_reliability_coupling.py::test_linked_correction_scores_the_dsc_pair`
  (hand-math pin: `dsc_id_misaligned` (0.6, 0.9, 0.8) → `a` = 0.432;
  `vmc_corr_implementation` t = 30 d, coverage 0.8, r0 0.8 → `b` = exp(−30/79.3)
  · 0.64 = 0.43841149…; `E_pair` = `a·b` = 0.18939377…; `r_eff` = 0.8 + 0.2 · 0.5
  · `E_pair` = 0.81893938…; LEC Prevention 0.40946969… against 0.4 without the
  link) and `::test_linked_correction_is_membership_monotone` (adding the
  identifying or the linked carrier never lowers `E_meta` or any LEC group
  value, so attribution stays non-negative on the meta channel); the workbook
  parity test
  `test_workbook_e_meta_for_a_derived_row_matches_the_run_mapper_on_the_orm_control`
  in the verification workbook's service tests (hand-math | run mapper on the
  ORM control | workbook on its V3 snapshot; the workbook uses the current τ
  table, a pre-existing limit for every ELAPSED_TIME row); and
  `test_dsc_corr_link_sources_mirror_fair_cam_derivable_sources` in the v3
  enum-parity unit tests (the write-path mirror of `DERIVABLE_SOURCES`; v3
  files outside the methodology lane may not import fair_cam). Authoring: the link is set
  on the control form only (one eligible source of the same control; never by
  CSV import, which skips the virtual path); a library resync replaces all of a
  control's assignments and re-links the derived row when the entry still
  carries the source sub-function, else drops it, both audited. For the org-wide
  inheritance rule above (an LEC-sourced derived row is dropped from the inherited
  variant together with its source, with no raise):
  `tests/contracts/test_inherited_variant_adapter.py::test_meta_assignments_drops_lec_sourced_derived_row_with_its_source`.

---

## D. Outside FAIR (view-model derivations)

None of these is a FAIR node. Each is computed outside the FAIR math path.
The attribution table carries an explicit "not FAIR-grounded" methodology
note in the help; the others are documented as derivations here and in the
help articles rather than labelled on every screen that shows them.

| Item | What it is | Unvalidated conventions inside it | Where |
|---|---|---|---|
| **D1. Shapley attribution** | Cooperative-game split of total modelled risk reduction across controls (Shapley 1953; Castro et al. 2009 and Maleki et al. 2013 for the sampling estimator and its bound). | Permutation-sampling budget; the value function is the engine's closed-form composition, evaluated on representative values. | `services/shapley.py` (no FAIR math), `fair_cam/risk_engine/control_attribution.py` (the `v(S)` evaluator) |
| **D2. If-removed (leave-one-out) value** | Drop in modelled reduction when one control is removed. Never totalled. | none | same |
| **D3. Weight-robustness ensemble** | Logit-normal perturbation of C4 + C7 parameters; rank-stability verdicts. The two prevention weights draw independently, the two magnitude weights share one draw (C4a). | σ = 0.6, K = 256, ±1-rank stability, 10% flip threshold, 0.90 stable fraction. All conventions; widening σ only makes verdicts more pessimistic. | `services/weight_robustness.py`, `control-weight-robustness.md` |
| **D4. ALE as the mean** | Mean of the annual-loss distribution. The book's headline quantity, but not a named Open FAIR node. | none | `services/run_view_model.py` |
| **D5. VaR, expected shortfall, loss-exceedance curve** | Standard tail statistics read off the sampled distribution. | Subject to the A3 tail approximation. | same |
| **D6. Aggregate ROI** | `total_risk_reduction / total_control_cost` for a run, shown as a bare point figure. A financial ratio, not a FAIR node; the numerator is the engine's with-minus-without ALE difference, so it inherits the composition-weight uncertainty of C4/C7 (what D3 propagates) without showing a range. | none beyond its inputs | `services/run_executor.py` (`aggregate_roi`), `templates/runs/detail.html` |
| **D7. ATT&CK coverage ratios** | Share of a scenario's mapped techniques covered by present controls. Labelled "not FAIR-grounded" in code. | none | `services/attack_coverage.py` |
| **D8. Appetite verdict and headroom** | Dashboard comparison of the loss-exceedance curve against a stated appetite. The headroom strip is labelled "not FAIR-grounded" in code; the verdict functions rely on this register. | interpolation on the LEC | `services/dashboard_view_model.py` |
| **D9. Expected-shortfall sampling error** | Monte Carlo sampling standard error of the sample Expected Shortfall at each tail level (first-order influence-function estimator, Scaillet 2004 / Manistre & Hancock 2005), shown as a 95% interval beside ES so a reader can judge iteration count. A property of the simulation, not of FAIR. | z = 1.96 normal band; reported as unavailable when fewer than two samples lie at or above VaR | `services/run_executor.py` (`_es_standard_error`), `services/_view_model_helpers.py` (`ES_CI_Z_95`) |
| **D10. Residual ALE share and library coverage by threat community** | Sums of per-scenario residual ALE means grouped by the community recorded in the latest aggregate run's inputs snapshot (mean-additive, no per-group tails; not FAIR-grounded), plus, per community, the share of the org's applicable published library entries (grouped by each entry's current community) that an active scenario pins — a library-coverage figure independent of any run. | Review-state and unassigned scenarios grouped under "Needs review / unassigned"; grouping by slug with display by the snapshot's smallest name; a stale slug keeps its own row; a `per_scenario` row whose id does not parse, and any row whose residual ALE is not finite, is dropped on both surfaces; ALE basis = the latest aggregate run's snapshot; coverage basis = library pins of the org's active scenarios against the org's sub-sector-applicable published entries, or all published entries when no sub-sector is set (capped by `_LIBRARY_REFERENCE_LIMIT`). | `services/threat_community_summary.py`, `services/reports.build_threat_community_groups`, `idraa/threat_community_provenance.py` |

---

## E. Probability interpretation (conformance, not departure)

Listed so a reviewer can check the framing has not drifted.

- Probabilities are **subjective** (degrees of belief), elicited as
  calibrated 90% ranges; Idraa performs **forward Monte Carlo propagation
  only**. There is no prior-times-likelihood step, no posterior, and the
  engine never updates an estimate. New evidence is incorporated by
  re-eliciting. This matches Jones & Freund p. 42: the earliest versions of
  FAIR used Bayesian formulas, but the authors found that Monte Carlo
  "worked just as well and was easier to work with."
- The model's structure owes its decomposition-into-factors shape to
  Bayesian-network thinking (p. 42), and Idraa keeps that structure intact.
- **Frequencies and probabilities stay distinct**: TEF and LEF are rates
  (may exceed 1); Vulnerability is a probability in [0, 1]. Neither is
  converted into the other.
- "Factor analysis" in the name is descriptive, not the statistical
  technique (p. 42). No surface in Idraa claims otherwise.

---

## Maintenance rule

A change that adds a branch, removes a branch, changes a relationship or
operator, or introduces a numeric weight or default **must add or update an
entry here in the same pull request**, with its provenance class, and the
methodology reviewer checks for it (see the `methodology-reviewer` skill's
"Model-structure change" item). An entry whose defence is incomplete says so
in its own text, as A1 does, rather than being omitted.
