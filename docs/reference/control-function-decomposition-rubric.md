---
title: "Control Function-Decomposition Rubric"
date: 2026-06-30
issue: 437
applies_to: "data/seed_control_library_entries.json, control_library_entry_assignments"
status: methodology-gated
---

# Control Function-Decomposition Rubric

**Issue:** #437
**Spec:** internal design doc 2026-06-30-library-function-completeness-design
**Methodology gate:** required before any library entry is curated (§5 pipeline, step 1).

This document governs the systematic audit of every control-library entry in
`data/seed_control_library_entries.json` (63 published at this revision, 2026-09-29). It
defines how to decompose a product into its FAIR-CAM sub-functions, classify each
behavior into the correct channel, populate effectiveness values with cited evidence,
and handle genuinely-meta products without grafting a fake scoring channel.

---

## 1. Channel decision tree

For each distinct **behavior** a product performs, locate it in the table below and
assign the matching sub-function group. Classification is **per behavior**, not per
product — a single product (e.g., CSPM) commonly spans multiple rows.

| Behavior | FAIR-CAM function | Channel | Scoring |
|---|---|---|---|
| Hardens the **asset** — reduces its susceptibility or contact with threats | LEC Prevention (Avoidance / Resistance / Deterrence) | **direct** → Avoidance and Deterrence route to TEF, Resistance to Vulnerability (register C4a) | **Scores standalone** (OR group; any one member contributes) |
| Detects events — surfaces evidence of anomalous or illicit activity | LEC Detection (Visibility / Monitoring / Recognition) | LEC channel — **does NOT score standalone** | Scores only via det+resp AND-pair: **all 3 detection members** (strict AND) **+ ≥1 of {lec_resp_resilience, lec_resp_event_termination}** |
| Contains / limits events — terminates activity or restores operations | LEC Response (EventTermination / Resilience) | LEC channel — **does NOT score standalone** | Scores only via det+resp AND-pair (all 3 det strict AND + ≥1 resp opeff member); **≥3 resp is structurally unsatisfiable** — only 2 non-currency opeff members exist |
| Directly reduces realized losses (currency) | LEC Response (LossReduction) | LEC channel — **`lec_resp_loss_reduction` only** | **Scores standalone** (the single CURRENCY exception; see §5) |
| Monitors / corrects **another control's** operational health or drift | VMC Identification / Correction | **meta** — couples via reliability uplift (κ coupling, Slice 2 #439, SHIPPED: `KAPPA_META_RELIABILITY` in `fair_cam/models/composition_topology.py`) | The Identification∧Correction AND-pair contributes to `E_meta` when both sides are present: Identification is OR over its present members; Correction is implementation-anchored (absent `vmc_corr_implementation` → 0, so the pair is 0; present → the Implementation member's effectiveness; `vmc_corr_treatment_selection` is label-only; register C8, `precompose_parts` in `fair_cam/risk_engine/group_composition.py`). `E_meta` uplifts the reliability of every LEC assignment present in the run (including the entry's own) via `r_eff = r0 + (1-r0)·κ·E_meta` — NOT a direct vulnerability/magnitude multiplier of its own (that direct target was retired by Slice 2). An isolated meta-only entry with no co-present LEC control (or no r0<1 headroom) still shows $0 — correctly, not as pending future work. |
| Reduces frequency or probability of changes that introduce control variance | VMC Variance Prevention | **meta** — the SAME κ reliability coupling; its direct Vulnerability target (the pre-#439 `Vuln×0.3` proxy) was retired in Slice 2: `GROUP_NODE_MAPPING[VMC_VARIANCE_PREVENTION]` has no targets (`fair_cam/models/composition_topology.py`) | **Does NOT score standalone.** OR group over its two members (`GROUP_TYPE`); the group value is one operand of `E_vmc = OR(E_variance_prevention, E_id∧corr_pair)` and then of `E_meta = OR(E_vmc, E_dsc)` (`precompose_parts`; register C7). A single `vmc_prev_*` member therefore moves `E_meta` on its own, realised only through the LEC assignments present in the run (including the entry's own) with r0 < 1. |
| Improves decisions / prioritization / situational awareness | DSC Prevention / Identification+Correction | **meta** — couples via the SAME κ reliability coupling as VMC (Slice 2 #439, SHIPPED); DSC's direct Loss-Magnitude target was retired on the same §2.2 p.5 "Indirectly Affect Risk" grounds | DSC_PREVENTION is composed by the **best-coherent-subset mean of its present members, which equals `max`** (`_best_coherent_subset_mean`, applied in `precompose_parts`; register C6) — one present member sets `E_dsc` at its own level and no member count is required. `E_dsc` feeds `E_meta`, uplifting the reliability of every LEC assignment present in the run (including the entry's own); it produces no direct Loss-Magnitude multiplier of its own. **DSC assignments are therefore NOT label-only**: any new DSC member can move `E_meta` (§2.7, §6.5). The DSC id+corr AND-pair scores when a `dsc_id_misaligned` carrier is in the run together with a control whose correction / response process is linked as Correcting Misaligned Decisions (§2.8, register C12): `dsc_corr_misaligned` is virtual (no control claims it directly) and exists only as that derived link. |

**Key principle — scoring ≠ channel (B1).** Channel is where the effect routes
(direct/meta). Whether an entry produces `v(S) > 0` is a separate, topology-derived
predicate (see §3). Do not conflate the two.

**Entry-level scoring (NEW-B2).** The scoring predicate is **entry-level and
engine-based**, not per-sub-function (`entry_scores` in
`src/idraa/services/control_library_scoring.py`, which composes the entry alone
at κ = 0). An entry scores standalone because: (a) it has at least one
`scores_standalone` member (§3), OR (b) it has a *fully-staffed*
`lec_det + lec_resp` AND-pair (**all 3 detection members**, strict AND,
**+ ≥1 of {`lec_resp_resilience`, `lec_resp_event_termination`}**; note: ≥3 resp
is structurally unsatisfiable — only 2 non-currency response opeff members exist).
No meta-only assignment set — VMC Variance Prevention, a VMC
Identification∧Correction pair, or DSC_PREVENTION at any staffing — scores
standalone: their direct node targets were retired in Slice 2 (#439), so their
value exists only as the κ uplift of the LEC assignments present in a live run,
including the entry's own (§6.3).

---

## 2. FairCamSubFunction catalog

Generated from `fair_cam.models.composition_topology` (GROUP_MEMBERSHIP,
GROUP_TYPE, GROUP_NODE_MAPPING, SUB_FUNCTION_UNITS). Columns:

- **Group** — topology group key.
- **Group type** — OR (any member contributes) / AND (all members required) / weak_and.
- **Targets** — FAIR-CAM nodes the group routes to when active.
- **Sub-function** — `FairCamSubFunction` enum value.
- **UnitType** — the unit of the `capability` effectiveness field.
- **Scores standalone** — whether this sub-function's group contributes `v(S) > 0` with
  no other group needed (`scores_standalone` catalog predicate; see §3).

### 2.1 LEC Prevention — direct channel

Prevention is routed **per function** (register C4a). Two leaf groups carry the node
targets; `lec_prevention` itself is a target-less OR composite of the two, kept so the
composed prevention value `E_prev = OR(E_threat_event, E_resistance)` is still reported.

Group: `lec_prevention_threat_event` | Type: **OR** | Targets: `threat_event_frequency` (weight 0.8)

| Sub-function | UnitType | Scores standalone |
|---|---|---|
| `lec_prev_avoidance` | PROBABILITY | **Yes** |
| `lec_prev_deterrence` | PROBABILITY | **Yes** |

Group: `lec_prevention_resistance` | Type: **OR** (single member) | Targets: `vulnerability` (weight 0.9)

| Sub-function | UnitType | Scores standalone |
|---|---|---|
| `lec_prev_resistance` | PROBABILITY | **Yes** |

Avoidance removes contact (→ TEF, as Contact Frequency). Deterrence reduces the
probability that a threat agent acts harmfully after contact (→ TEF, as Probability of
Action). Resistance reduces the probability that contact results in a loss event
(→ Vulnerability). Each function is applied once, on its own node, so a control
with a single prevention function reduces one node only (a Deterrence-only control
leaves the Vulnerability multiplier at exactly 1.0).

Controls that defeat the same attempt overlap: see "Overlapping controls" at the end of §2.2.

### 2.2 LEC Detection — gates Response

Group: `lec_detection` | Type: **AND** (internal composition AND: all 3 members required for the group to activate; distinct from the cross-group AND-pair scoring mechanism where detection and response groups must both be staffed) | Targets: *(none — detection gates response via pair)*

| Sub-function | UnitType | Scores standalone |
|---|---|---|
| `lec_det_recognition` | PROBABILITY | **No** |
| `lec_det_monitoring` | ELAPSED_TIME | **No** |
| `lec_det_visibility` | PROBABILITY | **No** |

Detection contributes to loss magnitude only through the fully-staffed
`lec_detection_response_pair` (AND-pair targeting `primary_loss`,
`secondary_loss`). A detection-only entry routes to the non-scoring residual —
**permanently**, not pending future work: Slice 2 (#439) shipped the κ
reliability coupling (`E_meta = OR(E_vmc, E_dsc)` — see
`fair_cam/risk_engine/group_composition.py`), and LEC Detection is not part of
`E_meta`. A detection-only entry has no VMC/DSC assignment to couple through,
so it stays genuinely non-scoring by design.

**Overlapping controls.** For a Visibility carrier, coverage is its reach: the share of
the estate it actually reaches (for SIEM, the log sources onboarded). The library default
is the uniform 0.8 for every Visibility carrier, SIEM included. When two controls see the
same evidence or defeat the same attempt (SIEM re-ingesting EDR, NDR, HIDS, NIDS,
firewall, WAF or APM telemetry; secure remote access plus data-in-transit encryption
defeating one interception), how much to
discount is environment-dependent, so the analyst lowers the overlapping control's coverage
to the share genuinely unique in their environment. The engine composes the channels as an
independent OR (register C11) and does not discount overlap itself.

### 2.3 LEC Response — gates on Detection

Group: `lec_response` | Type: **weak_and** | Targets: `secondary_loss`, `primary_loss`

| Sub-function | UnitType | Scores standalone |
|---|---|---|
| `lec_resp_resilience` | PROBABILITY | **No** |
| `lec_resp_loss_reduction` | **CURRENCY** | **Yes** *(CURRENCY exception — see §5)* |
| `lec_resp_event_termination` | ELAPSED_TIME | **No** |

`lec_resp_loss_reduction` is the sole CURRENCY sub-function. It scores
standalone as a direct dollar subtractor. Its capability value **must be
cited** — no expert-estimate permitted (see §5.3).

`lec_resp_resilience` and `lec_resp_event_termination` do not score without
a paired Detection group (fully-staffed pair group: `lec_detection_response_pair`,
AND, targets `primary_loss` / `secondary_loss`).

### 2.4 VMC Variance Prevention — meta channel (κ coupling)

Group: `vmc_variance_prevention` | Type: **OR** | Targets: *(none — the direct
Vulnerability target was retired in Slice 2 #439; contributes only via `E_vmc` → `E_meta`)*

| Sub-function | UnitType | Scores standalone |
|---|---|---|
| `vmc_prev_reduce_change_freq` | PERCENT_REDUCTION | **No** |
| `vmc_prev_reduce_variance_prob` | PERCENT_REDUCTION | **No** |

The group has no FAIR-node target: `GROUP_NODE_MAPPING[BooleanGroup.VMC_VARIANCE_PREVENTION]`
in `fair_cam/models/composition_topology.py` carries empty `targets` (the earlier
`Vuln×0.3` proxy was retired by Slice 2, #439; register C7). Its OR-composed value
is one operand of `E_vmc = OR(E_variance_prevention, E_id∧corr_pair)` and then of
`E_meta = OR(E_vmc, E_dsc)` (`precompose_parts`,
`fair_cam/risk_engine/group_composition.py`), which uplifts the reliability of
every LEC assignment present in the run, including the entry's own, via
`r_eff = r0 + (1−r0)·κ·E_meta` (`finalize_composition`).
So a `vmc_prev_*` claim never scores on its own, but a single member does move
`E_meta`. Assignment is valid only where the product genuinely reduces the
*frequency* or *probability* of changes that degrade controls — not as an
`E_meta` rescue for a meta control (I5 invariant; see §6.4).

### 2.5 VMC Identification — meta, no standalone score

Group: `vmc_identification` | Type: **OR** (`GROUP_TYPE`; §4.2 p.25 prescribes no
operator between the two members, and v3 chose OR because they identify different
variance sources — register C8) | Targets: *(none — contributes only via the pair)*

| Sub-function | UnitType | Scores standalone |
|---|---|---|
| `vmc_id_control_monitoring` | PROBABILITY | **No** |
| `vmc_id_threat_intelligence` | PROBABILITY | **No** |

### 2.6 VMC Correction — meta, no standalone score

Group: `vmc_correction` | Type: **AND** | Targets: *(none — contributes only via pair)*

| Sub-function | UnitType | Scores standalone |
|---|---|---|
| `vmc_corr_implementation` | ELAPSED_TIME | **No** |
| `vmc_corr_treatment_selection` | PROBABILITY | **No** |

The VMC Identification∧Correction pair group (`vmc_identification_correction_pair`)
has no FAIR-node target: `GROUP_NODE_MAPPING` carries empty `targets` for it (the
direct Vulnerability target was retired in Slice 2 #439). `precompose_parts`
(`fair_cam/risk_engine/group_composition.py`) composes it as
`AND(E_identification, E_correction)`, where Identification is OR over its present
members and Correction is **implementation-anchored** (register C8): absent
`vmc_corr_implementation` → 0.0, so the pair is 0 whatever else is present; present
→ `E_correction` = the Implementation member's effectiveness. The group's AND
(§4.3.1/§4.3.2 p. 28) is retained as its topology label and is not realised
numerically; `vmc_corr_treatment_selection` is composed and recorded but
**score-neutral (label-only)** — the Standard locates selection quality in a
deployment's Decision Support Controls (§4.3.1 p. 28), which Idraa credits only
additively through `E_dsc` when DSC functions are authored; nothing penalises poor
selection, and the error is bounded by κ·(1 − r0) on any LEC reliability (register
C8). The pair's value is one
operand of `E_vmc = OR(E_variance_prevention, E_pair)` and so of `E_meta` (κ path,
§2.4; register C7). No member count is required, and adding members is monotone
(#199 slice 1). At the 0.8 defaults (a PROBABILITY member's opeff = 0.8·0.8·0.8 =
0.512; a null-capability Implementation takes the 0.5 default of register C3,
opeff = 0.32):

| Set | E_meta (hand) | E_meta (engine) | `entry_scores` | Δ v(S) in a run |
|---|---|---|---|---|
| 1 Identification + Implementation | 0.512 × 0.32 = 0.16384 | 0.16384 | False | +$25.8k |
| 2 Identification + Implementation | (1 − 0.488²) × 0.32 = 0.24379392 | 0.24379392 | False | +$38.4k |
| 2 Identification + Implementation + Treatment selection | (1 − 0.488²) × 0.32 = 0.24379392 (Treatment selection label-only) | 0.24379392 | False | +$38.4k |
| 1 Identification + Treatment selection (no Implementation) | 0 (gate) | 0.0 | False | $0 |

(Δ v(S) measured on the catalog's representative scenario, `_REPRESENTATIVE_RP` in
`src/idraa/services/control_library_scoring.py`, with one co-present Resistance
control at cap 0.5 / cov 1.0 / r0 0.5 and κ = 0.5, base ALE 2 × 0.5 × 1.4M = $1.4M.
Resistance reaches only the Vulnerability node, at weight 0.9, so each Δ is
0.9 × (0.5 × 0.25 × E_meta) × $1.4M: 0.9 × 0.02048 × $1.4M for set 1 and
0.9 × 0.03047424 × $1.4M for set 2.) Before the per-function routing (register C4a)
Resistance was also credited on Threat Event Frequency and these rows read
+$38.0k, +$56.2k and +$56.2k. Before #199 slice 1 the third row composed to
0.12482 (0.9 × 0.0156025 × $1.4M = +$19.7k under today's routing, not runnable;
+$29.0k under the old routing): the realised AND made a truthful Treatment
selection claim lower `E_meta`, the riskflow#453 class. None of these sets scores
standalone: `entry_scores` composes the entry alone at κ = 0 (§2.9). Curation
consequence: author `vmc_corr_treatment_selection` where the product genuinely
selects and prioritises corrections (§3, §6.1); it carries provenance and
classification value and no score.

### 2.7 DSC Prevention — meta channel, composed as `max` of present members

Group: `dsc_prevention` | Type: **WEAK_AND** (the `GROUP_TYPE` operator-family
label; the engine overrides the composition, below) | Targets: *(none — the direct
Loss-Magnitude target was retired in Slice 2 #439; contributes only via `E_dsc` → `E_meta`)*

| Sub-function | UnitType | Scores standalone |
|---|---|---|
| `dsc_prev_defined_expectations` | PROBABILITY | **No** (meta; contributes via κ only) |
| `dsc_prev_incentives` | PROBABILITY | **No** (meta; contributes via κ only) |
| `dsc_prev_sa_data_asset` | PROBABILITY | **No** (meta; contributes via κ only) |
| `dsc_prev_sa_data_threat` | PROBABILITY | **No** (meta; contributes via κ only) |
| `dsc_prev_sa_analysis` | PROBABILITY | **No** (meta; contributes via κ only) |
| `dsc_prev_sa_reporting` | PROBABILITY | **No** (meta; contributes via κ only) |
| `dsc_prev_sa_data_controls` | PROBABILITY | **No** (meta; contributes via κ only) |
| `dsc_prev_ensure_capability` | PROBABILITY | **No** (meta; contributes via κ only) |
| `dsc_prev_communication` | PROBABILITY | **No** (meta; contributes via κ only) |

DSC_PREVENTION has no FAIR-node target (`GROUP_NODE_MAPPING[BooleanGroup.DSC_PREVENTION]`
carries empty `targets`, `fair_cam/models/composition_topology.py`).
`precompose_parts` (`fair_cam/risk_engine/group_composition.py`) composes the
group's present member effectivenesses with `_best_coherent_subset_mean` — the
maximum over k of the top-k mean, which is identically `max` of the present
members (register C6, riskflow#453). One present member therefore sets `E_dsc`
at its own level; no member count is required, and a weaker extra member neither
helps nor dilutes. `E_dsc = OR(E_dsc_prevention, E_dsc_id∧corr_pair)` enters
`E_meta = OR(E_vmc, E_dsc)`, which uplifts the reliability of every LEC assignment
present in the run, including the entry's own, via `r_eff = r0 + (1−r0)·κ·E_meta`
(`finalize_composition`; register C7). The DSC
contribution is a labelled v3 proxy: the Standard frames DSC as improving
decisions, not other controls' reliability.

**κ path tabled (#199 slice 1).** With System Capacity Planning (one 0.448
`dsc_prev_ensure_capability` carrier) and EDR present, SAT's Ensure-capability claim
moves the LEC scores through κ = 0.5 as follows (hand-math = engine to 1e-15;
pinned in `tests/unit/test_epic_f_control_scores.py`):

| Quantity | SAT without Ensure capability | SAT as committed | Δ |
|---|---|---|---|
| `E_dsc` = `E_meta` | max(0.448, 0.448) = 0.448 | OR across SAT + SCP: 1 − 0.552² = 0.695296 | +55.2 % |
| `r_eff` (r0 = 0.8) | 0.8448 | 0.8695296 | +2.93 % |
| EDR Detection (Vis·Mon·Rec) | 0.0756306374610 | 0.0824687016120 | +9.04 % = (r_eff ratio)³ |
| EDR Prevention (Resistance) | 0.473088 | 0.486936576 | +2.93 % |
| Det∧Resp pair (EDR + Incident Response) | 0.0237310789 | 0.0271411385 | +14.4 % |

The Detection delta is cubic in the `r_eff` ratio because all three AND-trio members
are uplifted; the OR-then-max step is what lifts `E_dsc` above the strongest single
control's claim (register C6). The pair's +14.4 % exceeds the r0 = 0.8 members'
(r_eff ratio)⁴ = +12.2 % because EDR Resilience has r0 = 0.6: its `r_eff` moves
0.6896 → 0.7390592 (+7.17 %), and the weak-AND Response mean carries that larger
relative uplift into the pair.

**Curation policy — not label-only.** Because the composition is `max`, a single
DSC assignment moves `E_meta` whenever it is the strongest present DSC member, and
several controls on the same sub-function OR together first (register C11), which
can raise it further. Do not author DSC assignments chasing `E_meta` — classify
where the behavior is genuinely attested (§3, §6.1) and put every new DSC
assignment through a score-delta audit in the §6.5 spirit (its `E_meta` delta in a
run with LEC assignments present, even when the entry's standalone v(S) stays $0).
`dsc_id_misaligned` is score-neutral only while no control in the run carries the
Correcting Misaligned Decisions link (§2.8): its pair partner is virtual, so
without the link the pair's AND is 0. The per-sub-function
`scores_standalone` predicate (§2.9) returns **No** for every DSC member, and the
entry-level `entry_scores` predicate composes the entry alone at κ = 0, so a
DSC-only entry is a non-scoring residual (§6.3), never a standalone scorer.

### 2.8 DSC Identification+Correction pair — reachable through the Correcting Misaligned Decisions link

Group: `dsc_identification_correction_pair` | Type: **AND** (a leaf group over its
two members, `GROUP_MEMBERSHIP`; an absent member is padded 0.0) |
Targets: *(none — the direct Loss-Magnitude target was retired in Slice 2 #439;
`GROUP_NODE_MAPPING` carries empty `targets`)*

| Sub-function | UnitType | Scores standalone |
|---|---|---|
| `dsc_id_misaligned` | PROBABILITY | **No** |
| `dsc_corr_misaligned` | PROBABILITY (derived) | **No** |

When both members are present in a run, the pair's AND is one operand of
`E_dsc = OR(E_dsc_prevention, E_pair)` → `E_meta` (§2.7). `dsc_corr_misaligned` is a
virtual sub-function (FAIR-CAM §5.3 p. 50: fulfilled by Variance Correction or LEC
Response controls, none of its own), so no control claims it directly. It is reached
through a **derived row** (register C12): on the control form the analyst links the
control's own `vmc_corr_implementation`, `lec_resp_event_termination` or
`lec_resp_resilience` assignment as also Correcting Misaligned Decisions
(`DSC_CORR_LINK_SOURCES`, `src/idraa/models/enums.py`, mirroring fair_cam's
`DERIVABLE_SOURCES`); the server stores a `dsc_corr_misaligned` row whose
`derived_from_assignment_id` points at that same-control source, and the engine
scores it with the source's capability, coverage and authored reliability
(`derive_virtual_assignment`, `fair_cam/composition.py`). The identifying member may
sit on a different control; each member is OR-pooled across the run's controls
(register C11) before the AND. Only `dsc_id_misaligned` identifies for this pair — a
`vmc_id_*` row does not. Enforcement of the virtual rule is unchanged: the DTO
validator `reject_virtual_unless_derived` (`src/idraa/schemas/control.py`) and the DB
CHECK `ck_cfa_virtual_requires_derived`
(`src/idraa/models/control_function_assignment.py`) both require the link; the
controls form never offers `dsc_corr_misaligned` as an assignment row
(`_FORM_SUB_FUNCTIONS`, `src/idraa/routes/controls.py`) and the service refuses any
client-supplied `derived_from_assignment_id` or submitted `dsc_corr_misaligned` row
(`validate_dsc_corr_link`, `src/idraa/services/controls.py`); CSV import skips the
virtual path; on the seed path `ControlLibraryAssignmentSeed` raises a validation
error if any entry attempts to claim it ("sub_function dsc_corr_misaligned is
virtual; no control may claim it") — library entries carry no derived rows, and a
library resync re-links a control's derived row only when the entry still carries
its source sub-function (else drops it, audited).

A lone `dsc_id_misaligned` in a run with no linked control still composes to
`AND(0.512, 0.0) = 0` (engine: `E_meta` 0.0 at the 0.8 defaults; pinned beside a
co-present Resistance in `fair_cam/tests/risk_engine/test_meta_reliability_coupling.py`),
which is why it is score-neutral in that run (§2.7) and the run's zero-value reason
reads "Decision Support identification with no correcting link in this run"
(`control_zero_value_reason`, `src/idraa/services/_view_model_helpers.py`;
`_LABEL_ONLY_SUB_FUNCTIONS` there is now `vmc_corr_treatment_selection` alone). With a
linked carrier present the pair scores — hand-math pin: identification (0.6, 0.9, 0.8)
→ 0.432, implementation t = 30 d (τ 79.3), coverage 0.8, r0 0.8 → 0.43841149…,
`E_pair` = 0.18939377… (`test_linked_correction_scores_the_dsc_pair`, same file).
Curation: do not link a process as Correcting Misaligned Decisions to chase `E_meta`;
link it only where the process genuinely re-aligns decision-makers (retraining,
reassignment, enforcement, escalation — §5.3's examples), and note that
`vmc_corr_treatment_selection` is not an eligible source (register C8 keeps it
score-neutral).

### 2.9 Summary: scores_standalone predicate

The `scores_standalone(sub_function)` catalog predicate (Task 4's implementable
filter, sourced from this table) is:

```
scores_standalone(sf) = sf ∈ lec_prev_* ∪ {lec_resp_loss_reduction}
```

(`vmc_prev_*` left this set when Slice 2 #439 retired the direct meta targets;
the implemented predicate in `src/idraa/services/control_library_scoring.py` is
topology-derived and returns False for every `vmc_*`/`dsc_*` member.)

`vmc_corr_treatment_selection` is additionally **score-neutral in every
composition**: it is a label-only member of the implementation-anchored Correction
group (§2.6, register C8), so it never moves `E_meta`. (`dsc_id_misaligned` is
score-neutral only in a run with no Correcting Misaligned Decisions link, §2.7–2.8.)

This is **per-sub-function** — a rubric helper. The **entry-level** scoring
judgment uses the engine-based pair-aware `entry_scores(entry)` (Task 4),
which captures the fully-staffed det+resp pair — entries that have no
standalone scorer but still produce `v(S) > 0` — and composes the entry alone at
κ = 0, so meta-only sets never score through it (§1 NEW-B2).

---

## 3. Faithfulness rule

> **Every assignment must be a behavior the product genuinely performs, mapped
> to the correct channel. Adding a sub-function to make v(S) non-zero is
> forbidden. It turns attribution into fiction.**

Operationally:

1. Enumerate the product's behaviors **from external evidence** (vendor documentation,
   MITRE ATT&CK mitigation data, CIS efficacy data, NIST CSF mappings, IRIS/VERIS
   breach data) before opening the assignment editor.
2. Map each behavior to a sub-function using the decision tree (§1).
3. Do not consult `v(S)` until the decomposition is complete (see §6 on
   blind-to-score discipline).
4. If a proposed sub-function cannot be grounded in an attested, distinct behavior
   of this product, remove it.

**Asset-vs-control anchoring rule.** When a product acts on infrastructure
or configuration, the anchoring question is:

> *Is the thing being changed the protected asset's own susceptibility to the
> threat (→ LEC), or another security control's operational health (→ VMC)?*

Hardening the asset → direct LEC. Sustaining another control → meta VMC.
Apply this per behavior, not per product (§4 below).

---

## 4. I1 per-behavior discriminator (the load-bearing boundary)

Cloud and configuration-management products are the hardest cases because a
"misconfiguration" is ambiguous — it could be an asset vulnerability or a drifted
control setting. **Always route per behavior.** Three worked boundary examples:

### Example 1: CSPM re-privatizes a storage bucket → **LEC Avoidance**

The storage bucket is a **data asset**. A public-access setting on the bucket
is the asset's own exposure to external threat agents. Correcting it removes
contact between threat agents and the asset.

Channel: `lec_prev_avoidance` (Avoidance → reduces TEF/contact frequency).
Rationale: the bucket is the protected asset, not a security control.

### Example 2: CSPM re-enables a disabled GuardDuty detector → **VMC Correction**

GuardDuty is a **security control** (a detection control). Its disabled state
is a degraded-control condition, not an asset vulnerability. Restoring it
is correcting a variance in another control's operational health.

Channel: `vmc_corr_implementation` (Correction → elapsed time to restore the
degraded control).
Rationale: GuardDuty is the control under care, not the protected asset.

### Example 3: Patching an OS CVE → **LEC Resistance**

The operating system is the **asset** (or a component hosting assets). The CVE
represents the OS's own susceptibility to exploit. Patching reduces the probability
that a threat-agent action succeeds against it.

Channel: `lec_prev_resistance` (Resistance → reduces Vulnerability / exploit
probability).
Rationale: the OS is the asset; the CVE is its susceptibility property.

Clarifier (#192): the patched state is Resistance; the scanning that finds the
CVE and the deployment process that fixes it are VMC Control monitoring and
Implementation (FAIR Institute crosswalk: DE.CM-8, CIS 7.5/7.6; CIS 7.3/7.4). A
control that does both carries both (the CIS 7.3/7.4 → Resistance extension
supersedes the FAIR Institute crosswalk's patch → VMC-Correction reading for
channel assignment, #437 T1).

### Boundary clarification: "config-as-control"

A network security group (NSG) rule or a firewall policy can be either:
- The **asset**'s access boundary (the rule *is* the protection the asset relies
  on, not a separate control) → treat the misconfiguration as `lec_prev_avoidance`
  or `lec_prev_resistance` depending on whether it removes contact or reduces
  exploitability after contact.
- A **control's** configuration setting that the CSPM product monitors for drift →
  `vmc_id_control_monitoring` / `vmc_corr_implementation`.

Route by what is being protected and what role the configuration plays in the
threat model — never default to VMC just because the word "configuration" appears.

---

## 5. Per-value citation standard

### 5.1 Three-value provenance (I2)

`ControlLibraryEntryAssignment` carries per-value provenance for each of the
three effectiveness fields:

| Field | Typical evidence basis | Common outcome |
|---|---|---|
| `capability_default` | Lab studies, MITRE ATT&CK coverage, vendor efficacy data | Often `expert-estimate` (data rare) |
| `coverage_default` | Deployment benchmarks, CIS deployment tier data | Often `expert-estimate` |
| `reliability_default` | Operational reliability data, usually thin. For a Loss Event Control row, a standalone figure per register C7 "Entry convention", so discount in-situ operational data; a VMC/DSC row is how consistently the activity itself is carried out, used as authored | Usually `expert-estimate` |

One provenance field per value: `{capability,coverage,reliability}_provenance`
∈ `{cited, expert-estimate}`. Provenance is **per-value** — a cited capability
does not cover an estimated reliability.

### 5.2 Primary-cited gate

A `cited` provenance value must trace to a primary source:

- **Paginated sources** (FAIR-CAM Standard, NIST SP, CIS, academic papers,
  MITRE ATT&CK): page number + figure/table number.
- **Non-paginated primary sources** (MITRE ATT&CK technique pages, VERIS schema,
  open datasets): commit hash or versioned URL + accessed date + permalink.

The **derivation** (how the value follows from the source) is documented in
`{field}_citations`, e.g.:

```
capability_citations: [
  "Mechanism (expert-estimate): CSPM re-privatizes cloud storage buckets exposed
   to external access. Asset = cloud data stores; susceptibility = network
   reachability / public exposure; threat = external enumeration actors.
   Channel grounding: MITRE ATT&CK T1530 (Data from Cloud Storage) + M1037
   (Filter Network Traffic), https://attack.mitre.org/techniques/T1530/
   (accessed 2026-06-30); CIS AWS Foundations Benchmark S3 Block Public Access.
   Magnitude 0.6 is a conservative expert estimate — MITRE publishes qualitative
   mitigation coverage, not numeric population-reduction percentages; no primary
   source maps avoidance coverage to a measured [0,1] value."
]
```

The citation must state the **mechanism** (what asset, what susceptibility,
what threat) — not just the regulatory or framework tag. A citation that reads
"CIS Safeguard 4.1 applies" is not sufficient.

### 5.3 Expert-estimate flag + 0.8 ceiling

Where no real evidence exists, flag `provenance = "expert-estimate"`. Never
manufacture a citation.

The **0.8 ceiling** applies to all expert-estimate values on **bounded units**:
- `capability` for PROBABILITY and PERCENT_REDUCTION sub-functions.
- `coverage` (always bounded [0,1]).
- `reliability` (always bounded [0,1]).

The ceiling is **unit-scoped**:

| UnitType | Ceiling applies? | Rationale |
|---|---|---|
| PROBABILITY | **Yes** — cap expert-estimate capability at 0.8 | Bounded [0,1]; inflated estimates manufacture score |
| PERCENT_REDUCTION | **Yes** — cap expert-estimate capability at 0.8 | Bounded [0,1]; same inflation risk |
| ELAPSED_TIME | **Must be cited** (see §5.3.1) | Smaller time = *more* effect (lower-tail risk); citation required |
| CURRENCY | **Must be cited** (see §5.3.1) | Larger value = more effect (upper-tail risk); citation required |

#### 5.3.1 NATURAL-UNIT capability (ELAPSED_TIME + CURRENCY) — citation required, no expert-estimate

Both natural-unit capabilities manufacture a large control score at their respective
extreme tails and cannot be bounded by a ceiling:

- **CURRENCY** (`lec_resp_loss_reduction`) — upper-tail risk: a larger dollar value
  directly increases `v(S)` as an unbounded subtractor. An uncited estimate can
  manufacture a large score with no constraint.
- **ELAPSED_TIME** (`lec_det_monitoring`, `lec_resp_event_termination`,
  `vmc_corr_implementation`) — lower-tail risk: a very small elapsed-time value
  drives `opeff = exp(−t/τ) → 1`, producing a near-maximum effectiveness score.
  Verified: `lec_resp_event_termination` cap=0.01 → $42.8k vs cap=30 → $26.8k.

Therefore:

> **Any natural-unit capability (ELAPSED_TIME or CURRENCY) MUST carry
> `provenance = "cited"`. An expert-estimate is not permitted for these fields.**

The citation must document the natural-unit efficacy basis and the derivation
from the source to the default value (e.g., a breach-cost reduction study for
CURRENCY; an empirical mean-time-to-contain study for ELAPSED_TIME, with the
derivation from the reported statistic to the capability value).

Note: `coverage` and `reliability` (both bounded [0,1]) still gate the effective
contribution — realized effect = `capability × coverage × reliability`. Even a
cited capability at the extreme tail is modulated by these multipliers. The
citation-required rule remains essential because an uncited capability is
unanchored regardless of coverage/reliability bounds.

### 5.4 Non-identifiability disclaimer (I3)

Both cited and expert-estimate defaults inherit the single-org non-identifiability
posture (`docs/reference/control-weight-identifiability.md`).

> A `cited` effectiveness value is cited to an *external/population* efficacy
> study (MITRE coverage, a CIS deployment study), not to this organization's
> realized risk reduction. Defaults are **point-anchored-with-rationale**, not
> validated measurements for any specific deployment.

The weight-robustness ensemble (#419) perturbs the FAIR-CAM `node_mapping`
weights, not these effectiveness inputs. Widening to effectiveness-input ranges
remains out of scope here — Slice 2 (#439) shipped the meta→reliability κ
coupling but did not take on this separate effectiveness-input-range question,
so it is unticketed, not "future #439 work."

---

## 6. I4 hardening — assign-to-score guards

The epic's "no more $0" framing creates optimization pressure toward grafting a
scoring sub-function onto a genuinely-meta product. Five guards + one symmetric
guard prevent that:

### 6.1 Blind-to-score decomposition

Authors propose the full behavior decomposition **before** inspecting `v(S)`.
Behaviors are enumerated from vendor documentation, MITRE ATT&CK mitigations,
NIST CSF mappings, and control-efficacy evidence — not reverse-engineered from
the score. An agent should decompose and propose assignments first; a separate
pass computes `v(S)` for the methodology reviewer to audit.

### 6.2 Mechanism-citation requirement

Every scoring-channel assignment (i.e., a sub-function in `scores_standalone`)
must carry a citation that states the **mechanism**:

> What asset? What susceptibility / contact vector? What threat class?

Example (CSPM `lec_prev_avoidance`):
```
"CSPM re-privatizes cloud storage buckets and object-level ACLs that are publicly
 accessible. The asset class is cloud data stores (S3/GCS/Azure Blob). The attack
 vector removed is unauthenticated object read/enumeration by external threat
 agents. Source: CIS Benchmark for AWS §2.1.5 (S3 Block Public Access) +
 MITRE ATT&CK Cloud Matrix T1530 (Data from Cloud Storage Object), accessed
 2026-06-30, permalink: https://attack.mitre.org/techniques/T1530/"
```

A citation that cites only a compliance tag (CIS Safeguard 4.1) or a framework
subcategory (PR.IP-1) without specifying the mechanism is **not sufficient** for
a scoring-channel assignment.

### 6.3 Non-scoring residual terminal bucket (blessed $0 outcome)

If, after completing the blind-to-score decomposition, an entry has:
- No `lec_prev_*` assignments (no direct asset hardening).
- No `lec_resp_loss_reduction` assignment.
- No fully-staffed detection+response pair (all 3 det members + ≥1 resp opeff member).

...then the entry is **genuinely meta**, whatever VMC or DSC members it carries
(`vmc_prev_*`, an Identification∧Correction pair at any staffing, DSC_PREVENTION
at any staffing): none of those has a FAIR-node target of its own. Slice 2
(#439) SHIPPED the κ reliability coupling (`KAPPA_META_RELIABILITY`,
`fair_cam/models/composition_topology.py`): the entry's meta members contribute
to `E_meta` — one `vmc_prev_*` member, one Identification member plus
Implementation, or one DSC member is enough (§2.4, §2.6, §2.7; register
C6/C7/C8) — except `vmc_corr_treatment_selection`, which is label-only and never moves `E_meta` (§2.9) — which uplifts the reliability of every LEC assignment present in the
run, including the entry's own, via `r_eff = r0 + (1-r0)·κ·E_meta`. It no longer
produces a standalone dollar value the way the pre-Slice-2 direct
vulnerability/magnitude multiplier did (the old "v(S) ≈ $1k" DSC_PREVENTION
figure no longer applies). This means the entry is NOT necessarily a permanent
$0: in a scenario alongside LEC controls with r0 < 1 headroom, its attributed
value (Shapley/LOO) is > $0. In isolation, or alongside only r0 = 1
(already-perfect) LEC controls, it correctly shows $0 — that is the engine's
real behavior, not a gap awaiting future coupling math. The authoritative
residual predicate is the engine-based `entry_scores` (Task 4), which composes
the entry alone at κ = 0 and so returns False for every meta-only set; this
prose list is illustrative. The correct outcome to record for a
standalone/isolated genuinely-meta entry is:

> "This product's value is genuinely meta. Its FAIR-CAM node targets were
> retired by Slice 2 (#439); it credits only through the κ reliability
> coupling onto the LEC assignments present in a run, so it shows $0 in
> isolation by design — not a scoring gap."

This is a first-class outcome — not a failure state. **Never graft a scoring
sub-function onto a genuinely-meta control to rescue it from $0.**

### 6.4 I5 invariant — no vmc_prev_*, vmc_id+corr or DSC `E_meta`-rescue

Every meta path — the Variance Prevention OR group, the Identification∧Correction
pair and DSC Prevention — contributes to `E_meta` and to nothing else (§2.4,
§2.7; register C7), so the pressure it invites is not a standalone v(S) but an
`E_meta` uplift of the LEC assignments present in a run (including the entry's
own). Each may only be assigned
where the product **genuinely** performs the behavior:

- `vmc_prev_*` (OR, PERCENT_REDUCTION): only where the product demonstrably
  reduces the *frequency* or *probability* of changes that degrade controls
  — not as an `E_meta` rescue for a monitoring-only meta control. A single
  member is enough to move `E_meta`, which is why the guard matters.
- `vmc_id + vmc_corr` pair: only where the product genuinely monitors AND
  remediates other controls' drift. Identification is OR over its present members;
  Correction is implementation-anchored (absent `vmc_corr_implementation` → 0, so
  the pair is 0; present → the Implementation member's effectiveness;
  `vmc_corr_treatment_selection` is label-only; register C8). A product that only
  monitors (no auto-remediation) gets `vmc_id_*` only, which contributes 0 to
  `E_vmc` unless an Implementation carrier is co-present in the run; a product that
  only selects treatments gets `vmc_corr_treatment_selection` only, which is
  classification, not score.
- **DSC_PREVENTION:** composed as `max` of present members (register C6), so
  one strong member sets `E_dsc`. Do not author a DSC member the product does
  not distinctly perform in order to lift `E_meta` — for example, a
  monitoring-only control given `dsc_prev_sa_data_controls` would acquire an
  `E_dsc` of its own from a behaviour it does not perform. The same
  faithfulness rule (§3) and blind-to-score discipline (§6.1) govern DSC
  assignments.

All must pass the faithfulness rule (§3) and the blind-to-score discipline (§6.1).

### 6.5 Score-delta-targeted review

Every entry that moves from $0 to > $0 after re-curation receives a
**methodology-reviewer audit** of the newly-added scoring assignment, regardless
of batch size. The reviewer confirms the behavior is attested, the channel is
correct per the decision tree (§1) and the I1 discriminator (§4), and the
citation states the mechanism (§6.2).

### 6.6 NEW-N1 symmetric guard — residual bucket gets the same audit depth

> **A residual label sets the expected *outcome* of the review, not the depth
> of the review itself.**

Entries routed to the non-scoring residual bucket (§6.3) receive the **same
blind-to-score completeness audit** as under-authored entries. The reviewer
still enumerates all attested behaviors from external evidence and maps each
to a sub-function. Only after the full decomposition is the "all meta" finding
confirmed.

Motivating case: **deception technology** (honeypots, decoys) looks detection-only
today. A thorough behavioral analysis may reveal that well-configured deception
also performs genuine avoidance (contact with real assets is diverted to decoys,
reducing real-asset contact frequency → `lec_prev_avoidance`) and deterrence
(awareness of deception infrastructure deters opportunistic threat agents →
`lec_prev_deterrence`). A shallow "all detection, route to residual" label
without the completeness audit would miss these.

**The residual report is authoritative only post-full-rollout** — it can only be
trusted once every entry has completed the blind-to-score audit, including
residual-labeled ones.

---

## 7. Worked example: Cloud Security Posture Management (CSPM)

**Entry:** `cloud-security-posture-management`
**Current assignments:** `vmc_id_control_monitoring` only → `v(S) = $0`
**Audit finding:** the control-monitoring assignment is correct but incomplete;
CSPM's primary value (direct asset hardening) is not assigned.

### 7.1 Behavior decomposition (blind-to-score)

Enumerated from CSPM vendor documentation, CIS Benchmark AWS/Azure/GCP
sections, MITRE ATT&CK Cloud Matrix, and NIST SP 800-53 CA/CM control families:

1. **Detects and auto-remediates publicly-accessible cloud storage** (S3 Block
   Public Access, Azure Storage Public Access, GCS bucket IAM) — removes
   unauthenticated contact between external threat agents and cloud data stores.
   → Behavior: asset hardening (removes contact). Channel: **LEC Avoidance**.

2. **Enforces encryption, least-privilege IAM, and security-group hardening** —
   reduces the probability that a threat agent who reaches the asset can exploit
   it (CVE exploitation, credential abuse).
   → Behavior: asset hardening (reduces exploitability). Channel: **LEC Resistance**.

3. **Continuously monitors configuration drift of security controls** (e.g., S3
   bucket policies, GuardDuty enablement state, logging configurations) — identifies
   variance in another control's operational health.
   → Behavior: monitors other controls' health. Channel: **VMC Identification**.

4. **Triggers auto-remediation workflows for security control drift** (re-enables
   a disabled detector, restores a control policy to baseline).
   → Behavior: corrects drifted controls. Channel: **VMC Correction**.

5. **Provides a continuous posture report feeding analyst decisions** (compliance
   dashboard, risk prioritization feeds, executive posture score).
   → Behavior: improves decision quality. Channel: **DSC** (`dsc_prev_sa_analysis`;
   not label-only — as CSPM's only DSC member it sets `E_dsc` at its own opeff,
   §2.7, so it is part of CSPM's `E_meta` in a run; it is not a standalone scorer).

### 7.2 Channel mapping

| Behavior | Sub-function | Group | Scores standalone |
|---|---|---|---|
| Removes public asset exposure (avoidance-dominant) | `lec_prev_avoidance` | lec_prevention_threat_event (OR, direct) | **Yes** |
| Enforces encryption / hardening / patching | `lec_prev_resistance` | lec_prevention_resistance (OR, direct) | **Yes** |
| Monitors other controls' configuration drift | `vmc_id_control_monitoring` | vmc_identification (OR, meta) | No (κ path only) |
| Auto-remediates detected control drift | `vmc_corr_implementation` | vmc_correction (AND label, implementation-anchored, meta) | No (κ path only) |
| Posture reporting → analyst situational awareness | `dsc_prev_sa_analysis` | dsc_prevention (max of present members, meta; not label-only) | No (κ path only) |

### 7.3 Why avoidance is dominant

Most CSPM findings are **exposure / reachability issues** — public cloud buckets,
open security groups, exposed RDP/SSH, unrestrained egress — not exploitability
issues. Avoidance (removing contact) is the primary CSPM value; resistance (reducing
exploit probability after contact) is secondary. The avoidance assignment therefore
carries the higher capability value.

### 7.4 Why CSPM's VMC and DSC members do not score standalone

CSPM's meta set is **1 Identification + Implementation + 1 DSC member**. None of
it scores standalone: the meta groups have no FAIR-node target (Slice 2 #439) and
`entry_scores` composes the entry alone at κ = 0 (§2.9). **CSPM scores standalone
via `lec_prev_avoidance` and `lec_prev_resistance` only.** The reason is the
retired targets and κ = 0, not a partial-pair collapse: in a run the same meta
set composes to `E_meta = OR(0.512 × 0.32, 0.512) = 0.59195` at the 0.8 defaults
(engine-reproduced; §2.6, §2.7), which uplifts the reliability of every LEC
assignment present — CSPM's own avoidance and resistance included — via
`r_eff = r0 + (1−r0)·κ·E_meta`. The pair alone composes to 0.16384, not 0
(§2.6), so the DSC member is not label-only and the old "1+1 = $0" reading is
retired.

The 0.59195 figure above is at the illustrative 0.8-flat capability/coverage/
reliability used throughout §2.6/§2.7, not CSPM's own authored values. With
CSPM's own seeded assignments (`vmc_id_control_monitoring` 0.7/0.8/0.8;
`vmc_corr_implementation` null-capability/0.7/0.6, so its opeff takes the
ELAPSED_TIME 0.5 default per register C3; `dsc_prev_sa_analysis` 0.7/0.7/0.7),
the same meta set composes to `E_meta = OR(0.448 × 0.21, 0.343) = 0.40481`
(engine-reproduced from the seeded `cloud-security-posture-management` entry
via `compose_groups` at κ = 0.5; `meta_strength` = 0.40481056). A curator
checking this section against a live run of the seeded entry sees 0.405, not
0.592 — the two figures answer different questions (the illustrative default
grid vs. this entry's own authored numbers) and neither supersedes the other.

### 7.5 I1 discriminator application

- Re-privatizing a data bucket: the bucket is the **asset** → LEC Avoidance (not VMC).
- Re-enabling GuardDuty: GuardDuty is a **control** → VMC Correction (not LEC).
- Enforcing S3 server-side encryption: the data in the bucket is the **asset** → LEC
  Resistance (reduces exploitability of stored data if an attacker reaches the bucket).

CSPM spans both LEC and VMC precisely because it acts on both assets and other
controls. The I1 discriminator resolves each behavior individually.

### 7.6 Post-curation score

With `lec_prev_avoidance` and `lec_prev_resistance` added, the entry score becomes
`v(S) > $0`. This is a genuine correction — not a grafted score — because both
behaviors are directly attested in CSPM vendor documentation and CIS benchmark
remediation guidance.

---

## 8. Cross-references

| Section | Referenced in |
|---|---|
| §1 (channel decision tree) | Task 2 (schema), Task 4 (triage), Task 5 (pilot curation) |
| §2 (sub-function catalog) | Task 4 (`scores_standalone` predicate + `entry_scores`) |
| §3 (faithfulness rule) | All curation tasks; methodology reviewer gate |
| §4 (I1 discriminator) | Task 5 (pilot: CSPM, config-management entries), Task 7 (residual report) |
| §5 (citation standard) | Task 3 (seed-schema bump + validator), Task 5 (pilot curation), Task 6 (pinning tests) |
| §6 (I4 hardening) | Task 5 (pilot), Task 7 (residual report generator) |
| §7 (CSPM worked example) | Task 5 pilot batch (CSPM is entry 1 of the pilot) |
