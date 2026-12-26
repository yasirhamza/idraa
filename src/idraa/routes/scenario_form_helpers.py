"""Form-parse + form-render helpers for :mod:`idraa.routes.scenarios`.

Extracted out of ``routes/scenarios.py`` in E7 to make headroom for the
two refresh-calibration handlers without busting the project-wide
700-line ceiling. These helpers have no dependency on the router itself
— they're pure (input-bound) coercion + (template-bound) rendering, so
moving them out is a no-op for behaviour.

Public surface:

- :data:`REVENUE_TIER_CHOICES` / :data:`INDUSTRY_CHOICES` — option lists
  for the create / edit form selects. Sourced from fair_cam keys (P5
  paranoid-review fix) so they can never drift from
  :class:`idraa.schemas.scenario.ScenarioForm`'s validators.
- :func:`flatten_validation_errors` — Pydantic error message extraction
  (mirror of the matching helper in :mod:`idraa.routes.overlays`).
- :func:`pert_dist_from_raw` / :func:`pert_dist_to_form` — round-trip
  PERT distribution between flat ``{prefix}_low/_mode/_high`` form
  fields and the JSON column shape.
- :func:`parse_expected_row_version` — collapses the int-cast for the
  hidden optimistic-lock form field to a single typed helper.
- :func:`parse_scenario_form` / :func:`form_from_scenario` /
  :func:`form_defaults` — the create / edit / defaults round-trippers.
- :func:`render_scenario_form` — error-branch template render.
- :func:`load_inherited_controls` — the org-wide controls the form lists as inherited.
- :func:`load_overlay_options` — DB-backed overlay-tag options for the
  form select.

PR pi F12 cleanup:
- ``mc_iterations`` and ``iris_calibration_year`` no longer flow through
  the scenario form. Mitigating-controls join still rides along.
- ``parse_scenario_form`` reads ``mitigating_control_ids`` (multi-value
  UUID list) and attaches them as ``form._mitigating_control_ids``.
- ``form_from_scenario`` / ``form_defaults`` drop the deceased fields;
  edit and create forms render without IRIS year / mc_iterations / overlay
  fieldsets.
- ``render_scenario_form`` accepts ``available_controls`` for the
  mitigating-controls multi-select fieldset.
"""

from __future__ import annotations

import math
import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from fair_cam.data.iris_2025 import (
    ANNUAL_INCIDENT_PROBABILITY_BY_REVENUE_TIER_2024 as _IRIS_TIERS_2025,
)
from fair_cam.quantile_pooling import lognormal_from_quantiles, lognormal_quantiles
from fastapi import Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError as PydanticValidationError
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from idraa.app import templates
from idraa.models.attack import DOMAIN_LABELS as _DOMAIN_LABELS  # #482 single-source
from idraa.models.attack import DOMAIN_ORDER as _DOMAIN_ORDER
from idraa.models.attack import AttackTactic, AttackTechnique
from idraa.models.control import Control
from idraa.models.enums import AssetClass, ScenarioEffect
from idraa.models.organization import Organization
from idraa.models.overlay import OverlayDefinition
from idraa.models.scenario import Scenario
from idraa.models.user import User
from idraa.repositories.control_repo import ControlRepo
from idraa.schemas.scenario import ScenarioForm
from idraa.services.calibration import (
    CalibrationContext,
    calibration_context_from_org,
    org_industry_slug,
    revenue_tier_from_annual_revenue,
)
from idraa.services.industry_mapping import V3_TO_FAIR_CAM_INDUSTRY
from idraa.utils.money import sanitize_money_str

__all__ = [
    "ASSET_CLASS_CHOICES",
    "ASSET_CLASS_LABELS",
    "ATTACK_VECTOR_CHOICES",
    "EFFECT_CHOICES",
    "EFFECT_LABELS",
    "INDUSTRY_CHOICES",
    "MAX_ATTACK_MAPPINGS",
    "REVENUE_TIER_CHOICES",
    "THREAT_CATEGORY_CHOICES",
    "AttackFormContext",
    "asset_class_choices",
    "dist_from_raw",
    "dist_to_form",
    "extract_attack_mapping_ids",
    "flatten_validation_errors",
    "form_defaults",
    "form_from_scenario",
    "load_attack_form_context",
    "load_inherited_controls",
    "load_overlay_options",
    "org_industry_slug",
    "parse_expected_row_version",
    "parse_scenario_form",
    "pert_dist_from_raw",
    "pert_dist_to_form",
    "render_scenario_form",
    "revenue_tier_from_annual_revenue",
]

MAX_ATTACK_MAPPINGS = 200  # Sec-I2: bound submitted rows (catalog is ~280)

#  {1,6} is a designed rejection bound (MAX_ATTACK_MAPPINGS is 200, well
# under 6 digits), not an interpreter-limit inheritance from unbounded \d+.
_MAPPING_KEY_RE = re.compile(r"^attack_mappings\[(\d{1,6})\]\[technique_id\]$")


def extract_attack_mapping_ids(raw: dict[str, Any]) -> list[uuid.UUID]:
    """Pop attack_mappings[N][technique_id] keys; return deduped ids in row order.

    Runs BEFORE parse_scenario_form (ScenarioForm is extra="forbid" — leaving
    the keys in would 422 every submit; mirrors the entry_currency pre-pop at
    routes/scenarios.py:299). Raises ValueError (→ the route's existing 422
    path) on a non-UUID value or on more than MAX_ATTACK_MAPPINGS rows —
    urlencoded POSTs have no field-count guard, and an unbounded id list would
    blow the SQL variable limit downstream (Sec-I2).
    """
    indexed: list[tuple[int, str]] = []
    for key in list(raw):
        m = _MAPPING_KEY_RE.match(key)
        if m is None:
            continue
        value = raw.pop(key)
        if isinstance(value, str) and value.strip():
            indexed.append((int(m.group(1)), value.strip()))
    if len(indexed) > MAX_ATTACK_MAPPINGS:
        raise ValueError(f"too many technique mappings ({len(indexed)} > {MAX_ATTACK_MAPPINGS})")
    ids: list[uuid.UUID] = []
    seen: set[uuid.UUID] = set()
    for _, value in sorted(indexed, key=lambda pair: pair[0]):
        tid = uuid.UUID(value)  # ValueError propagates → route's 422 handler
        if tid not in seen:
            seen.add(tid)
            ids.append(tid)
    return ids


@dataclass(frozen=True)
class AttackFormContext:
    """Render context for the scenario form's ATT&CK mapping rows."""

    groups_json: list[dict[str, Any]]  # rendered ONCE per page (data island)
    options: list[dict[str, Any]]  # flat deduped {"value","label"} per-row <select>
    rows: list[dict[str, Any]]  # {"index": int, "technique_uuid": str, "source": str}


async def load_attack_form_context(
    db: AsyncSession,
    *,
    scenario: Scenario | None = None,
    submitted_ids: list[uuid.UUID] | None = None,
) -> AttackFormContext:
    """Build combobox groups (domain → tactic, kill-chain order) + initial rows.

    ``submitted_ids`` wins over ``scenario`` — it re-renders the operator's
    in-flight selection on a 422 (mirrors form_raw precedence elsewhere).
    Deprecated techniques are excluded from the picker EXCEPT survivors: ids
    the scenario (or the in-flight submission) already maps render as flagged
    options so resubmits preserve them (Arch-I2).
    """
    rows: list[dict[str, Any]] = []
    if submitted_ids is not None:
        rows = [
            {"index": i, "technique_uuid": str(tid), "source": "user"}
            for i, tid in enumerate(submitted_ids)
        ]
    elif scenario is not None:
        rows = [
            {"index": i, "technique_uuid": str(m.technique_id), "source": m.source}
            for i, m in enumerate(scenario.attack_mappings)
        ]
    survivor_ids = {uuid.UUID(r["technique_uuid"]) for r in rows}

    tactics = (
        (
            await db.execute(
                select(AttackTactic).order_by(AttackTactic.domain, AttackTactic.display_order)
            )
        )
        .scalars()
        .all()
    )
    tech_filter: ColumnElement[bool] = AttackTechnique.deprecated.is_(False)
    if survivor_ids:
        tech_filter = or_(tech_filter, AttackTechnique.id.in_(survivor_ids))
    techniques = (
        (
            await db.execute(
                select(AttackTechnique).where(tech_filter).order_by(AttackTechnique.technique_id)
            )
        )
        .scalars()
        .all()
    )

    def _label(t: AttackTechnique) -> str:
        suffix = " (deprecated)" if t.deprecated else ""
        return f"{t.technique_id} — {t.name}{suffix}"

    by_domain_tactic: dict[tuple[str, str], list[AttackTechnique]] = {}
    for tech in techniques:
        for shortname in tech.tactics:
            by_domain_tactic.setdefault((tech.domain, shortname), []).append(tech)

    groups: list[dict[str, Any]] = []
    # Enterprise first, then group by domain, then kill-chain order within
    # domain — a future third domain (ATLAS) groups together instead of
    # interleaving by display_order across domains.
    ordered = sorted(
        tactics, key=lambda t: (_DOMAIN_ORDER.get(t.domain, 99), t.domain, t.display_order)
    )
    for tactic in ordered:
        group_options = [
            {
                "value": str(t.id),
                "label": _label(t),
                # Arch-I5: 80-char budget — the grouped blob is a per-page
                # data island, but it still ships once per page load.
                "description": (t.description or "")[:80],
            }
            for t in by_domain_tactic.get((tactic.domain, tactic.shortname), [])
        ]
        if group_options:
            groups.append(
                {
                    "domain": f"{tactic.domain}:{tactic.shortname}",
                    "label": f"{_DOMAIN_LABELS[tactic.domain]} — {tactic.name}",
                    "options": group_options,
                }
            )

    # Flat deduped option list for each row's hidden <select> (one option per
    # technique — NOT the per-tactic-duplicated grouped view).
    options = [{"value": str(t.id), "label": _label(t)} for t in techniques]

    return AttackFormContext(groups_json=groups, options=options, rows=rows)


# Sourced from fair_cam so this stays in lockstep with the IRIS
# calibration dict the schema validates against (P5 paranoid-review fix).
# The Pydantic schema E3 already validates against the same dict's keys,
# so a tier the form lets through is guaranteed to pass schema validation.
REVENUE_TIER_CHOICES: list[str] = list(_IRIS_TIERS_2025.keys())

# Calibratable industry subset — every key in V3_TO_FAIR_CAM_INDUSTRY has
# a fair_cam mapping, so the simulation runtime can compose against it.
# Sorted for stable form rendering.
INDUSTRY_CHOICES: list[str] = sorted(V3_TO_FAIR_CAM_INDUSTRY.keys())

# Human-readable labels for each AssetClass enum member.  Single source of
# truth — wizard, simple-form, and library-filter sidebar all derive from
# asset_class_choices() so they can never drift from the enum again.
# (Regression: enum gained CASH_OR_EQUIVALENT + 3 BUSINESS_PROCESS_* members
# on 2026-05-25 but hardcoded dropdowns were never updated, hiding those 4
# classes from authoring.)
ASSET_CLASS_LABELS: dict[AssetClass, str] = {
    AssetClass.DATA: "Data",
    AssetClass.SYSTEMS: "Systems",
    AssetClass.PEOPLE: "People",
    AssetClass.FACILITIES: "Facilities",
    AssetClass.OT_SYSTEMS: "OT systems",
    AssetClass.SAFETY_SYSTEMS: "Safety systems",
    AssetClass.CASH_OR_EQUIVALENT: "Cash or cash equivalent",
    AssetClass.BUSINESS_PROCESS_REVENUE: "Business process — revenue",
    AssetClass.BUSINESS_PROCESS_THIRD_PARTY_REVENUE: "Business process — third-party revenue",
    AssetClass.BUSINESS_PROCESS_COST: "Business process — cost",
    AssetClass.OTHER: "Other",
}


def asset_class_choices() -> list[tuple[str, str]]:
    """Return ``(value, label)`` pairs for all AssetClass members, in enum order.

    Callers that need a leading blank option (wizard, simple form) prepend
    ``[("", "— select —")]`` themselves; the filter sidebar does not.
    """
    return [(m.value, ASSET_CLASS_LABELS[m]) for m in AssetClass]


# Curated labels for the simple-form's enum dropdowns. Match the wizard's
# step_2_basic.html hardcoded labels so OT_* casing stays consistent across
# the two scenario-creation paths. (Dedupe follow-up: have the wizard
# template import these as well.)
THREAT_CATEGORY_CHOICES: list[tuple[str, str]] = [
    ("ransomware", "Ransomware"),
    ("malware", "Malware"),
    ("data_disclosure", "Data disclosure"),
    ("data_tampering", "Data tampering"),
    ("denial_of_service", "Denial of service"),
    ("social_engineering", "Social engineering"),
    ("physical_tampering", "Physical tampering"),
    ("supply_chain", "Supply chain"),
    ("insider_misuse", "Insider misuse"),
    ("ot_safety_tampering", "OT safety tampering"),
    ("ot_availability", "OT availability"),
    ("ot_integrity", "OT integrity (manipulation of view)"),
    ("miscellaneous", "Miscellaneous"),
]
ASSET_CLASS_CHOICES: list[tuple[str, str]] = asset_class_choices()
# Attack vectors — curated dropdown values. No AttackVector enum exists
# (column is free-text varchar(128)), so this list constrains UX without
# requiring a schema migration. Future entries can be added without
# breaking historical scenarios that stored other strings.
ATTACK_VECTOR_CHOICES: list[tuple[str, str]] = [
    ("email_phishing", "Email phishing"),
    ("drive_by_download", "Drive-by download"),
    ("supply_chain_compromise", "Supply-chain compromise"),
    ("exposed_service", "Exposed internet-facing service"),
    ("credential_compromise", "Credential compromise"),
    ("vulnerable_software", "Vulnerable software (unpatched CVE)"),
    ("removable_media", "Removable media"),
    ("physical_access", "Physical access"),
    ("insider_action", "Insider action"),
    ("cloud_misconfiguration", "Cloud misconfiguration"),
    ("third_party_access", "Third-party / vendor access"),
    ("other", "Other"),
]

# Human-readable labels for each ScenarioEffect (CIA triad). Single source of
# truth — form select and any future filter sidebars derive from EFFECT_CHOICES.
EFFECT_LABELS: dict[ScenarioEffect, str] = {
    ScenarioEffect.CONFIDENTIALITY: "Confidentiality",
    ScenarioEffect.INTEGRITY: "Integrity",
    ScenarioEffect.AVAILABILITY: "Availability",
}
EFFECT_CHOICES: list[tuple[str, str]] = [(m.value, EFFECT_LABELS[m]) for m in ScenarioEffect]


def flatten_validation_errors(exc: PydanticValidationError) -> list[str]:
    """Render ``err["msg"]`` only — never the raw Pydantic dict-repr.

    Mirrors :func:`idraa.routes.overlays._flatten_validation_errors`.
    """
    out: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err.get("loc", ())) or "form"
        out.append(f"{loc}: {err['msg']}")
    return out


_MONEY_PREFIXES = frozenset({"pl", "sl"})


def _dist_float(raw_value: object, prefix: str) -> float:
    """Coerce a distribution form value; benign money-sanitize LOSS prefixes only.

    Round-2 review: applying the money sanitize to TEF/vuln laundered a
    European "0,5" TEF into 5.0 — a 10x frequency error on an UNBOUNDED FAIR
    node (vuln is caught by the probability bound; TEF is not). Rates keep
    strict float coercion: "0,5" 422s exactly as on main.
    """
    s = str(raw_value)
    if prefix in _MONEY_PREFIXES:
        s = sanitize_money_str(s)
    return float(s)


def pert_dist_from_raw(raw: dict[str, Any], prefix: str) -> dict[str, Any]:
    """Build a PERT distribution dict from ``{prefix}_low/_mode/_high`` form keys.

    Bare ``KeyError`` / ``ValueError`` here propagate to the caller so
    :func:`parse_scenario_form` can render the form with a 422.
    """
    return {
        "distribution": "PERT",
        "low": _dist_float(raw[f"{prefix}_low"], prefix),
        "mode": _dist_float(raw[f"{prefix}_mode"], prefix),
        "high": _dist_float(raw[f"{prefix}_high"], prefix),
    }


def dist_from_raw(
    raw: dict[str, Any], prefix: str, *, capacity_max: float | None = None
) -> dict[str, Any]:
    """Build a distribution dict for a LOSS node (pl / sl) from form fields.

    Epic B (#326). Reads ``{prefix}_dist`` (default "pert"). For "lognormal",
    reads ``{prefix}_low``/``{prefix}_high`` as the p5/p95 pair and stores the
    native log-space ``{mean, sigma}`` via the closed form
    :func:`fair_cam.quantile_pooling.lognormal_from_quantiles`. For "pert"
    (or any unrecognised value), falls through to the existing PERT path.

    Vulnerability (a probability ∈ [0, 1]) and threat event frequency (D12:
    lognormal is strictly a loss distribution) are therefore NOT routed through
    this helper — the caller keeps them on :func:`pert_dist_from_raw` so no
    ``vuln_dist`` / ``tef_dist`` field is ever honoured.

    ``lognormal_from_quantiles`` raises :class:`ValueError` for low<=0 / high<=0
    / high<low; that propagates so the route's existing
    ``except (..., ValueError)`` re-renders the form with a 422 — same contract
    as the bare ``KeyError`` / ``ValueError`` from :func:`pert_dist_from_raw`.

    PR2 D17 (Task 4c): ``capacity_max`` (the caller's ``capacity_k *
    annual_revenue`` for the TARGET org, or ``None`` when revenue is unset —
    D14) is only ever threaded through the ``prefix == "pl"`` call site —
    this is a loss field (D19 floor governs lognormal LOSS shapes only; TEF
    never reaches this helper at all). Secondary loss is built
    INLINE in :func:`parse_scenario_form`, not through this helper — its
    ``sl_max`` is resolved at that call site via the same
    :func:`_resolve_capacity_max` helper.
    """
    kind = (raw.get(f"{prefix}_dist") or "pert").strip().lower()
    if kind == "lognormal":
        low = _dist_float(raw[f"{prefix}_low"], prefix)
        high = _dist_float(raw[f"{prefix}_high"], prefix)
        dist: dict[str, Any] = {"distribution": "lognormal", **lognormal_from_quantiles(low, high)}
        if prefix == "pl":
            resolved_max = _resolve_capacity_max(raw, prefix, capacity_max)
            if resolved_max is not None:
                dist["max"] = resolved_max
        return dist
    return pert_dist_from_raw(raw, prefix)


def _assert_probability_bounds(dist: dict[str, Any], field_name: str) -> None:
    """Issue #156: enforce [0, 1] on PERT triples that represent a probability.

    Vulnerability is the probability that a threat event becomes a loss
    event (FAIR Standard). All three points of its PERT triple must lie
    in ``[0.0, 1.0]``. Values outside this range have no probabilistic
    interpretation and would propagate into Monte Carlo sampling, yielding
    inflated ALE that no one can defend.

    Raises :class:`ScenarioFormValidationError` (a ``ValueError`` subclass)
    so the route's existing ``except (..., ValueError)`` catch re-renders
    the form with a 422.

    Other PERT distributions on a scenario form (TEF, primary loss, secondary
    loss) are NOT bounded above — TEF is a frequency and losses are dollar
    magnitudes. Caller is responsible for invoking this helper ONLY on fields
    that are probabilities.
    """
    for point_name in ("low", "mode", "high"):
        v = dist[point_name]
        if v < 0.0 or v > 1.0:
            raise ScenarioFormValidationError(
                f"{field_name}_{point_name}: probability must lie in [0.0, 1.0] "
                f"(got {v}). Vulnerability is the probability that a threat "
                f"event becomes a loss event (FAIR Standard); values outside "
                f"this range have no probabilistic interpretation."
            )


def pert_dist_to_form(dist: dict[str, Any], prefix: str) -> dict[str, str]:
    """Flatten a PERT distribution JSON back into form-string fields.

    Handles missing keys gracefully (returns empty string) so the partial
    is safe to call on a freshly created Scenario whose distributions might
    not have been validated yet.
    """
    return {
        f"{prefix}_low": str(dist.get("low", "")),
        f"{prefix}_mode": str(dist.get("mode", "")),
        f"{prefix}_high": str(dist.get("high", "")),
    }


def dist_to_form(dist: dict[str, Any] | None, prefix: str) -> dict[str, str]:
    """Round-trip a stored distribution back into flat form-string fields.

    Epic B (#326). Emits ``{prefix}_dist`` plus the fields the template needs:

    - lognormal: re-derive the p5/p95 quantiles from native ``{mean, sigma}``
      (so the operator edits the same real-space low/high they entered) and
      blank out ``{prefix}_mode`` (no mode in lognormal mode).
    - lognormal_mixture (#27): flatten to the TRUE mixture's p5/p95 (fair_cam
      bisection on an untruncated rebuild — the exact convention of
      ``scenario_export._dist_cells``) under the ``"lognormal"`` selector, and
      additionally emit ``{prefix}_from_mixture`` = component count. The form
      has no mixture editor, so saving REPLACES the pooled multi-expert
      mixture with a single lognormal anchored at the shown p5/p95 — that is
      lossy by design, and the ``_from_mixture`` flag drives a visible
      template warning so the replacement is informed, never silent (the
      silent-degradation class #27 exists to kill). On a 422 re-render the
      flag is absent (raw POST fields don't carry it) — correct, because by
      then the submitted values ARE plain-lognormal inputs.
    - PERT (or ``None`` / missing): delegate to :func:`pert_dist_to_form` and
      stamp ``{prefix}_dist = "pert"`` so the select renders the PERT option.

    Used for tef / pl / sl in :func:`form_from_scenario` (the tef selector is
    gone from the form, #318, so ``tef_dist`` is emitted but never rendered or
    read back). Vulnerability keeps
    :func:`pert_dist_to_form` directly (no selector; mixtures are barred from
    vulnerability at both the wizard and import gates).

    PR2 D17 (Task 4c) — silent-strip guard: every branch also emits
    ``{prefix}_max`` (the stored cap as a string, or ``""`` when absent /
    not applicable). Without this, an edit that rebuilds the loss dict from
    scratch via :func:`parse_scenario_form` would submit a BLANK max field
    for an already-capped scenario, minting a fresh cap from CURRENT
    revenue and silently discarding the analyst's originally authored
    value. Emitting it unconditionally (even for tef / PERT, where it is
    never read back — :func:`dist_from_raw` only resolves it for
    ``prefix == "pl"``, and vulnerability never calls this function at all)
    keeps the round-trip contract uniform across every call site.
    """
    kind = str((dist or {}).get("distribution", "")).lower()
    if dist and kind == "lognormal":
        lo, hi = lognormal_quantiles(dist["mean"], dist["sigma"], (0.05, 0.95))
        existing_max = dist.get("max")
        return {
            f"{prefix}_dist": "lognormal",
            f"{prefix}_low": str(lo),
            f"{prefix}_mode": "",
            f"{prefix}_high": str(hi),
            f"{prefix}_max": "" if existing_max is None else str(existing_max),
        }
    if dist and kind == "lognormal_mixture":
        from fair_cam.quantile_pooling import (
            LogNormalTruncFit,
            LognormMixture,
            mixture_quantile_lognorm,
        )

        components = dist["components"]
        mixture = LognormMixture(
            components=tuple(
                LogNormalTruncFit(
                    meanlog=c["mean"],
                    sdlog=c["sigma"],
                    min_support=0.0,
                    max_support=math.inf,
                )
                for c in components
            ),
            weights=tuple(c["weight"] for c in components),
        )
        lo = mixture_quantile_lognorm(mixture, 0.05)
        hi = mixture_quantile_lognorm(mixture, 0.95)
        # PR2 D17: a mixture may carry ONE shared top-level "max" (wizard
        # finalize / migration mint it there — see wizard_finalize.py). Surface
        # it so editing a capped mixture-originated scenario doesn't silently
        # drop the cap (same silent-strip hazard as the plain-lognormal branch).
        existing_max = dist.get("max")
        return {
            f"{prefix}_dist": "lognormal",
            f"{prefix}_low": str(lo),
            f"{prefix}_mode": "",
            f"{prefix}_high": str(hi),
            f"{prefix}_from_mixture": str(len(components)),
            f"{prefix}_max": "" if existing_max is None else str(existing_max),
        }
    out = pert_dist_to_form(dist or {}, prefix)
    out[f"{prefix}_dist"] = "pert"
    out[f"{prefix}_max"] = ""  # D17: no cap under PERT (lognormal-only, D12/D19)
    return out


def parse_expected_row_version(raw: object) -> int | None:
    """Parse the hidden ``expected_row_version`` form field to int.

    Returns ``None`` on missing / non-int input — caller decides whether
    to render a 422 form or raise a 422 ``HTTPException`` (mirrors the
    existing per-route patterns; the helper just collapses the int-cast).
    """
    if raw is None:
        return None
    if isinstance(raw, int):
        return raw
    if not isinstance(raw, str):
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


class ScenarioFormValidationError(ValueError):
    """Raised by parse_scenario_form on out-of-range / malformed field values.

    Inherits from ValueError so the existing ``except (PydanticValidationError,
    KeyError, ValueError)`` catch in the route handlers picks it up without
    change.
    """


def _resolve_capacity_max(
    raw: dict[str, Any], prefix: str, capacity_max: float | None
) -> float | None:
    """PR2 D13/D17 (Task 4c): resolve ``{prefix}_max`` for a lognormal loss field.

    Blank ``{prefix}_max`` -> the caller's minted ``capacity_max``
    (``capacity_k * annual_revenue`` for the TARGET org, resolved by the
    caller via ``loss_capacity.capacity_max_for_org`` — never recomputed
    here). ``capacity_max`` is ``None`` when the org's revenue is unset or
    non-positive (D14: never invent a number) — a blank field then stays
    uncapped (no ``"max"`` key emitted; the caller checks for ``None``).

    Typed ``{prefix}_max`` -> parsed and bound ABOVE by ``capacity_max``
    when known: D13 ("a single loss component is not modeled to exceed one
    year of the owning org's revenue") means an explicit override may
    TIGHTEN the cap below capacity but may not LOOSEN it above — otherwise
    a finite-but-huge cap (e.g. ``1e30``) would pass the D19 floor check yet
    never bind in practice, defeating the guarantee while displaying as
    "bounded". When revenue is unknown, a typed value has no ceiling to
    check against — the expert form is deliberately the D18 escape hatch
    for a revenue-less org (see ``capacity_bound_copy.D18_REVENUE_MESSAGE``)
    — so it is accepted as typed.

    Raises :class:`ScenarioFormValidationError` (a ``ValueError`` subclass,
    so the route's existing ``except (..., ValueError)`` re-renders 422, not
    a 500) on a non-numeric / non-finite / non-positive typed value, or one
    that exceeds a known capacity. Error messages use the
    ``"{field}: {message}"`` shape the template's error-summary parser keys
    on (mirrors :func:`_assert_probability_bounds`).
    """
    raw_val = str(raw.get(f"{prefix}_max") or "").strip()
    if not raw_val:
        return capacity_max
    try:
        # Money field: benign-sanitize the comma-grouped entry (review B4).
        typed = float(sanitize_money_str(raw_val))
    except ValueError as exc:
        raise ScenarioFormValidationError(f"{prefix}_max: not a number (got {raw_val!r})") from exc
    if not math.isfinite(typed) or typed <= 0:
        raise ScenarioFormValidationError(
            f"{prefix}_max: must be a finite positive number (got {raw_val!r})"
        )
    if capacity_max is not None and typed > capacity_max:
        raise ScenarioFormValidationError(
            f"{prefix}_max: {typed!r} exceeds your organization's capacity "
            f"({capacity_max!r}, USD); an explicit cap may tighten the loss "
            "ceiling below capacity but may not loosen it above (D13)"
        )
    return typed


def parse_scenario_form(raw: dict[str, Any], *, capacity_max: float | None = None) -> ScenarioForm:
    """Coerce raw form-data into a :class:`ScenarioForm` DTO.

    Numeric fields are pulled out and run through ``float()`` explicitly
    so the operator-facing error message is a sensible "not a number"
    rather than a Pydantic coercion path (B7 fold-in mirrors
    :mod:`idraa.routes.overlays`).

    Secondary loss is optional — if any of ``sl_low/mode/high`` is
    missing or empty, the entire ``secondary_loss`` distribution is
    set to None (matches the model's nullable column).

    ``mitigating_control_ids`` is a list of UUID strings extracted by
    the route via ``FormData.getlist``; each entry is coerced to
    ``uuid.UUID``. Invalid UUIDs raise :class:`ScenarioFormValidationError`.

    KeyError / ValueError / ValidationError bubble to the caller
    which 422-re-renders the form.

    PR pi: ``iris_calibration_year``, ``mc_iterations``, and
    ``overlay_tags`` are no longer parsed here. The first two live on
    the run-creation form; ``overlay_tags`` was vestigial after the
    calibration runtime was excised.

    PR2 D17 (Task 4c): ``capacity_max`` (keyword-only, the caller's
    ``capacity_k * annual_revenue`` for the TARGET org, or ``None`` when
    revenue is unset — D14) resolves ``pl_max`` (via :func:`dist_from_raw`)
    AND ``sl_max`` (INLINE, right here — secondary loss does NOT route
    through :func:`dist_from_raw` at all, so a fix applied only there would
    silently miss secondary loss). See :func:`_resolve_capacity_max` for the
    blank-mints / typed-bounded-above semantics.
    """
    description = (raw.get("description") or "").strip() or None

    # Secondary loss is optional AND per-node distribution-typed (#326). For
    # lognormal it needs only low/high (p5/p95); for PERT it needs low/mode/high.
    # If the required fields for the selected kind are blank, the whole
    # distribution is None (matches the model's nullable column).
    sl_kind = (raw.get("sl_dist") or "pert").strip().lower()
    sl_low = str(raw.get("sl_low") or "").strip()
    sl_high = str(raw.get("sl_high") or "").strip()
    if sl_kind == "lognormal":
        if sl_low and sl_high:
            # PR2 D17 (Task 4c): SL's INLINE max threading — dist_from_raw
            # never sees secondary_loss, so this cannot be folded into that
            # helper (the map-verified mistake two prior gate rounds made).
            resolved_sl_max = _resolve_capacity_max(raw, "sl", capacity_max)
            secondary_loss: dict[str, Any] | None = {
                "distribution": "lognormal",
                **lognormal_from_quantiles(
                    float(sanitize_money_str(sl_low)), float(sanitize_money_str(sl_high))
                ),
                **({"max": resolved_sl_max} if resolved_sl_max is not None else {}),
            }
        else:
            secondary_loss = None
    else:
        sl_mode = str(raw.get("sl_mode") or "").strip()
        if sl_low and sl_mode and sl_high:
            secondary_loss = {
                "distribution": "PERT",
                "low": float(sanitize_money_str(sl_low)),
                "mode": float(sanitize_money_str(sl_mode)),
                "high": float(sanitize_money_str(sl_high)),
            }
        else:
            secondary_loss = None

    # mitigating_control_ids — multi-value field extracted by route via getlist.
    control_ids_raw = raw.get("mitigating_control_ids") or []
    if not isinstance(control_ids_raw, list):
        control_ids_raw = [control_ids_raw] if control_ids_raw else []
    parsed_control_ids: list[uuid.UUID] = []
    for cid_str in control_ids_raw:
        try:
            parsed_control_ids.append(uuid.UUID(str(cid_str)))
        except ValueError as exc:
            raise ScenarioFormValidationError(f"invalid control_id: {cid_str!r}") from exc

    # status / version / scenario_type / source ride along as hidden mirrors
    # on edit so the round-trip preserves non-default state; absent on create
    # → ScenarioForm's Pydantic defaults kick in (E6.a fix; str → StrEnum
    # coercion happens at validation time).
    passthrough: dict[str, Any] = {
        k: v
        for k in ("status", "version", "scenario_type", "source")
        if isinstance((v := raw.get(k)), str) and v
    }
    vulnerability_dist = pert_dist_from_raw(raw, "vuln")
    # Issue #156: vulnerability is a probability ∈ [0, 1] per FAIR Standard.
    # TEF (frequency) and PL/SL (dollar magnitudes) are NOT bounded above.
    _assert_probability_bounds(vulnerability_dist, "vuln")

    # TAL (Task 7): every FAIR scenario names a threat community — the simple
    # form's select is REQUIRED (mirrors the wizard step-2 gate). ScenarioForm
    # itself keeps the field nullable (other producers, e.g. a future bundle
    # importer, may legitimately construct a form without going through this
    # parser), so the required-ness is enforced HERE, at the human-authored
    # form boundary. "{field}: {message}" matches the shape the route's
    # existing except (..., ValueError) -> errors_dict.get(field) re-render
    # already parses for every other ScenarioFormValidationError.
    threat_community = (raw.get("threat_community") or "").strip() or None
    if threat_community is None:
        raise ScenarioFormValidationError("threat_community: Choose a threat community")

    form = ScenarioForm(
        name=raw["name"],
        description=description,
        threat_category=raw["threat_category"],
        threat_community=threat_community,
        attack_vector=(raw.get("attack_vector") or "").strip() or None,
        asset_class=(raw.get("asset_class") or "").strip() or None,
        effect=(raw.get("effect") or "").strip() or None,
        # TEF is PERT-only (D12: lognormal is a loss distribution only), like
        # vulnerability: any posted ``tef_dist`` is ignored.
        threat_event_frequency=pert_dist_from_raw(raw, "tef"),
        vulnerability=vulnerability_dist,
        primary_loss=dist_from_raw(raw, "pl", capacity_max=capacity_max),
        secondary_loss=secondary_loss,
        # industry/revenue_tier are no longer on ScenarioForm (issue #88 Task 9).
        # The service derives them from the live org row.
        **passthrough,
    )
    # Attach parsed extras as attributes so route handlers can thread them
    # into the Scenario row / ScenarioRepo.set_mitigating_controls without
    # re-parsing. ScenarioForm is a Pydantic model so extra fields are
    # rejected at construction; we attach to the returned object post-init.
    object.__setattr__(form, "_mitigating_control_ids", parsed_control_ids)
    return form


def form_from_scenario(s: Scenario) -> dict[str, Any]:
    """Flatten a Scenario row into the flat string-shape the form template
    expects (mirrors :func:`form_defaults`).

    The form template renders ``form.tef_low`` / ``form.industry`` etc. as
    plain string-typed values; the JSON-typed distribution columns are
    expanded into their PERT components so the form can re-render with
    pre-populated inputs on edit GET / 422 re-render.

    ``mitigating_control_ids`` is included so the edit form pre-populates
    that fieldset.
    """
    sl = s.secondary_loss or {}
    out: dict[str, Any] = {
        "name": s.name,
        "description": s.description or "",
        "threat_category": s.threat_category,
        "threat_community": s.threat_community.slug if s.threat_community else "",
        "attack_vector": s.attack_vector or "",
        "asset_class": s.asset_class or "",
        "effect": getattr(s.effect, "value", s.effect) or "",
        "mitigating_control_ids": [str(c.id) for c in (s.mitigating_controls or [])],
    }
    # pl / sl are per-node distribution-typed (#326) — dist_to_form emits the
    # {prefix}_dist selector value + re-derived p5/p95 for lognormal nodes. TEF
    # goes through the same helper but is PERT-only on the form (#318, D12).
    # Vulnerability is PERT-only (probability ∈ [0, 1]); it keeps pert_dist_to_form.
    out.update(dist_to_form(s.threat_event_frequency, "tef"))
    out.update(pert_dist_to_form(s.vulnerability, "vuln"))
    out.update(dist_to_form(s.primary_loss, "pl"))
    if sl:
        out.update(dist_to_form(sl, "sl"))
    else:
        out.update({"sl_dist": "pert", "sl_low": "", "sl_mode": "", "sl_high": "", "sl_max": ""})
    return out


def form_defaults() -> dict[str, Any]:
    """Empty-form defaults for new-scenario render.

    Numeric distribution fields are blank so the operator types real
    values rather than tweaking placeholder digits.

    The ``name`` field is pre-filled with a timestamp-based default
    ("Scenario YYYY-MM-DD HH:MM") so the operator never has to type a
    name to satisfy the required-field validation. They can still
    override it with anything they like.
    """
    from datetime import datetime

    return {
        "name": f"Scenario {datetime.now():%Y-%m-%d %H:%M}",
        "description": "",
        "threat_category": "",
        "threat_community": "",
        "attack_vector": "",
        "asset_class": "",
        "effect": "",
        # Per-loss-node distribution selectors (#326) default to PERT. Vulnerability
        # and TEF have no selector (PERT-only, D12). ``tef_dist`` stays only for
        # shape-parity with dist_to_form output; nothing renders or reads it.
        "tef_dist": "pert",
        "tef_low": "",
        "tef_mode": "",
        "tef_high": "",
        "vuln_low": "",
        "vuln_mode": "",
        "vuln_high": "",
        "pl_dist": "pert",
        "pl_low": "",
        "pl_mode": "",
        "pl_high": "",
        # PR2 D17 (Task 4c): the capacity-cap field is BLANK on fresh create,
        # never pre-filled with a minted/computed value — see
        # routes/scenarios.py::new_scenario_form and
        # capacity_bound_copy.d17_capacity_hint_revenue_set. Minting happens
        # server-side at save time (parse_scenario_form's capacity_max arg).
        "pl_max": "",
        "sl_dist": "pert",
        "sl_low": "",
        "sl_mode": "",
        "sl_high": "",
        "sl_max": "",
        "mitigating_control_ids": [],
    }


def render_scenario_form(
    request: Request,
    *,
    user: User,
    org: Organization | None,
    scenario: Scenario | None,
    form_raw: dict[str, Any],
    overlay_options: list[dict[str, Any]],
    threat_community_groups: list[tuple[str, list[tuple[str, str]]]],
    available_controls: list[Control] | None = None,
    inactive_linked_controls: list[Control] | None = None,
    inherited_controls: list[Control],
    attack_ctx: AttackFormContext | None = None,
    errors: list[str],
    status_code: int = 422,
) -> HTMLResponse:
    """Render the scenario form on an error branch of create / update.

    Deduplicates the 422 (parse / validation) and 409 (optimistic-lock)
    re-render blocks across :func:`idraa.routes.scenarios.create_scenario`
    and :func:`idraa.routes.scenarios.update_scenario`. ``form_raw`` is
    echoed back so the analyst doesn't lose in-progress input.

    ``available_controls`` is threaded into the template context for the
    mitigating-controls multi-select fieldset (F12).

    ``inactive_linked_controls`` (issue #217) is the set of controls that are
    LINKED to the scenario but no longer ACTIVE (so the ACTIVE-only
    ``available_controls`` list does not include them). The template renders
    them as checked + disabled so the operator can see the link still exists
    and is preserved server-side. Only meaningful on the edit path; create /
    error re-renders without a loaded scenario pass an empty list.

    ``inherited_controls`` (issue #304) is the read-only "Inherited
    organization-wide" list. Required, so an error branch cannot silently drop
    it: build it with :func:`load_inherited_controls` from the SUBMITTED
    ``mitigating_control_ids``.

    ``org`` is used to derive ``org_industry`` / ``org_revenue_tier`` so the
    form chips render correctly on 422 / 409 re-renders (issue #88 Gap 1).

    ``attack_ctx`` (issue #475 T9) feeds the ATT&CK mapping fieldset's THREE
    strict-undefined-required template keys (groups island / per-row option
    list / initial rows). Callers on the create/update error paths pass an
    ``AttackFormContext`` built from the submitted ``technique_ids`` (or, on
    an extraction failure, from the persisted scenario) so a 422/409
    re-render doesn't silently drop the operator's in-flight technique tags.
    ``None`` degrades to empty lists — never omit the keys under
    strict-undefined Jinja.
    """
    ctx: CalibrationContext | None = calibration_context_from_org(org) if org is not None else None
    form_action = f"/scenarios/{scenario.id}" if scenario is not None else "/scenarios"
    return templates.TemplateResponse(
        request,
        "scenarios/form.html",
        {
            "current_user": user,
            "flash": None,
            "scenario": scenario,
            "form": form_raw,
            "overlay_options": overlay_options,
            "available_controls": available_controls or [],
            "inactive_linked_controls": inactive_linked_controls or [],
            "inherited_controls": inherited_controls,
            "org_industry": ctx.industry if ctx is not None else None,
            "org_revenue_tier": ctx.revenue_tier if ctx is not None else None,
            "threat_category_choices": THREAT_CATEGORY_CHOICES,
            "threat_community_groups": threat_community_groups,
            "asset_class_choices": ASSET_CLASS_CHOICES,
            "attack_vector_choices": ATTACK_VECTOR_CHOICES,
            "effect_choices": EFFECT_CHOICES,
            "attack_technique_groups_json": attack_ctx.groups_json if attack_ctx else [],
            "attack_technique_options": attack_ctx.options if attack_ctx else [],
            "attack_mapping_rows": attack_ctx.rows if attack_ctx else [],
            "form_action": form_action,
            "form_method": "post",
            "errors": errors,
        },
        status_code=status_code,
    )


def _as_uuid(value: object) -> uuid.UUID | None:
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value).strip())
    except ValueError:
        return None


async def load_inherited_controls(
    db: AsyncSession,
    organization_id: uuid.UUID,
    selected_control_ids: Iterable[object],
) -> list[Control]:
    """Issues #299 / #304: the effective org-wide controls a scenario form lists
    as "Inherited organization-wide" — every one the form does not select.

    ``selected_control_ids`` is what the form shows as checked: nothing on the
    create form, the stored links on the edit form, and the SUBMITTED
    ``mitigating_control_ids`` on a 422/409 re-render. A re-render must not use
    the stored links, or a control the analyst just checked would be listed as
    both linked and inherited. A value that is not a UUID (a tampered checkbox)
    is ignored.

    The org-wide list is ``ControlRepo.list_org_wide_meta`` — the one
    effective-control predicate the run freeze uses — scoped to
    ``organization_id``. Display only (id and name are read), so the assignment
    rows are skipped; call it AFTER ``ControlRepo.list_for_org`` in the same
    session (see ``list_org_wide_meta`` on session stickiness).
    """
    selected = {u for u in map(_as_uuid, selected_control_ids) if u is not None}
    org_wide = await ControlRepo(db).list_org_wide_meta(organization_id, with_assignments=False)
    return [c for c in org_wide if c.id not in selected]


async def load_overlay_options(db: AsyncSession, organization_id: Any) -> list[dict[str, Any]]:
    """Return ``[{"tag": ..., "current_version": ...}, ...]`` for the org.

    Sorted by tag for stable form rendering. Field ``current_version`` in
    the rendered label is the live ``OverlayDefinition.version`` at
    form-render time — the create handler re-resolves the pin at the
    moment of write to avoid TOCTOU drift.
    """
    rows = (
        await db.execute(
            select(OverlayDefinition.tag, OverlayDefinition.version)
            .where(OverlayDefinition.organization_id == organization_id)
            .where(OverlayDefinition.is_active.is_(True))
            .order_by(OverlayDefinition.tag)
        )
    ).all()
    return [{"tag": tag, "current_version": ver} for tag, ver in rows]
