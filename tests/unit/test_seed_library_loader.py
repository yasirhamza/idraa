"""Issues #203 / #241: ``LibraryEntrySeed`` rejects industry and sub-sector strings that are
not ``IndustryType`` / ``IndustrySubSector`` values.

The library browse filter keeps only query values that are ``IndustryType`` members, so a
stray ``applicable_industries`` item or ``calibration_anchor.industry`` would surface as a
facet option that applies no filter; ``applicable_sub_sectors`` has the same failure mode
against ``IndustrySubSector``. The loader is the shared gate for seed migrations and
library bundle import.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

import idraa
from idraa.models.enums import IndustrySubSector, IndustryType
from idraa.services.seed_library_loader import LibraryEntrySeed

_ROOT = Path(idraa.__file__).resolve().parent.parent.parent
_SEED_FILES = ("seed_library_entries.json", "seed_library_entries_extension.json")
_ALLOWED = sorted(m.value for m in IndustryType)
_ALLOWED_SUB_SECTORS = sorted(m.value for m in IndustrySubSector)


def _base() -> dict[str, Any]:
    return {
        "slug": "loader-industry-probe",
        "name": "Loader Industry Probe",
        "status": "published",
        "threat_event_type": "ransomware",
        "threat_community": "cybercriminals",
        "asset_class": "systems",
        "description": "d" * 25,
        "canonical_fair_gap": "g" * 25,
        "applicable_industries": ["healthcare", "financial"],
        "threat_event_frequency": {"distribution": "PERT", "low": 1, "mode": 2, "high": 3},
        "vulnerability": {"distribution": "PERT", "low": 0.1, "mode": 0.2, "high": 0.3},
        "primary_loss": {"distribution": "PERT", "low": 1, "mode": 2, "high": 3},
        "calibration_anchor": {"industry": "healthcare", "revenue_tier": "100m_to_1b"},
    }


def test_valid_industries_validate() -> None:
    seed = LibraryEntrySeed.model_validate(_base())
    assert seed.applicable_industries == ["healthcare", "financial"]
    assert seed.calibration_anchor["industry"] == "healthcare"


@pytest.mark.parametrize("member", _ALLOWED)
def test_every_industry_type_member_is_accepted_in_both_places(member: str) -> None:
    data = _base()
    data["applicable_industries"] = [member]
    data["calibration_anchor"] = {"industry": member, "revenue_tier": "100m_to_1b"}
    LibraryEntrySeed.model_validate(data)


def test_stray_applicable_industries_item_is_rejected_with_value_and_allowed_set() -> None:
    data = _base()
    data["applicable_industries"] = ["financial", "finance_and_insurance"]
    with pytest.raises(ValidationError) as exc:
        LibraryEntrySeed.model_validate(data)
    msg = str(exc.value)
    assert "applicable_industries item 'finance_and_insurance' is not an IndustryType value" in msg
    assert f"allowed: {_ALLOWED}" in msg


def test_stray_calibration_anchor_industry_is_rejected_with_value_and_allowed_set() -> None:
    data = _base()
    data["calibration_anchor"] = {"industry": "retail_trade", "revenue_tier": "100m_to_1b"}
    with pytest.raises(ValidationError) as exc:
        LibraryEntrySeed.model_validate(data)
    msg = str(exc.value)
    assert "calibration_anchor.industry 'retail_trade' is not an IndustryType value" in msg
    assert f"allowed: {_ALLOWED}" in msg


def test_applicable_industries_none_validates_unchanged() -> None:
    data = _base()
    data["applicable_industries"] = None
    assert LibraryEntrySeed.model_validate(data).applicable_industries is None


def test_applicable_industries_empty_list_validates() -> None:
    data = _base()
    data["applicable_industries"] = []
    assert LibraryEntrySeed.model_validate(data).applicable_industries == []


def test_valid_sub_sectors_validate() -> None:
    data = _base()
    data["applicable_sub_sectors"] = ["hospital", "oil_and_gas"]
    seed = LibraryEntrySeed.model_validate(data)
    assert seed.applicable_sub_sectors == ["hospital", "oil_and_gas"]


@pytest.mark.parametrize("member", _ALLOWED_SUB_SECTORS)
def test_every_industry_sub_sector_member_is_accepted(member: str) -> None:
    data = _base()
    data["applicable_sub_sectors"] = [member]
    LibraryEntrySeed.model_validate(data)


def test_stray_applicable_sub_sectors_item_is_rejected_with_value_and_allowed_set() -> None:
    data = _base()
    data["applicable_sub_sectors"] = ["hospital", "healthcare_provider"]
    with pytest.raises(ValidationError) as exc:
        LibraryEntrySeed.model_validate(data)
    msg = str(exc.value)
    assert (
        "applicable_sub_sectors item 'healthcare_provider' is not an IndustrySubSector value" in msg
    )
    assert f"allowed: {_ALLOWED_SUB_SECTORS}" in msg


@pytest.mark.parametrize(
    ("field", "kind"),
    [
        ("applicable_sub_sectors", "IndustrySubSector"),
        ("applicable_industries", "IndustryType"),
    ],
)
def test_rejected_list_item_echo_is_bounded_to_64_chars(field: str, kind: str) -> None:
    # The message is reflected into the bundle-import preview, whose per-element cap runs
    # only after model_validate, so the echo must bound the rejected value itself.
    data = _base()
    data[field] = ["x" * 200]
    with pytest.raises(ValidationError) as exc:
        LibraryEntrySeed.model_validate(data)
    msg = str(exc.value)
    assert f"{field} item '{'x' * 64}' is not an {kind} value" in msg
    assert "x" * 65 not in msg


@pytest.mark.parametrize(
    ("anchor", "field_label", "echoed"),
    [
        (
            {"industry": "x" * 200, "revenue_tier": "100m_to_1b"},
            "calibration_anchor.industry",
            "x",
        ),
        (
            {"industry": "healthcare", "revenue_tier": "y" * 200},
            "calibration_anchor.revenue_tier",
            "y",
        ),
        (
            {"industry": "healthcare", "revenue_tier": "100m_to_1b", "z" * 200: "a"},
            "calibration_anchor has unknown key(s)",
            "z",
        ),
    ],
    ids=["industry", "revenue_tier", "unknown_key"],
)
def test_rejected_calibration_anchor_echo_is_bounded_to_64_chars(
    anchor: dict[str, str], field_label: str, echoed: str
) -> None:
    # #287: same reflection path as the list-item echoes above, so the same 64-char bound.
    data = _base()
    data["calibration_anchor"] = anchor
    with pytest.raises(ValidationError) as exc:
        LibraryEntrySeed.model_validate(data)
    msg = str(exc.value)
    assert field_label in msg
    assert echoed * 200 not in msg
    assert echoed * 64 in msg
    assert echoed * 65 not in msg


def test_rejected_calibration_anchor_unknown_keys_are_each_bounded() -> None:
    # Several oversized unknown keys: each is truncated on its own, and the sorted order
    # (taken on the full keys) is preserved.
    data = _base()
    data["calibration_anchor"] = {
        "industry": "healthcare",
        "revenue_tier": "100m_to_1b",
        "b" * 200: "a",
        "a" * 200: "a",
    }
    with pytest.raises(ValidationError) as exc:
        LibraryEntrySeed.model_validate(data)
    msg = str(exc.value)
    assert f"unknown key(s) ['{'a' * 64}', '{'b' * 64}']" in msg
    assert "a" * 65 not in msg
    assert "b" * 65 not in msg


def test_non_string_revenue_tier_is_not_echoed_in_full() -> None:
    # Through the model, pydantic's own str check rejects a non-string tier first (its error
    # truncates the input). Calling the field validator directly pins the validator's own
    # bound for any value that reaches it.
    big = ["q"] * 200
    data = _base()
    data["calibration_anchor"] = {"industry": "healthcare", "revenue_tier": big}
    with pytest.raises(ValidationError) as exc:
        LibraryEntrySeed.model_validate(data)
    assert repr(big) not in str(exc.value)

    unvalidated: Any = {"industry": "healthcare", "revenue_tier": big}
    with pytest.raises(ValueError, match="revenue_tier must be one of") as direct:
        LibraryEntrySeed._validate_calibration_anchor(unvalidated)
    assert repr(big) not in str(direct.value)
    got = str(direct.value).split("(got: ")[1]
    assert got.startswith("['q', 'q'")
    assert len(got) <= 64 + len(")")


def test_applicable_sub_sectors_none_validates_unchanged() -> None:
    data = _base()
    data["applicable_sub_sectors"] = None
    assert LibraryEntrySeed.model_validate(data).applicable_sub_sectors is None


def test_applicable_sub_sectors_omitted_validates_as_none() -> None:
    assert "applicable_sub_sectors" not in _base()
    assert LibraryEntrySeed.model_validate(_base()).applicable_sub_sectors is None


def test_applicable_sub_sectors_empty_list_validates() -> None:
    data = _base()
    data["applicable_sub_sectors"] = []
    assert LibraryEntrySeed.model_validate(data).applicable_sub_sectors == []


def test_industry_check_precedes_tier_check_in_the_anchor_validator() -> None:
    data = _base()
    data["calibration_anchor"] = {"industry": "x", "revenue_tier": "bogus"}
    with pytest.raises(ValidationError) as exc:
        LibraryEntrySeed.model_validate(data)
    assert "calibration_anchor.industry 'x' is not an IndustryType value" in str(exc.value)


def test_bad_tier_with_valid_industry_still_hits_the_tier_check() -> None:
    data = _base()
    data["calibration_anchor"] = {"industry": "other", "revenue_tier": "bogus"}
    with pytest.raises(ValidationError) as exc:
        LibraryEntrySeed.model_validate(data)
    assert "calibration_anchor.revenue_tier must be one of" in str(exc.value)


def test_validation_does_not_mutate_its_input() -> None:
    data = _base()
    snapshot = copy.deepcopy(data)
    LibraryEntrySeed.model_validate(data)
    assert data == snapshot


def test_every_seed_entry_validates() -> None:
    n = 0
    for name in _SEED_FILES:
        for row in json.loads((_ROOT / "data" / name).read_text(encoding="utf-8")):
            LibraryEntrySeed.model_validate(row)
            n += 1
    assert n == 102
