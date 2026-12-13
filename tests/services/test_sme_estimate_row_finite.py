"""SMEEstimateRow non-finite guard (issue #141).

``float("Infinity")`` / ``float("1e999")`` parse, and pydantic's ``float``
accepts ``inf`` / ``nan`` unless told otherwise. A hand-crafted (JS-disabled)
wizard POST can therefore carry a non-finite SME bound; the schema is the
boundary that must refuse it, so a rejected row surfaces as the same 422 flash
a negative number gets instead of reaching the draft state.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from idraa.schemas.wizard_step3 import FieldsetRows, SMEEstimateRow, VulnFieldsetRows

_NON_FINITE = [float("inf"), float("-inf"), float("nan")]


@pytest.mark.parametrize("bad", _NON_FINITE)
def test_non_finite_high_rejected(bad: float) -> None:
    with pytest.raises(ValidationError):
        SMEEstimateRow(sme_name="Alice", low=1.0, high=bad)


@pytest.mark.parametrize("bad", _NON_FINITE)
def test_non_finite_low_rejected(bad: float) -> None:
    with pytest.raises(ValidationError):
        SMEEstimateRow(sme_name="Alice", low=bad, high=5.0)


def test_both_bounds_infinite_rejected() -> None:
    # low=inf, high=inf satisfies gt=0, ge=0 AND high >= low — the shape that
    # slipped through every pre-fix check except the engine-level backstop.
    with pytest.raises(ValidationError):
        SMEEstimateRow(sme_name="Alice", low=float("inf"), high=float("inf"))


def test_rejection_message_names_finiteness() -> None:
    with pytest.raises(ValidationError, match="finite"):
        SMEEstimateRow(sme_name="Alice", low=1.0, high=float("inf"))


def test_finite_large_values_still_accepted() -> None:
    row = SMEEstimateRow(sme_name="Alice", low=1.0, high=1e300)
    assert row.high == 1e300


@pytest.mark.parametrize("bad", _NON_FINITE)
def test_fieldset_wrappers_reject_non_finite_rows(bad: float) -> None:
    rows = [{"sme_name": "Alice", "low": 0.1, "high": bad}]
    with pytest.raises(ValidationError):
        FieldsetRows(rows=rows)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        VulnFieldsetRows(rows=rows)  # type: ignore[arg-type]
