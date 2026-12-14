"""What the analyst is told to enter for reliability (owner ruling 2026-12-14).

An assignment's reliability is the control's STANDALONE reliability: as if no Variance
Management or Decision Support control were supporting it (register C7, "Entry
convention"). These tests pin that the convention is stated where the number is typed
(the control form and its HTMX row partial), in the help section the form links to, and
that an adopted library control says its values are starting points until someone has
saved them.
"""

from __future__ import annotations

import re
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from idraa.help_content import help_url
from idraa.models.control_library import ControlLibraryEntry, ControlLibraryEntryAssignment
from idraa.models.enums import ControlType
from idraa.models.enums import FairCamSubFunction as F
from idraa.services import controls as svc
from tests.conftest import csrf_post

_STANDALONE = (
    "Estimate it as if no Variance Management or Decision Support control were supporting it."
)
_NOTICE = (
    "These values are library starting points. Edit and save to confirm or replace them "
    "for your environment."
)


def _flat(html: str) -> str:
    return " ".join(html.split())


async def _seed_published_entry(db: AsyncSession) -> ControlLibraryEntry:
    entry = ControlLibraryEntry(
        version=1,
        slug=f"edr-{uuid.uuid4().hex[:8]}",
        name="Endpoint Protection",
        description="a" * 25,
        control_type=ControlType.TECHNICAL,
        reference_annual_cost=30000,
        nist_csf_subcategories=[],
        cis_safeguards=[],
        iso_27001_controls=[],
        compliance_mappings={},
        applicable_industries=[],
        applicable_org_sizes=[],
        tags=[],
        source_citations=[],
        status="published",
    )
    db.add(entry)
    await db.flush()
    for fn in (F.LEC_PREV_RESISTANCE, F.LEC_DET_VISIBILITY, F.VMC_ID_CONTROL_MONITORING):
        db.add(
            ControlLibraryEntryAssignment(
                library_entry_id=entry.id,
                library_entry_version=1,
                sub_function=fn,
                capability_default=0.7,
                coverage_default=0.8,
                reliability_default=0.8,
            )
        )
    await db.commit()
    return entry


@pytest.mark.asyncio
async def test_control_form_says_what_each_number_means(
    authed_analyst: tuple[AsyncClient, uuid.UUID],
) -> None:
    client, _ = authed_analyst
    r = await client.get("/controls/new")
    assert r.status_code == 200
    text = _flat(r.text)
    for sentence in (
        "how well the control does this job when it is working.",
        "the share of in-scope assets it is deployed on.",
        "the share of time it is working, on its own.",
        _STANDALONE,
        "Enter those controls separately and Idraa adds their effect.",
        "enter how consistently that activity itself is carried out.",
        "At least one is required.",
    ):
        assert sentence in text, sentence
    assert "capability + coverage + reliability triple" not in text
    # the "?" beside the Reliability label opens the help section, not just the article
    assert '$store.helpDrawer.show("what-to-enter")' in r.text


@pytest.mark.asyncio
async def test_assignment_row_partial_carries_the_reliability_help(
    authed_analyst: tuple[AsyncClient, uuid.UUID],
) -> None:
    """A row added by "+ Add assignment" (or re-rendered on a sub-function change) is the
    HTMX partial on its own; it must bring the same Reliability hint and help trigger."""
    client, _ = authed_analyst
    for url in (
        "/controls/_assignment_row?index=3",
        "/controls/_assignment_row?index=3&sub_function=lec_prev_resistance",
    ):
        r = await client.get(url)
        assert r.status_code == 200
        cell = r.text.split('for="assignments[3][reliability]"')[1].split("<input")[0]
        assert "as if no Variance Management or Decision Support control were supporting it" in (
            _flat(cell)
        )
        assert ">Reliability</label>" in cell
        assert 'hx-get="/help/how-controls-change-the-numbers"' in cell
        assert '$store.helpDrawer.show("what-to-enter")' in cell
        assert "x-data" in cell  # Alpine scope of its own: works in swapped-in content


@pytest.mark.asyncio
async def test_help_article_has_the_what_to_enter_section(
    authed_analyst: tuple[AsyncClient, uuid.UUID],
) -> None:
    assert help_url("how-controls-change-the-numbers", "what-to-enter") == (
        "/help/how-controls-change-the-numbers#what-to-enter"
    )
    client, _ = authed_analyst
    r = await client.get("/help/how-controls-change-the-numbers", headers={"HX-Request": "true"})
    assert r.status_code == 200
    assert 'id="what-to-enter"' in r.text
    text = _flat(r.text)
    for sentence in (
        "What to enter for capability, coverage and reliability",
        _STANDALONE,
        "Endpoint protection that works 80% of the time by itself: enter 0.80.",
        "to at most 0.90 with the strongest possible management controls.",
        "controls that both find and fix drift (for example configuration monitoring together "
        "with a remediation process) are also in the scenario",
        "Entering 0.90 yourself would count that upkeep twice.",
        "Enter a lower standalone estimate, or accept that the result will read high.",
    ):
        assert sentence in text, sentence


def test_worked_example_matches_the_coupling() -> None:
    """The article's 0.80 -> at most 0.90 is r_eff = r0 + (1 - r0) * kappa * E_meta at
    r0 = 0.8, E_meta = 1, read from the engine constant so a retuned kappa fails here."""
    from fair_cam.models.composition_topology import KAPPA_META_RELIABILITY

    raised = 0.8 + (1 - 0.8) * KAPPA_META_RELIABILITY * 1.0
    assert raised == pytest.approx(0.9, rel=1e-12)


@pytest.mark.asyncio
async def test_org_wide_article_links_to_what_to_enter(
    authed_analyst: tuple[AsyncClient, uuid.UUID],
) -> None:
    client, _ = authed_analyst
    r = await client.get("/help/organization-wide-controls", headers={"HX-Request": "true"})
    assert r.status_code == 200
    section = r.text.split('id="authoring-reliability"')[1].split("<h2")[0]
    assert 'href="/help/how-controls-change-the-numbers#what-to-enter"' in section
    text = _flat(section)
    assert "<strong>standalone</strong> reliability" in text
    assert "would count them twice" in text
    assert "meta uplift" not in text and "in-situ" not in text


@pytest.mark.asyncio
async def test_library_card_calls_its_values_starting_values(
    authed_analyst: tuple[AsyncClient, uuid.UUID], db_session: AsyncSession
) -> None:
    await _seed_published_entry(db_session)
    client, _ = authed_analyst
    r = await client.get("/controls/library")
    assert r.status_code == 200
    text = _flat(r.text)
    assert (
        "Library starting values, not your organization&rsquo;s figures. Confirm or replace "
        "each one after adding. Coverage 80% · reliability 80%"
    ) in text
    assert "Reference (default) effectiveness" not in text


@pytest.mark.asyncio
async def test_adopted_control_shows_the_notice_until_saved(
    authed_analyst: tuple[AsyncClient, uuid.UUID], db_session: AsyncSession
) -> None:
    entry = await _seed_published_entry(db_session)
    client, _ = authed_analyst
    r = await client.get("/controls/library")  # primes the CSRF cookie
    assert r.status_code == 200
    adopt = await csrf_post(
        client, f"/controls/library/{entry.id}/adopt", {}, follow_redirects=False
    )
    assert adopt.status_code == 303
    location = adopt.headers["location"]
    m = re.fullmatch(r"/controls/([0-9a-f-]{36})", location)
    assert m, location  # the adopt redirect is unchanged: the new control's detail page

    detail = await client.get(location)
    assert detail.status_code == 200
    assert _NOTICE in _flat(detail.text)
    notice = detail.text.split('data-testid="library-starting-values-notice"')[1].split("</div>")[0]
    assert f'href="/controls/{m.group(1)}/edit"' in notice

    saved = await csrf_post(
        client,
        f"{location}/edit",
        {
            "name": "Endpoint Protection",
            "description": "a" * 25,
            "type": "technical",
            "status": "draft",
            "version": "1.0",
            "assignments[0][sub_function]": "lec_prev_resistance",
            "assignments[0][capability_value]": "0.6",
            "assignments[0][coverage]": "0.7",
            "assignments[0][reliability]": "0.75",
            "assignments[1][sub_function]": "lec_det_visibility",
            "assignments[1][capability_value]": "0.7",
            "assignments[1][coverage]": "0.8",
            "assignments[1][reliability]": "0.8",
            "assignments[2][sub_function]": "vmc_id_control_monitoring",
            "assignments[2][capability_value]": "0.7",
            "assignments[2][coverage]": "0.8",
            "assignments[2][reliability]": "0.8",
        },
        follow_redirects=False,
    )
    assert saved.status_code in (204, 303), saved.text[:300]

    after = await client.get(location)
    assert after.status_code == 200
    assert _NOTICE not in _flat(after.text)
    assert "library-starting-values-notice" not in after.text


@pytest.mark.asyncio
async def test_viewer_does_not_see_the_notice(
    authed_viewer: tuple[AsyncClient, uuid.UUID], db_session: AsyncSession
) -> None:
    """A viewer cannot edit, so a notice telling them to edit and save is not shown."""
    client, org_id = authed_viewer
    entry = await _seed_published_entry(db_session)
    control = await svc.adopt_from_library(
        db_session, org_id=org_id, user_id=None, entry_id=entry.id, version=None
    )
    await db_session.commit()
    r = await client.get(f"/controls/{control.id}")
    assert r.status_code == 200
    assert "library-starting-values-notice" not in r.text
    assert _NOTICE not in _flat(r.text)


@pytest.mark.asyncio
async def test_reviewer_does_not_see_the_notice(
    authed_reviewer: tuple[AsyncClient, uuid.UUID], db_session: AsyncSession
) -> None:
    """A reviewer cannot edit either (the edit routes are analyst/admin only)."""
    client, org_id = authed_reviewer
    entry = await _seed_published_entry(db_session)
    control = await svc.adopt_from_library(
        db_session, org_id=org_id, user_id=None, entry_id=entry.id, version=None
    )
    await db_session.commit()
    r = await client.get(f"/controls/{control.id}")
    assert r.status_code == 200
    assert "library-starting-values-notice" not in r.text
    assert _NOTICE not in _flat(r.text)


@pytest.mark.asyncio
async def test_custom_control_never_shows_the_notice(
    authed_analyst: tuple[AsyncClient, uuid.UUID],
) -> None:
    client, _ = authed_analyst
    r = await client.get("/controls/new")
    assert r.status_code == 200
    created = await csrf_post(
        client,
        "/controls/new",
        {
            "name": "Hand-built control",
            "description": "a" * 25,
            "type": "technical",
            "status": "draft",
            "version": "1.0",
            "assignments[0][sub_function]": "lec_prev_resistance",
            "assignments[0][capability_value]": "0.6",
            "assignments[0][coverage]": "0.7",
            "assignments[0][reliability]": "0.75",
        },
        follow_redirects=False,
    )
    assert created.status_code in (204, 303), created.text[:300]
    target = created.headers.get("HX-Redirect") or created.headers["location"]
    detail = await client.get(target)
    assert detail.status_code == 200
    assert "library-starting-values-notice" not in detail.text
