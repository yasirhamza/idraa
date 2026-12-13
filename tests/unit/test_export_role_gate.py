"""Every EXPORTS-step-up route needs the export role, or an explicit exemption (#315).

Read-only roles (viewer, reviewer) read on screen; taking the data away as a
file needs analyst or admin. The walk is over the live route table, so a new
route behind EXPORTS step-up cannot ship open to every role unnoticed: it must
either carry a ``require_role`` allowlist inside ``EXPORT_ROLES`` or be added
to ``_OPEN_TO_EVERY_ROLE`` with a reason.

A second walk covers the opposite gap: every GET route whose path looks like a file
download (``.csv``/``.json``/``.xlsx``/``.gz``/``.zip``/``.pdf`` suffix, or containing
``/export``) must carry EXPORTS step-up too, or be in ``_EXPORT_LOOKING_EXEMPT`` with a
reason.

Limit: the first walk finds export routes by their EXPORTS step-up; the second by the
path pattern. A route that exports under a path the pattern does not match, and carries no
EXPORTS step-up, is outside what either sees.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from typing import Any

from fastapi import APIRouter, Depends
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute

from idraa.app import app
from idraa.models.enums import StepUpCategory, UserRole
from idraa.routes.deps import EXPORT_ROLES, can_export, require_step_up

# EXPORTS-gated routes deliberately open to every authenticated role.
#   - the run PDF is the report a read-only reader exists to take away
#     (owner decision 2026-11-11, #315).
_OPEN_TO_EVERY_ROLE: frozenset[tuple[str, str]] = frozenset({("GET", "/reports/run/{run_id}")})

# The live set: 13 role-gated routes and the PDF (the users export sits under
# ADMIN step-up, not EXPORTS). Pinned by identity, so a route that silently
# leaves the walk (closure inspection breaking, or EXPORTS step-up dropped from
# an export) fails here even if another route joins in the same change, and a
# new export is added to this list on purpose.
_EXPORT_ROUTES: frozenset[tuple[str, str]] = frozenset(
    ("GET", path)
    for path in (
        "/analyses/export.csv",
        "/controls/export.csv",
        "/controls/library/export.csv",
        "/library/entries/{entry_id}/export",
        "/library/export",
        "/library/export.csv",
        "/overlays/export.csv",
        "/reports/export.csv",
        "/reports/run/{run_id}",
        "/reports/run/{run_id}/verification.xlsx",
        "/runs/{run_id}/control-matrix.csv",
        "/runs/{run_id}/samples.csv.gz",
        "/scenarios/export",
        "/scenarios/{scenario_id}/export",
    )
)


# GET routes whose path looks like a file download but carry NO EXPORTS step-up, each with the
# reason it is not an export of the organisation's data. Exact equality with the live walk is
# deliberate (``test_export_looking_get_routes_carry_exports_step_up_or_are_exempt``): a new
# route that matches the pattern fails until it carries EXPORTS step-up or is named here, and
# an entry whose route is gone, renamed or gated fails as stale. Keep this list short: more
# than five entries means the pattern is catching things it should not.
_EXPORT_LOOKING_EXEMPT: dict[tuple[str, str], str] = {
    ("GET", "/users/export.csv"): "user list export: ADMIN role and ADMIN step-up, not EXPORTS",
    ("GET", "/library/import/template.json"): (
        "static import template (a one-example bundle), no organisation data; ADMIN-only"
    ),
    ("GET", "/overlays/template.csv"): (
        "static import template (header, comments, one example row), no organisation data; "
        "ADMIN-only"
    ),
    ("GET", "/scenarios/import/template.csv"): (
        "static import template, no organisation data; ADMIN-only"
    ),
    ("GET", "/scenarios/import/sample.json"): (
        "static import sample, no organisation data; ADMIN-only"
    ),
}

_EXPORT_LOOKING_PATH = re.compile(r"(\.(csv|json|xlsx|gz|zip|pdf)$)|/export")


def _flatten(routes: Iterable[Any]) -> Iterator[APIRoute]:
    for r in routes:
        if isinstance(r, APIRoute):
            yield r
        orig = getattr(r, "original_router", None)
        if orig is not None and getattr(orig, "routes", None):
            yield from _flatten(orig.routes)
        sub = getattr(r, "routes", None)
        if sub:
            yield from _flatten(sub)


def _iter_deps(dep: Dependant) -> Iterator[Dependant]:
    yield dep
    for sub in dep.dependencies:
        yield from _iter_deps(sub)


def _closure_values(call: object) -> Iterator[Any]:
    for cell in getattr(call, "__closure__", None) or []:
        try:
            yield cell.cell_contents
        except ValueError:
            continue


def _step_up_categories(route: APIRoute) -> set[StepUpCategory]:
    out: set[StepUpCategory] = set()
    for d in _iter_deps(route.dependant):
        if "require_step_up.<locals>._dep" in getattr(d.call, "__qualname__", ""):
            out.update(v for v in _closure_values(d.call) if isinstance(v, StepUpCategory))
    return out


def _role_allowlist(route: APIRoute) -> tuple[UserRole, ...] | None:
    for d in _iter_deps(route.dependant):
        if "require_role.<locals>._checker" in getattr(d.call, "__qualname__", ""):
            for val in _closure_values(d.call):
                if isinstance(val, tuple) and val and all(isinstance(x, UserRole) for x in val):
                    return val
    return None


def _export_routes(routes: Iterable[Any] | None = None) -> dict[tuple[str, str], APIRoute]:
    """EXPORTS-step-up routes keyed by (method, path), one key per method."""
    return {
        (method, r.path): r
        for r in _flatten(app.routes if routes is None else routes)
        if StepUpCategory.EXPORTS in _step_up_categories(r)
        for method in sorted(r.methods or ())
    }


def _export_looking_get_routes(
    routes: Iterable[Any] | None = None,
) -> dict[tuple[str, str], APIRoute]:
    """GET routes whose path matches the download pattern, keyed by (method, path)."""
    return {
        ("GET", r.path): r
        for r in _flatten(app.routes if routes is None else routes)
        if "GET" in (r.methods or ()) and _EXPORT_LOOKING_PATH.search(r.path)
    }


def _export_looking_without_exports_step_up(
    routes: Iterable[Any] | None = None,
) -> set[tuple[str, str]]:
    return {
        key
        for key, route in _export_looking_get_routes(routes).items()
        if StepUpCategory.EXPORTS not in _step_up_categories(route)
    }


def test_export_roles_are_analyst_and_admin() -> None:
    assert set(EXPORT_ROLES) == {UserRole.ANALYST, UserRole.ADMIN}


def test_walk_finds_exactly_the_export_routes() -> None:
    assert set(_export_routes()) == _EXPORT_ROUTES


def test_every_export_route_requires_the_export_role_or_is_exempt() -> None:
    open_routes = []
    for key, route in sorted(_export_routes().items()):
        if key in _OPEN_TO_EVERY_ROLE:
            continue
        roles = _role_allowlist(route)
        if roles is None or not set(roles) <= set(EXPORT_ROLES):
            open_routes.append((key, None if roles is None else sorted(r.value for r in roles)))
    assert open_routes == [], (
        "EXPORTS-gated routes open beyond analyst/admin; gate them with "
        f"require_export_role or add to _OPEN_TO_EVERY_ROLE with a reason: {open_routes}"
    )


def test_exemptions_are_live_and_really_open() -> None:
    """An exemption that names no route, or names a gated one, is stale."""
    routes = _export_routes()
    for key in _OPEN_TO_EVERY_ROLE:
        assert key in routes, f"stale exemption: {key}"
        assert _role_allowlist(routes[key]) is None, f"{key} is role-gated; drop the exemption"


def test_can_export_matches_the_role_set() -> None:
    class _U:
        def __init__(self, role: UserRole) -> None:
            self.role = role

    assert can_export(None) is False
    for role in UserRole:
        assert can_export(_U(role)) is (role in EXPORT_ROLES)


def test_export_looking_get_routes_carry_exports_step_up_or_are_exempt() -> None:
    """The second walk: a GET route that looks like a download must be EXPORTS-gated."""
    unguarded = _export_looking_without_exports_step_up()
    new = sorted(unguarded - set(_EXPORT_LOOKING_EXEMPT))
    stale = sorted(set(_EXPORT_LOOKING_EXEMPT) - unguarded)
    assert new == [], (
        "GET routes that look like a file download carry no EXPORTS step-up; add "
        f"Depends(require_step_up(StepUpCategory.EXPORTS)) or exempt with a reason: {new}"
    )
    assert stale == [], (
        f"exemptions that name no export-looking, un-gated GET route (gone, renamed or now gated): {stale}"
    )
    assert all(reason.strip() for reason in _EXPORT_LOOKING_EXEMPT.values())


def test_the_download_pattern_covers_the_known_export_routes() -> None:
    """The pattern must catch every known EXPORTS route but the PDF (its path has no suffix)."""
    looking = set(_export_looking_get_routes())
    missed = sorted(_EXPORT_ROUTES - looking - set(_OPEN_TO_EVERY_ROLE))
    assert missed == [], f"known export routes the download pattern would not see: {missed}"


def test_the_users_export_is_exempt_because_it_is_admin_step_up() -> None:
    """The one real data export outside EXPORTS: pin that it IS under ADMIN step-up."""
    key = ("GET", "/users/export.csv")
    route = _export_looking_get_routes()[key]
    assert _step_up_categories(route) == {StepUpCategory.ADMIN}


def test_the_template_and_sample_exemptions_are_admin_only() -> None:
    """Their reason strings say "ADMIN-only": pin that the role gate really is ADMIN."""
    looking = _export_looking_get_routes()
    keys = [key for key, reason in _EXPORT_LOOKING_EXEMPT.items() if "ADMIN-only" in reason]
    assert len(keys) == 4
    for key in keys:
        assert _role_allowlist(looking[key]) == (UserRole.ADMIN,), key


def _synthetic_routes() -> list[Any]:
    router = APIRouter()

    @router.get(
        "/things/export.csv", dependencies=[Depends(require_step_up(StepUpCategory.EXPORTS))]
    )
    async def gated_csv() -> None: ...

    @router.get("/things/leak.csv")
    async def leak_csv() -> None: ...

    @router.get("/things/leak.json")
    async def leak_json() -> None: ...

    @router.get("/things/leak.xlsx")
    async def leak_xlsx() -> None: ...

    @router.get("/things/leak.gz")
    async def leak_gz() -> None: ...

    @router.get("/things/leak.zip")
    async def leak_zip() -> None: ...

    @router.get("/things/leak.pdf")
    async def leak_pdf() -> None: ...

    @router.get("/things/{thing_id}/export")
    async def leak_export(thing_id: str) -> None: ...

    @router.get(
        "/things/admin-only.csv", dependencies=[Depends(require_step_up(StepUpCategory.ADMIN))]
    )
    async def wrong_category() -> None: ...

    @router.get("/things/index")
    async def not_an_export() -> None: ...

    @router.post("/things/import.csv")
    async def post_is_not_walked() -> None: ...

    return list(router.routes)


def test_second_walk_flags_each_synthetic_leak_and_nothing_else() -> None:
    routes = _synthetic_routes()
    assert _export_looking_without_exports_step_up(routes) == {
        ("GET", "/things/leak.csv"),
        ("GET", "/things/leak.json"),
        ("GET", "/things/leak.xlsx"),
        ("GET", "/things/leak.gz"),
        ("GET", "/things/leak.zip"),
        ("GET", "/things/leak.pdf"),
        ("GET", "/things/{thing_id}/export"),
        # ADMIN step-up is not EXPORTS step-up: it has to be exempted by name.
        ("GET", "/things/admin-only.csv"),
    }
    # The gated one is seen by the first walk and passes the second.
    assert ("GET", "/things/export.csv") in _export_routes(routes)
    assert ("GET", "/things/export.csv") in _export_looking_get_routes(routes)
