"""Permanent guard: the threat model names every middleware the app really installs.

``tests/unit/test_app_middleware_order.py::test_middleware_wire_order`` pins the stack's
class list and order. It cannot tell whether ``docs/security/threat-model.md`` still talks
about each layer. The 2026-08-05 re-audit found a whole boundary (the UAT pre-gate) missing
from the document, so this guard fails when a name from the real ``app.user_middleware`` is
not in a backticked code span of the document's prose:

* the class name of every entry (``RequestFramingMiddleware``, ``SessionMiddleware``, ...);
* for the function-style entries Starlette wraps in ``BaseHTTPMiddleware``
  (``app.middleware("http")`` decorators), the dispatch function's name as well
  (``uat_basic_auth``, ``setup_guard``), because the class name alone is the same for both.

Fenced blocks do not count (the section 1 diagram lists the stack without backticks, and a
name that appears only there is not a documented boundary). What this checks is that each
middleware is NAMED, not that the document's analysis of it is adequate: that stays the
quarterly re-audit's scope (``threat-model.md`` section 13).
"""

from __future__ import annotations

import pathlib
import re
from collections.abc import Awaitable, Callable
from typing import cast

from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response
from starlette.types import ASGIApp, Receive, Scope, Send

from idraa.app import create_app

_DOC = (
    pathlib.Path(__file__).resolve().parent.parent.parent / "docs" / "security" / "threat-model.md"
)

_FENCE = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)
_CODE_SPAN = re.compile(r"`([^`\n]+)`")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def middleware_names(app: Starlette) -> list[str]:
    """Class names, plus the dispatch function name of each function-style entry."""
    names: list[str] = []
    for entry in app.user_middleware:
        names.append(cast(type, entry.cls).__name__)
        dispatch = entry.kwargs.get("dispatch")
        if dispatch is not None:
            names.append(cast(Callable[..., object], dispatch).__name__)
    return names


def backticked_identifiers(markdown: str) -> set[str]:
    """Every identifier inside a backticked code span of the prose (fenced blocks removed)."""
    prose = _FENCE.sub("", markdown)
    found: set[str] = set()
    for span in _CODE_SPAN.findall(prose):
        found.update(_IDENT.findall(span))
    return found


def names_missing_from(markdown: str, names: list[str]) -> list[str]:
    documented = backticked_identifiers(markdown)
    return sorted({n for n in names if n not in documented})


def test_threat_model_names_every_installed_middleware() -> None:
    names = middleware_names(create_app())
    missing = names_missing_from(_DOC.read_text(encoding="utf-8"), names)
    assert missing == [], (
        f"docs/security/threat-model.md does not name these installed middleware in backticks: "
        f"{missing}. Add the layer to the section 1 request-path sentence and give it a boundary "
        "analysis (or a one-line reason it carries none)."
    )


def test_the_real_stack_is_enumerated_with_its_dispatch_names() -> None:
    """Guards the guard: the extractor must see the layers it is meant to check."""
    names = middleware_names(create_app())
    for expected in (
        "RequestFramingMiddleware",
        "uat_basic_auth",
        "setup_guard",
        "SecurityHeadersMiddleware",
        "CSRFMiddleware",
        "SessionMiddleware",
        "EnrollmentGuardMiddleware",
        "MaintenanceBadgeCountMiddleware",
    ):
        assert expected in names, (expected, names)


# --- mutation tests ----------------------------------------------------------------------
class _NewShinyMiddleware:
    """A pure-ASGI middleware added after ``create_app()`` (only ever registered, never run)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.app(scope, receive, send)


def test_a_new_class_middleware_makes_the_check_fail() -> None:
    app = create_app()
    app.add_middleware(_NewShinyMiddleware)
    names = middleware_names(app)
    assert "_NewShinyMiddleware" in names
    missing = names_missing_from(_DOC.read_text(encoding="utf-8"), names)
    assert missing == ["_NewShinyMiddleware"]


def test_a_new_function_middleware_is_caught_by_its_dispatch_name() -> None:
    app = create_app()

    @app.middleware("http")
    async def brand_new_gate(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        return await call_next(request)

    names = middleware_names(app)
    assert "brand_new_gate" in names
    assert BaseHTTPMiddleware.__name__ in names  # the class name alone cannot name it
    missing = names_missing_from(_DOC.read_text(encoding="utf-8"), names)
    assert missing == ["brand_new_gate"]


def test_only_backticked_prose_counts() -> None:
    names = ["AlphaMiddleware"]
    assert names_missing_from("The `AlphaMiddleware` layer.", names) == []
    assert names_missing_from("The `AlphaMiddleware.dispatch` method.", names) == []
    # Not in backticks.
    assert names_missing_from("The AlphaMiddleware layer.", names) == names
    # Only inside a fenced block.
    fenced = "text\n\n```\n`AlphaMiddleware`\n```\n\nmore text"
    assert names_missing_from(fenced, names) == names
    # A longer identifier does not satisfy a shorter name, nor the reverse.
    assert names_missing_from("The `AlphaMiddlewareExtra` layer.", names) == names
    assert names_missing_from("The `Alpha` layer.", names) == names
