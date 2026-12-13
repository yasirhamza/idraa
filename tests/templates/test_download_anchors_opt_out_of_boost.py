"""Template guard: a literal ``<a>`` that downloads a file opts out of ``hx-boost`` (#310).

``base.html`` sets ``<body hx-boost="true">``, so HTMX fetches every anchor
click via AJAX and swaps the response into the page. A download route replies
``Content-Disposition: attachment``; a boosted click never reaches the
browser's download handling, so the file's bytes render as text. Each download
anchor must carry ``hx-boost="false"``.

``tests/integration/test_download_links_not_boosted.py`` renders pages and
checks the links the shared macros emit. This guard instead reads every
template and checks the hand-written ``<a ...>`` tags, which no macro covers
(the import pages' template/sample links were boosted that way).

How a download anchor is recognised (a proxy, stated so a miss is explainable):

- its ``href`` (Jinja expressions replaced by a placeholder, query string and
  fragment dropped) matches a GET route of the live route table that is a
  download: a path ending in a file extension (``.csv`` ``.json`` ``.xlsx``
  ``.pdf`` ``.gz`` ``.zip``) or one of ``_EXTENSIONLESS_DOWNLOAD_ROUTES``; or
- the tag carries a ``download`` attribute.

Limit: an ``href`` that is entirely a Jinja expression (the ``data_table``
export button) cannot be resolved here; the integration guard renders it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from fastapi.routing import APIRoute

import idraa
from idraa.app import app

_TEMPLATES = Path(idraa.__file__).resolve().parent / "templates"

_DOWNLOAD_SUFFIXES = (".csv", ".json", ".xlsx", ".pdf", ".gz", ".zip")

# Download routes whose path has no file extension (the filename comes from the
# Content-Disposition header). Pinned against the route table below so an entry
# cannot go stale silently.
_EXTENSIONLESS_DOWNLOAD_ROUTES = (
    "/library/entries/{entry_id}/export",
    "/library/export",
    "/reports/run/{run_id}",
    "/scenarios/export",
    "/scenarios/{scenario_id}/export",
)

# Literal download anchors known to exist. The scan must see every one of these,
# so the guard cannot pass because the scan quietly stopped finding anchors.
_KNOWN_LITERAL_DOWNLOAD_ANCHORS = frozenset(
    {
        ("library/import.html", "/library/import/template.json"),
        ("runs/components/control_ledger.html", "/runs/_X_/control-matrix.csv"),
        ("scenarios/import.html", "/scenarios/import/sample.json"),
        ("scenarios/import.html", "/scenarios/import/template.csv"),
    }
)

_PLACEHOLDER = "_X_"
_JINJA_COMMENT = re.compile(r"\{#.*?#\}", re.DOTALL)
_JINJA_EXPR = re.compile(r"\{\{.*?\}\}", re.DOTALL)
_JINJA_STMT = re.compile(r"\{%.*?%\}", re.DOTALL)
_ANCHOR = re.compile(r"<a\b[^>]*>", re.IGNORECASE)
_HREF = re.compile(r"""\bhref\s*=\s*(["'])(.*?)\1""", re.IGNORECASE | re.DOTALL)
_DOWNLOAD_ATTR = re.compile(r"\sdownload(?=[\s=>/])", re.IGNORECASE)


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


def _get_paths() -> set[str]:
    return {r.path for r in _flatten(app.routes) if "GET" in (r.methods or ())}


def _route_regex(path: str) -> re.Pattern[str]:
    """``/runs/{run_id}/x.csv`` -> a full-match regex; ``{param}`` is one segment."""
    parts = ["[^/]+" if s.startswith("{") else re.escape(s) for s in path.split("/")]
    return re.compile("/".join(parts))


def _download_route_patterns() -> list[re.Pattern[str]]:
    paths = _get_paths()
    by_extension = {p for p in paths if p.lower().endswith(_DOWNLOAD_SUFFIXES)}
    return [_route_regex(p) for p in sorted(by_extension | set(_EXTENSIONLESS_DOWNLOAD_ROUTES))]


def _strip_jinja(source: str) -> str:
    """Drop comments and statements (an ``{% if %}`` may sit inside a tag and
    holds a ``>``), and replace expressions with a path-segment placeholder."""
    source = _JINJA_COMMENT.sub("", source)
    source = _JINJA_STMT.sub(" ", source)
    return _JINJA_EXPR.sub(_PLACEHOLDER, source)


def _href_path(tag: str) -> str | None:
    m = _HREF.search(tag)
    if m is None:
        return None
    path = re.split(r"[?#]", m.group(2), maxsplit=1)[0]
    return path if path.startswith("/") else None


def _download_anchors() -> list[tuple[str, str, str]]:
    """``(template, href path, opening tag)`` for every download anchor."""
    patterns = _download_route_patterns()
    found: list[tuple[str, str, str]] = []
    for template in sorted(_TEMPLATES.rglob("*.html")):
        rel = template.relative_to(_TEMPLATES).as_posix()
        for tag in _ANCHOR.findall(_strip_jinja(template.read_text(encoding="utf-8"))):
            href = _href_path(tag)
            is_download = _DOWNLOAD_ATTR.search(tag) is not None or (
                href is not None and any(p.fullmatch(href) for p in patterns)
            )
            if is_download:
                found.append((rel, href or "", tag))
    return found


def test_extensionless_download_routes_are_live_get_routes() -> None:
    missing = sorted(set(_EXTENSIONLESS_DOWNLOAD_ROUTES) - _get_paths())
    assert missing == [], f"stale _EXTENSIONLESS_DOWNLOAD_ROUTES entries: {missing}"


def test_download_route_patterns_cover_the_import_templates() -> None:
    """The routes the import pages link to are found by the extension rule."""
    patterns = _download_route_patterns()
    for href in (
        "/scenarios/import/template.csv",
        "/scenarios/import/sample.json",
        "/library/import/template.json",
        "/runs/_X_/samples.csv.gz",
    ):
        assert any(p.fullmatch(href) for p in patterns), href
    # Page routes must not be mistaken for downloads.
    for href in ("/scenarios/import", "/library/import", "/scenarios", "/runs/_X_"):
        assert not any(p.fullmatch(href) for p in patterns), href


def test_scan_sees_the_known_literal_download_anchors() -> None:
    seen = {(rel, href) for rel, href, _tag in _download_anchors()}
    missing = sorted(_KNOWN_LITERAL_DOWNLOAD_ANCHORS - seen)
    assert missing == [], f"the scan no longer finds known download anchors: {missing}"


def test_every_download_anchor_in_every_template_opts_out_of_boost() -> None:
    offenders = [
        f"{rel}: {href or '(download attribute)'}: {' '.join(tag.split())}"
        for rel, href, tag in _download_anchors()
        if 'hx-boost="false"' not in tag
    ]
    assert offenders == [], (
        'download anchors missing hx-boost="false" (a boosted click swaps the file '
        "body into the page instead of downloading it):\n  " + "\n  ".join(offenders)
    )
