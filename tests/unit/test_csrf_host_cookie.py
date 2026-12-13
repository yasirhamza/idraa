"""CSRF cookie name per mode (#294): ``__Host-csrf_token`` when cookies are Secure.

A ``__Host-`` cookie can only be set over HTTPS with ``Secure``, ``Path=/`` and
no ``Domain``, so a sibling subdomain or a plain-HTTP response can never plant
or shadow it. Browsers REJECT a ``__Host-`` cookie that lacks ``Secure``, so the
prefix is used only when the middleware's ``secure_cookie`` flag is on (prod);
dev/test over ``http://`` keep the plain ``csrf_token`` name.

These tests drive the real middleware on a minimal Starlette app (the same
shape as ``test_csrf_body_cap.py``). httpx never sends a ``Secure`` cookie over
``http://``, so the secure-mode tests use an ``https://`` base_url.
"""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from idraa.middleware.csrf import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    CSRF_HOST_COOKIE_NAME,
    CSRFMiddleware,
    csrf_binding,
    derive_csrf_key,
    generate_csrf_token,
)

SECRET = "x" * 32
SESSION_COOKIE = "idraa_session"
LEGACY = "csrf_token"
HOST = "__Host-csrf_token"


def _build_app(*, secure_cookie: bool) -> Starlette:
    async def ok(request):
        return PlainTextResponse("ok")

    app = Starlette(routes=[Route("/x", ok, methods=["GET", "POST"])])
    app.add_middleware(
        CSRFMiddleware,
        secret=SECRET,
        secure_cookie=secure_cookie,
        session_cookie_name=SESSION_COOKIE,
    )
    return app


def _anon_token() -> str:
    """A freshly signed token valid under the anon binding (no session cookie)."""
    from starlette.requests import Request

    binding = csrf_binding(Request({"type": "http", "headers": []}), SESSION_COOKIE)
    return generate_csrf_token(derive_csrf_key(SECRET), binding)


def _client(app: Starlette, *, scheme: str) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url=f"{scheme}://t")


def _set_cookie_named(headers: list[str], name: str) -> str | None:
    return next((h for h in headers if h.startswith(f"{name}=")), None)


def test_cookie_name_constants() -> None:
    assert CSRF_COOKIE_NAME == LEGACY
    assert CSRF_HOST_COOKIE_NAME == HOST


# --- secure mode: the cookie is named __Host-csrf_token ---


@pytest.mark.asyncio
async def test_secure_get_sets_host_prefixed_cookie_with_required_attributes() -> None:
    async with _client(_build_app(secure_cookie=True), scheme="https") as c:
        r = await c.get("/x")
    assert r.status_code == 200
    set_cookies = r.headers.get_list("set-cookie")
    host = _set_cookie_named(set_cookies, HOST)
    assert host is not None, f"{HOST} not in Set-Cookie: {set_cookies}"
    low = host.lower()
    # The attributes a browser demands of a __Host- cookie, plus our own.
    assert "; secure" in low
    assert "path=/" in low
    assert "samesite=strict" in low
    assert "domain" not in low
    # Double-submit: JS must still be able to read it.
    assert "httponly" not in low
    # No cookie named exactly csrf_token is minted in secure mode.
    assert _set_cookie_named(set_cookies, LEGACY) is None, set_cookies


@pytest.mark.asyncio
async def test_secure_post_with_host_cookie_and_matching_header_passes() -> None:
    async with _client(_build_app(secure_cookie=True), scheme="https") as c:
        await c.get("/x")
        token = c.cookies.get(HOST)
        assert token
        r = await c.post("/x", headers={CSRF_HEADER_NAME: token})
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_secure_post_with_host_cookie_and_matching_form_field_passes() -> None:
    async with _client(_build_app(secure_cookie=True), scheme="https") as c:
        await c.get("/x")
        token = c.cookies.get(HOST)
        assert token
        r = await c.post("/x", data={"_csrf": token})
    assert r.status_code == 200


# --- secure mode: NO fallback read of the legacy name ---


@pytest.mark.asyncio
async def test_secure_post_with_valid_token_only_under_legacy_name_is_403() -> None:
    """A browser holding only the old ``csrf_token`` cookie is treated exactly
    like one with no cookie, even though the token itself is validly signed."""
    token = _anon_token()
    async with _client(_build_app(secure_cookie=True), scheme="https") as c:
        r = await c.post(
            "/x",
            headers={"Cookie": f"{LEGACY}={token}", CSRF_HEADER_NAME: token},
        )
    assert r.status_code == 403
    # The "cookie missing" 403 must not mint (rev 3 Sec-N1): no Set-Cookie at all.
    assert r.headers.get_list("set-cookie") == []


@pytest.mark.asyncio
async def test_secure_post_with_legacy_cookie_form_field_is_403() -> None:
    token = _anon_token()
    async with _client(_build_app(secure_cookie=True), scheme="https") as c:
        r = await c.post("/x", headers={"Cookie": f"{LEGACY}={token}"}, data={"_csrf": token})
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_secure_hx_post_with_legacy_cookie_only_gets_hx_refresh() -> None:
    token = _anon_token()
    async with _client(_build_app(secure_cookie=True), scheme="https") as c:
        r = await c.post(
            "/x",
            headers={
                "Cookie": f"{LEGACY}={token}",
                CSRF_HEADER_NAME: token,
                "HX-Request": "true",
            },
        )
    assert r.status_code == 403
    assert r.headers.get("HX-Refresh") == "true"


@pytest.mark.asyncio
async def test_secure_get_with_legacy_cookie_mints_host_cookie_and_expires_legacy() -> None:
    """The one-time migration: a GET from a browser holding only the old cookie
    gets the new cookie minted AND the old one expired."""
    token = _anon_token()
    async with _client(_build_app(secure_cookie=True), scheme="https") as c:
        r = await c.get("/x", headers={"Cookie": f"{LEGACY}={token}"})
    assert r.status_code == 200
    set_cookies = r.headers.get_list("set-cookie")
    assert _set_cookie_named(set_cookies, HOST) is not None, set_cookies
    legacy = _set_cookie_named(set_cookies, LEGACY)
    assert legacy is not None, f"legacy cookie not expired: {set_cookies}"
    low = legacy.lower()
    assert "max-age=0" in low
    assert "path=/" in low


# --- secure mode: a planted legacy cookie does not affect verification ---


@pytest.mark.asyncio
async def test_planted_legacy_cookie_does_not_affect_host_cookie_verification() -> None:
    planted = _anon_token()  # validly signed, but a DIFFERENT token
    async with _client(_build_app(secure_cookie=True), scheme="https") as c:
        await c.get("/x")
        host_token = c.cookies.get(HOST)
        assert host_token and host_token != planted
        r = await c.post(
            "/x",
            headers={
                "Cookie": f"{HOST}={host_token}; {LEGACY}={planted}",
                CSRF_HEADER_NAME: host_token,
            },
        )
    assert r.status_code == 200
    # The stale legacy cookie is expired on the (non-403) response.
    set_cookies = r.headers.get_list("set-cookie")
    legacy = _set_cookie_named(set_cookies, LEGACY)
    assert legacy is not None, f"legacy cookie not expired: {set_cookies}"
    assert "max-age=0" in legacy.lower()
    # The host cookie was already valid, so it is not re-minted.
    assert _set_cookie_named(set_cookies, HOST) is None, set_cookies


@pytest.mark.asyncio
async def test_planted_legacy_token_cannot_satisfy_the_double_submit() -> None:
    """Submitting the planted legacy token against the host cookie is a mismatch."""
    planted = _anon_token()
    async with _client(_build_app(secure_cookie=True), scheme="https") as c:
        await c.get("/x")
        host_token = c.cookies.get(HOST)
        assert host_token
        r = await c.post(
            "/x",
            headers={
                "Cookie": f"{HOST}={host_token}; {LEGACY}={planted}",
                CSRF_HEADER_NAME: planted,
            },
        )
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_secure_request_without_legacy_cookie_sends_no_expiry() -> None:
    async with _client(_build_app(secure_cookie=True), scheme="https") as c:
        await c.get("/x")
        r2 = await c.get("/x")  # host cookie already held, no legacy cookie
    assert r2.headers.get_list("set-cookie") == []


# --- non-secure mode (dev/test over http): the name is unchanged ---


@pytest.mark.asyncio
async def test_non_secure_get_still_names_the_cookie_csrf_token() -> None:
    async with _client(_build_app(secure_cookie=False), scheme="http") as c:
        r = await c.get("/x")
    set_cookies = r.headers.get_list("set-cookie")
    assert _set_cookie_named(set_cookies, LEGACY) is not None, set_cookies
    assert _set_cookie_named(set_cookies, HOST) is None, set_cookies
    assert "; secure" not in set_cookies[0].lower()


@pytest.mark.asyncio
async def test_non_secure_post_round_trips_and_never_touches_host_name() -> None:
    async with _client(_build_app(secure_cookie=False), scheme="http") as c:
        await c.get("/x")
        token = c.cookies.get(LEGACY)
        assert token
        r = await c.post("/x", headers={CSRF_HEADER_NAME: token})
        assert r.status_code == 200
        # No expiry directive in non-secure mode: csrf_token IS the live cookie.
        assert r.headers.get_list("set-cookie") == []
        # A token carried only under the __Host- name is not read in non-secure mode.
        r2 = await c.post(
            "/x",
            headers={"Cookie": f"{HOST}={token}", CSRF_HEADER_NAME: token},
        )
    assert r2.status_code == 403
