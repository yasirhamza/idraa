"""UAT basic-auth pre-gate middleware (Phase 1.5.5).

The outermost auth layer of the hosted UAT runtime (only the framing guard is outside). When
``UAT_BASIC_AUTH_PASSWORD`` is set in the env (platform secrets in production
UAT), every request without a valid ``Authorization: Basic`` header is
rejected with 401 — except the exact paths in ``EXEMPT_PATHS``:
``/healthz`` (the platform health probe runs credential-less; a 401 would
loop the deploy) and the enumerated PWA install assets (browser install pipelines
fetch manifest/icons/worker in credentials modes that may omit HTTP-auth
entries — see the EXEMPT_PATHS comment).

When the password is unset (dev, test, local docker), this middleware is
a no-op: the existing inner stack (setup_guard → SecurityHeaders → CSRF
→ Session → EnrollmentGuard → MaintenanceBadgeCount) handles the request normally.

The pre-gate is layered on top of the app's existing /login session
auth; compromise of the edge credential does not equal compromise of
the app. Single shared credential per Q3 / Q5 of the design doc.
"""

from __future__ import annotations

import base64
import binascii
import secrets
from collections.abc import Awaitable, Callable

from starlette.requests import Request
from starlette.responses import Response

from idraa.config import get_settings
from idraa.middleware.security_headers import security_header_map

EXEMPT_PATHS = frozenset(
    {
        "/healthz",
        # PWA install assets (M0.1, UAT 2026-07-21): browser install
        # pipelines fetch the manifest/icons/worker in credentials modes
        # that may omit HTTP-auth entries (Samsung Internet's installer
        # 401s behind the gate and refuses install). These are public
        # brand assets — name + logo tiles + a no-op worker — exposing
        # them leaks nothing. EXACT paths only, no prefixes: the gate's
        # bypass surface must stay enumerable.
        "/sw.js",
        "/static/manifest.webmanifest",
        "/static/icons/icon-192.png",
        "/static/icons/icon-512.png",
        "/static/icons/icon-maskable-512.png",
        "/static/icons/apple-touch-icon.png",
    }
)

DispatchFn = Callable[[Request], Awaitable[Response]]
MiddlewareFn = Callable[[Request, DispatchFn], Awaitable[Response]]


def uat_basic_auth_factory(
    *, user: str | None = None, password: str | None = None, enable_hsts: bool | None = None
) -> MiddlewareFn:
    """Build the basic-auth middleware function.

    If ``user`` or ``password`` is None, the corresponding ``Settings`` field
    (env ``UAT_BASIC_AUTH_USER`` / ``UAT_BASIC_AUTH_PASSWORD``) is used, so the
    prod boot validator hardens it like the other secrets (advisory C6).
    Tests pass explicit values; production reads env via platform secrets.

    This layer sits OUTSIDE ``SecurityHeadersMiddleware``, so its own 401 would
    carry none of the app's security headers. It therefore stamps the same
    header map (``security_header_map``) on the 401 it produces. HSTS follows
    ``enable_hsts``, which defaults to the rule ``create_app`` gives
    ``SecurityHeadersMiddleware`` (``settings.environment == "prod"``).
    Responses it lets through are decorated by the inner
    ``SecurityHeadersMiddleware`` as before.
    """
    settings = get_settings()
    eff_hsts = enable_hsts if enable_hsts is not None else settings.environment == "prod"
    unauthorized_headers = {
        **security_header_map(eff_hsts),
        "WWW-Authenticate": 'Basic realm="Idraa UAT"',
    }
    eff_user = user if user is not None else settings.uat_basic_auth_user
    eff_password = password if password is not None else settings.uat_basic_auth_password

    async def uat_basic_auth(request: Request, call_next: DispatchFn) -> Response:
        # Health-probe exemption is unconditional: the platform health probe
        # runs without credentials, and a 401 there would loop the deploy.
        # Read-only verbs ONLY (S-2): every exempt path serves a GET-only asset today; the
        # method guard keeps a future POST handler on one of these paths from
        # silently inheriting an unauthenticated write.
        if request.url.path in EXEMPT_PATHS and request.method in {"GET", "HEAD"}:
            return await call_next(request)
        # No password configured = middleware is a no-op (dev/test).
        if not eff_password:
            return await call_next(request)
        # Empty-string user is a misconfiguration trap: the comparison would
        # let any caller through with empty user + correct password. Fail
        # closed before parsing the header.
        if not eff_user:
            return _unauthorized(unauthorized_headers)
        if not _check_auth(
            request.headers.get("authorization", ""),
            expected_user=eff_user,
            expected_password=eff_password,
        ):
            return _unauthorized(unauthorized_headers)
        return await call_next(request)

    return uat_basic_auth


def _unauthorized(headers: dict[str, str]) -> Response:
    return Response(content="UAT auth required", status_code=401, headers=headers)


def _check_auth(header: str, *, expected_user: str, expected_password: str) -> bool:
    """Validate an ``Authorization: Basic ...`` header in constant time.

    secrets.compare_digest mitigates timing-leak attacks on the credential
    comparison. A naive ``==`` would short-circuit on the first mismatched
    byte and leak length/prefix information over the network.

    Both compares MUST run on every attempt. The naive form
    ``compare_digest(u, eu) and compare_digest(p, ep)`` short-circuits on
    user-mismatch — leaving observable timing differences for "wrong user"
    vs "wrong password". Assigning each compare to a bool first and AND-ing
    at the end ensures both calls run unconditionally.
    """
    # Scheme prefix check is space-only by design. RFC 7235 §2.1 permits
    # any LWS between scheme and credentials, but no real client (browser
    # or curl) emits a tab here, and accepting tabs broadens the parsing
    # surface unnecessarily. If a non-conforming client matters later,
    # widen this check + add a tab-separator test.
    if not header.lower().startswith("basic "):
        return False
    encoded = header.split(" ", 1)[1].strip()
    # .strip() handles `Basic  <payload>` (double space) — split on first
    # space leaves leading whitespace which strip removes.
    try:
        decoded = base64.b64decode(encoded.encode("ascii"), validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    if ":" not in decoded:
        return False
    # partition (not split) so passwords containing `:` survive intact —
    # `user:pass:word` → user="user", password="pass:word".
    user, _, password = decoded.partition(":")
    # Compare bytes: compare_digest raises TypeError on non-ASCII str operands,
    # which would surface as an unauthenticated 500 instead of the 401.
    ok_user = secrets.compare_digest(user.encode("utf-8"), expected_user.encode("utf-8"))
    ok_password = secrets.compare_digest(
        password.encode("utf-8"), expected_password.encode("utf-8")
    )
    return ok_user and ok_password
