"""Signed cookies: SHA-256 for new ones, SHA-1 accepted for old session cookies only.

The expected signatures are computed here from ``hashlib`` and ``hmac`` alone, so the
tests pin the construction itself (the HMAC digest AND the key derivation), not the
library's description of it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import uuid
from collections.abc import Callable
from typing import Any

import pytest
from httpx import AsyncClient
from itsdangerous import URLSafeSerializer, URLSafeTimedSerializer

from idraa.config import get_settings
from idraa.services import auth

_ID = uuid.UUID("12345678-1234-4234-8234-123456789abc")


def _signature(salt: str, value: str, digest: Callable[..., Any]) -> str:
    key = digest(salt.encode() + b"signer" + get_settings().session_secret.encode()).digest()
    tag = hmac.new(key, value.encode(), digest).digest()
    return base64.urlsafe_b64encode(tag).rstrip(b"=").decode()


# salt, sign, load (returns None when refused)
_COOKIES: list[tuple[str, Callable[[], str], Callable[[str], object]]] = [
    ("rf-session", lambda: auth.sign_session_id(_ID), auth.unsign_session_id),
    ("rf-mfa-pending", lambda: auth.sign_mfa_pending(_ID), auth.load_mfa_pending),
    (
        "rf-webauthn-challenge",
        lambda: auth.sign_webauthn_challenge("challenge"),
        auth.load_webauthn_challenge,
    ),
    ("rf-totp-pending", lambda: auth.sign_totp_pending("JBSWY3DP"), auth.load_totp_pending),
    (
        "rf-webauthn-stepup",
        lambda: auth.sign_webauthn_stepup_challenge("challenge", _ID),
        lambda token: auth.load_webauthn_stepup_challenge(token, _ID),
    ),
]
_IDS = [salt for salt, _, _ in _COOKIES]


def _resign(token: str, salt: str, digest: Callable[..., Any]) -> str:
    """The same payload (and timestamp), signed as another release would have."""
    value = token.rsplit(".", 1)[0]
    return f"{value}.{_signature(salt, value, digest)}"


@pytest.mark.parametrize(("salt", "sign", "load"), _COOKIES, ids=_IDS)
def test_new_cookie_is_signed_with_sha256_only(
    salt: str, sign: Callable[[], str], load: Callable[[str], object]
) -> None:
    token = sign()
    value, signature = token.rsplit(".", 1)
    assert signature == _signature(salt, value, hashlib.sha256)
    assert load(token) is not None
    # A verifier that knows only the old SHA-1 construction refuses it.
    cls = URLSafeSerializer if salt == "rf-session" else URLSafeTimedSerializer
    ok, _ = cls(get_settings().session_secret, salt=salt).loads_unsafe(token)
    assert ok is False


def test_old_sha1_session_cookie_is_accepted() -> None:
    old = URLSafeSerializer(get_settings().session_secret, salt="rf-session").dumps(str(_ID))
    assert old == _resign(auth.sign_session_id(_ID), "rf-session", hashlib.sha1)
    assert auth.unsign_session_id(old) == _ID


def test_accepted_constructions_are_exactly_these() -> None:
    """The whole accept list: one SHA-1 entry, for the session cookie, and no other scheme."""

    def accepted(
        serializer: URLSafeSerializer | URLSafeTimedSerializer,
    ) -> list[tuple[object, str, bytes]]:
        return [(u.digest_method, u.key_derivation, u.salt) for u in serializer.iter_unsigners()]

    assert accepted(auth._serializer()) == [
        (hashlib.sha256, "django-concat", b"rf-session"),
        (hashlib.sha1, "django-concat", b"rf-session"),
    ]
    factories = {
        "rf-mfa-pending": auth._mfa_pending_serializer,
        "rf-webauthn-challenge": auth._webauthn_challenge_serializer,
        "rf-totp-pending": auth._totp_pending_serializer,
        "rf-webauthn-stepup": auth._webauthn_stepup_serializer,
    }
    assert list(factories) == _IDS[1:]
    for salt, factory in factories.items():
        assert accepted(factory()) == [(hashlib.sha256, "django-concat", salt.encode())]


@pytest.mark.parametrize(("salt", "sign", "load"), _COOKIES[1:], ids=_IDS[1:])
def test_short_lived_cookies_have_no_sha1_fallback(
    salt: str, sign: Callable[[], str], load: Callable[[str], object]
) -> None:
    assert load(_resign(sign(), salt, hashlib.sha1)) is None


@pytest.mark.parametrize("digest", [hashlib.sha256, hashlib.sha1], ids=["sha256", "sha1"])
def test_tampered_session_cookie_is_refused(digest: Callable[..., Any]) -> None:
    token = _resign(auth.sign_session_id(_ID), "rf-session", digest)
    assert auth.unsign_session_id(token) == _ID
    value, signature = token.rsplit(".", 1)
    other = auth.sign_session_id(uuid.uuid4()).rsplit(".", 1)[0]
    assert auth.unsign_session_id(f"{other}.{signature}") is None
    flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
    assert auth.unsign_session_id(f"{value}.{flipped}") is None
    assert auth.unsign_session_id(f"{value}.{signature[:-4]}") is None
    assert auth.unsign_session_id(f"{value}.") is None


@pytest.mark.parametrize("digest", [hashlib.sha256, hashlib.sha1], ids=["sha256", "sha1"])
@pytest.mark.parametrize(("signed_for", "used_as"), [(a, b) for a in _IDS for b in _IDS if a != b])
def test_salts_still_separate_purposes(
    signed_for: str, used_as: str, digest: Callable[..., Any]
) -> None:
    """A signature made for one purpose never verifies for another, with either digest."""
    _, sign, load = _COOKIES[_IDS.index(used_as)]
    # The payload the target loader expects, signed under the other purpose's key.
    assert load(_resign(sign(), signed_for, digest)) is None


async def test_old_session_cookie_keeps_a_live_session_signed_in(
    admin_client: AsyncClient,
) -> None:
    current = admin_client.cookies.get(auth.SESSION_COOKIE)
    assert current is not None
    admin_client.cookies.delete(auth.SESSION_COOKIE)
    assert (await admin_client.get("/account/security")).status_code in (302, 303, 307, 401)

    old = _resign(current, "rf-session", hashlib.sha1)
    admin_client.cookies.set(auth.SESSION_COOKIE, old)
    page = await admin_client.get("/account/security", follow_redirects=False)
    assert page.status_code == 200
    # Its CSRF token is bound to the cookie value, so a form on that page works too.
    token = admin_client.cookies.get("csrf_token")
    assert token is not None
    r = await admin_client.post("/auth/step-up/passkey/options", headers={"X-CSRF-Token": token})
    assert r.json()["error"] == "no passkeys enrolled"
