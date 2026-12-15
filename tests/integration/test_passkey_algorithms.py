"""Passkey algorithms, end to end over the HTTP routes with real signatures.

New passkeys: ML-DSA first, then Ed25519 and RS256; ES256 refused by the server even
when the client ignores the offer. Existing ES256 passkeys keep signing in and passing
step-up. Nothing here monkeypatches verification; the client side is
``tests/_software_authenticator.py``, not a browser.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from idraa.models.mfa import WebAuthnCredential
from idraa.models.session import AuthSession
from idraa.services.auth import SESSION_COOKIE, unsign_session_id
from tests._software_authenticator import (
    EDDSA,
    ES256,
    ML_DSA_44,
    ML_DSA_65,
    ML_DSA_87,
    RS256,
    SoftwareAuthenticator,
)

ACCEPTED = [ML_DSA_65, ML_DSA_87, ML_DSA_44, EDDSA, RS256]


async def _token(client: AsyncClient, page: str) -> dict[str, str]:
    await client.get(page)
    token = client.cookies.get("csrf_token")
    assert token is not None
    return {"X-CSRF-Token": token}


async def _register(
    client: AsyncClient, device: SoftwareAuthenticator, *, self_attest: bool = False
) -> Response:
    headers = await _token(client, "/account/security")
    options = await client.post("/account/security/passkey/options", headers=headers)
    assert options.status_code == 200
    credential = device.register(options.json(), self_attest=self_attest)
    return await client.post(
        "/account/security/passkey/verify",
        json={"credential": credential, "nickname": "Test device"},
        headers=headers,
    )


async def _login(
    client: AsyncClient, device: SoftwareAuthenticator, *, tamper: bool = False
) -> Response:
    client.cookies.delete(SESSION_COOKIE)
    headers = await _token(client, "/login")
    options = await client.post("/login/passkey/options", headers=headers)
    assert options.status_code == 200
    return await client.post(
        "/login/passkey/verify",
        json={"credential": device.authenticate(options.json(), tamper=tamper)},
        headers=headers,
    )


async def _step_up(
    client: AsyncClient, device: SoftwareAuthenticator, *, tamper: bool = False
) -> Response:
    headers = await _token(client, "/auth/step-up")
    options = await client.post("/auth/step-up/passkey/options", headers=headers)
    assert options.status_code == 200
    return await client.post(
        "/auth/step-up/passkey/verify",
        json={"credential": device.authenticate(options.json(), tamper=tamper), "next": "/"},
        headers=headers,
    )


async def _backdate_session(db: AsyncSession, client: AsyncClient) -> AuthSession:
    signed = client.cookies.get(SESSION_COOKIE)
    assert signed is not None
    session_id = unsign_session_id(signed)
    assert session_id is not None
    sess = await db.get(AuthSession, session_id)
    assert sess is not None
    sess.reauthenticated_at = datetime.now(UTC) - timedelta(hours=1)
    await db.commit()
    return sess


async def _reauth_age(db: AsyncSession, sess: AuthSession) -> timedelta:
    await db.refresh(sess)
    stamp = sess.reauthenticated_at
    assert stamp is not None
    return datetime.now(UTC) - (stamp if stamp.tzinfo else stamp.replace(tzinfo=UTC))


async def _store(
    db: AsyncSession, user_id: uuid.UUID, device: SoftwareAuthenticator, nickname: str
) -> None:
    """A row as an earlier release would have written it."""
    db.add(
        WebAuthnCredential(
            user_id=user_id,
            credential_id=device.credential_id,
            public_key=device.public_key,
            sign_count=0,
            nickname=nickname,
        )
    )
    await db.commit()


async def _count(db: AsyncSession) -> int:
    return (await db.execute(select(func.count()).select_from(WebAuthnCredential))).scalar_one()


async def test_options_route_emits_the_algorithm_list_in_order(admin_client: AsyncClient) -> None:
    headers = await _token(admin_client, "/account/security")
    r = await admin_client.post("/account/security/passkey/options", headers=headers)
    assert [(p["type"], p["alg"]) for p in r.json()["pubKeyCredParams"]] == [
        ("public-key", -49),
        ("public-key", -50),
        ("public-key", -48),
        ("public-key", -8),
        ("public-key", -257),
    ]


@pytest.mark.parametrize("alg", ACCEPTED)
async def test_register_login_and_step_up(
    db_session: AsyncSession, admin_client: AsyncClient, alg: int
) -> None:
    device = SoftwareAuthenticator(alg)

    r = await _register(admin_client, device)
    assert (r.status_code, r.text) == (200, '{"ok":true}')
    stored = (await db_session.execute(select(WebAuthnCredential))).scalars().one()
    assert stored.public_key == device.public_key  # no truncation at any size

    r = await _login(admin_client, device)
    assert (r.status_code, r.text) == (200, '{"next":"/"}')

    sess = await _backdate_session(db_session, admin_client)
    r = await _step_up(admin_client, device)
    assert r.status_code == 200, r.text
    assert await _reauth_age(db_session, sess) < timedelta(minutes=1)


async def test_ml_dsa_self_attestation_is_verified(admin_client: AsyncClient) -> None:
    """Browsers may pass an authenticator's self-attestation through; the largest body we see."""
    r = await _register(admin_client, SoftwareAuthenticator(ML_DSA_87), self_attest=True)
    assert r.status_code == 200, r.text


async def test_no_cookie_carries_credential_sized_data(admin_client: AsyncClient) -> None:
    device = SoftwareAuthenticator(ML_DSA_87)
    assert (await _register(admin_client, device)).status_code == 200
    assert (await _login(admin_client, device)).status_code == 200
    assert max(len(c.value or "") for c in admin_client.cookies.jar) < 512


async def test_es256_registration_is_refused_by_the_server(
    db_session: AsyncSession, admin_client: AsyncClient
) -> None:
    r = await _register(admin_client, SoftwareAuthenticator(ES256))
    assert r.status_code == 400
    error = r.json()["error"]
    assert "algorithm that is not accepted here" in error
    # Some devices save the passkey before the server has refused it.
    assert "delete that one there" in error
    assert "password and an authenticator app" in error
    assert await _count(db_session) == 0


@pytest.mark.parametrize(
    ("alg", "claimed"),
    [(ES256, ML_DSA_65), (ES256, EDDSA), (EDDSA, ML_DSA_65), (ML_DSA_44, ML_DSA_65)],
)
async def test_key_that_does_not_match_its_label_is_refused(
    db_session: AsyncSession, admin_client: AsyncClient, alg: int, claimed: int
) -> None:
    r = await _register(admin_client, SoftwareAuthenticator(alg, claimed_alg=claimed))
    assert r.status_code == 400
    assert r.json()["error"] == "verification failed: InvalidRegistrationResponse"
    assert await _count(db_session) == 0


async def test_stored_es256_passkey_still_logs_in_and_steps_up(
    db_session: AsyncSession, authed_admin: tuple[AsyncClient, uuid.UUID]
) -> None:
    client, _ = authed_admin
    sess = await _backdate_session(db_session, client)
    device = SoftwareAuthenticator(ES256)
    await _store(db_session, sess.user_id, device, "Old phone")

    r = await _login(client, device)
    assert (r.status_code, r.text) == (200, '{"next":"/"}')
    sess = await _backdate_session(db_session, client)
    r = await _step_up(client, device)
    assert r.status_code == 200, r.text
    assert await _reauth_age(db_session, sess) < timedelta(minutes=1)


@pytest.mark.parametrize("alg", [ML_DSA_65, ES256])
async def test_tampered_signature_is_refused(
    db_session: AsyncSession, admin_client: AsyncClient, alg: int
) -> None:
    sess = await _backdate_session(db_session, admin_client)
    device = SoftwareAuthenticator(alg)
    await _store(db_session, sess.user_id, device, "Device")

    r = await _step_up(admin_client, device, tamper=True)
    assert r.status_code == 400
    assert await _reauth_age(db_session, sess) > timedelta(minutes=30)

    r = await _login(admin_client, device, tamper=True)
    assert r.status_code == 400
    assert admin_client.cookies.get(SESSION_COOKIE) is None


async def test_security_page_names_each_algorithm(
    db_session: AsyncSession, admin_client: AsyncClient
) -> None:
    sess = await _backdate_session(db_session, admin_client)
    await _store(db_session, sess.user_id, SoftwareAuthenticator(ML_DSA_65), "New key")
    page = (await admin_client.get("/account/security")).text
    assert "ML-DSA-65" in page
    assert "no longer accepted" not in page

    await _store(db_session, sess.user_id, SoftwareAuthenticator(ES256), "Old phone")
    page = (await admin_client.get("/account/security")).text
    assert "ECDSA P-256 (ES256)" in page
    assert page.count("This passkey still works.") == 1
