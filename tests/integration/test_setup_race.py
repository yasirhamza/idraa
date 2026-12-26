"""Regression: concurrent POST /setup must mint exactly one org + admin.

The bootstrap guard is a check-then-create: ``_has_any_user`` is read before the
caller's own row is persisted, so two simultaneous POSTs both see count == 0 and
both mint an Organization + ADMIN row. The previous mitigation
(``db.connection(execution_options={"isolation_level": "SERIALIZABLE"})``) does
not protect that window on SQLite — the SQLite dialect's SERIALIZABLE execution
option only emits ``PRAGMA read_uncommitted`` and never starts a write
transaction, so no write lock exists until the first INSERT.

The fix takes an explicit write lock before the check (dialect-guarded: a
no-op UPDATE on SQLite, ``pg_advisory_xact_lock`` on Postgres). This test drives
two real concurrent POSTs through the app on one per-test SQLite file and asserts
the loser is denied with 303 -> / rather than creating a second tenant.
"""

from __future__ import annotations

import asyncio

from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from idraa.models.audit_log import AuditLog
from idraa.models.organization import Organization
from idraa.models.user import User

BASE_FORM = {
    "industry_type": "information",
    "organization_size": "small",
    "password": "pw-12345678",
}


def _setup_form(org_name: str, email: str, full_name: str, token: str) -> dict[str, str]:
    return {
        **BASE_FORM,
        "org_name": org_name,
        "email": email,
        "full_name": full_name,
        "_csrf": token,
    }


async def _race(client: AsyncClient, token: str) -> tuple[int, int]:
    """Two simultaneous /setup POSTs on one CSRF token (validation is stateless)."""
    a, b = await asyncio.gather(
        client.post(
            "/setup",
            data=_setup_form("Race Org A", "a@race.test", "Ada A", token),
            follow_redirects=False,
        ),
        client.post(
            "/setup",
            data=_setup_form("Race Org B", "b@race.test", "Bob B", token),
            follow_redirects=False,
        ),
    )
    return a.status_code, b.status_code


async def test_concurrent_setup_posts_create_one_org_and_one_admin(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Two simultaneous /setup POSTs: exactly one org, one admin, one login audit."""
    # One GET issues the CSRF cookie; CSRF validation is stateless, so the same
    # token authorizes both concurrent POSTs.
    await client.get("/setup")
    token = client.cookies.get("csrf_token")
    assert token, "csrf_token cookie was not issued by GET /setup"

    codes = await _race(client, token)

    # The winner creates (303 -> /); the loser is denied the same way the
    # already-seeded guard denies it (303 -> /), not a 500 and not a second org.
    assert codes == (303, 303), f"race produced {codes}"

    orgs = (await db_session.execute(select(Organization))).scalars().all()
    users = (await db_session.execute(select(User))).scalars().all()
    audits = (await db_session.execute(select(AuditLog))).scalars().all()
    assert len(orgs) == 1, f"the race minted {len(orgs)} organizations: {[o.name for o in orgs]}"
    assert len(users) == 1, f"the race minted {len(users)} admins: {[u.email for u in users]}"
    assert users[0].email in {"a@race.test", "b@race.test"}
    assert users[0].role.value == "admin"
    # Exactly one bootstrap audit trail: org create + user create + login.
    assert sorted(a.action for a in audits) == ["create", "create", "login"]


async def test_setup_stays_blocked_after_the_race(client: AsyncClient) -> None:
    """A third POST after the race is refused by the ordinary seeded guard."""
    await client.get("/setup")
    token = client.cookies.get("csrf_token")
    assert token
    assert await _race(client, token) == (303, 303)

    # Re-GET: CSRFMiddleware binds the token to the session the winner minted,
    # so the pre-race token is now rejected (403) rather than refused as a
    # second bootstrap.
    await client.get("/setup")
    fresh = client.cookies.get("csrf_token")
    assert fresh and fresh != token
    third = await client.post(
        "/setup",
        data=_setup_form("Race Org C", "c@race.test", "Cleo C", fresh),
        follow_redirects=False,
    )
    assert third.status_code == 303
    assert third.headers["location"] == "/"


async def test_seeded_setup_post_does_not_wait_for_the_writer(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Once setup is done, POST /setup only reads: it must not queue behind a writer."""
    from tests.factories import create_org, create_user

    org = await create_org(db_session)
    await create_user(db_session, org, email="seeded@race.test")
    await db_session.commit()
    await client.get("/setup")
    token = client.cookies.get("csrf_token")
    assert token

    await db_session.execute(text("UPDATE users SET id = id WHERE 1 = 0"))  # hold the write lock
    post = asyncio.create_task(
        client.post(
            "/setup",
            data=_setup_form("Late Org", "late@race.test", "Late", token),
            follow_redirects=False,
        )
    )
    try:
        done, _ = await asyncio.wait({post}, timeout=5)
    finally:
        # Release the writer, never cancel the request: cancelling it while SQLite
        # waits for the lock can hang the event loop at teardown.
        await db_session.rollback()
    r = await post
    assert done, "POST /setup waited for the write lock"
    assert r.status_code == 303
    assert r.headers["location"] == "/"
