"""A ``rawId`` that cannot be decoded is a counted 400, never a 500."""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from idraa.config import get_settings
from idraa.models.audit_log import AuditLog
from tests.integration.test_step_up_passkey import _attach_passkey, _client_session

BAD_RAW_IDS: list[Any] = [5, "é", ["x"], {"a": 1}, True, "A"]


@pytest.mark.parametrize("raw_id", BAD_RAW_IDS, ids=repr)
async def test_login_verify_returns_400(client: AsyncClient, raw_id: Any) -> None:
    await client.get("/login")
    headers = {"X-CSRF-Token": client.cookies.get("csrf_token") or ""}
    assert (await client.post("/login/passkey/options", headers=headers)).status_code == 200
    r = await client.post(
        "/login/passkey/verify", json={"credential": {"rawId": raw_id}}, headers=headers
    )
    assert r.status_code == 400
    assert r.json() == {"error": "malformed credential"}


async def test_login_verify_counts_toward_the_source_throttle(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "trusted_client_ip_header", "X-Test-Client-IP")
    monkeypatch.setattr(get_settings(), "auth_ip_max_failed_logins", 3)
    await client.get("/login")
    headers = {
        "X-CSRF-Token": client.cookies.get("csrf_token") or "",
        "X-Test-Client-IP": "203.0.113.7",
    }
    await client.post("/login/passkey/options", headers=headers)
    codes = [
        (
            await client.post(
                "/login/passkey/verify", json={"credential": {"rawId": "é"}}, headers=headers
            )
        ).status_code
        for _ in range(4)
    ]
    assert codes == [400, 400, 400, 429]


@pytest.mark.parametrize("raw_id", [*BAD_RAW_IDS, None, ""], ids=repr)
async def test_step_up_verify_returns_400_and_is_audited(
    db_session: AsyncSession, admin_client: AsyncClient, raw_id: Any
) -> None:
    sess = await _client_session(db_session, admin_client)
    await _attach_passkey(db_session, sess.user_id)
    await admin_client.get("/auth/step-up")
    headers = {"X-CSRF-Token": admin_client.cookies.get("csrf_token") or ""}
    r = await admin_client.post("/auth/step-up/passkey/options", headers=headers)
    assert r.status_code == 200
    r = await admin_client.post(
        "/auth/step-up/passkey/verify", json={"credential": {"rawId": raw_id}}, headers=headers
    )
    assert r.status_code == 400
    assert r.json() == {"error": "malformed credential"}
    rows = (
        (await db_session.execute(select(AuditLog).where(AuditLog.action == "user.step_up_failed")))
        .scalars()
        .all()
    )
    assert [row.changes["reason"] for row in rows] == ["malformed credential"]
