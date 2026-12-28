"""Step-up ("sudo mode") challenge + verify routes (P2).

GET /auth/step-up renders the challenge; POST /auth/step-up/verify accepts a
TOTP code or recovery code for strong-factor users, or the account password
for users with NO strong factor yet. Password is NEVER offered to a
strong-factor account — that would collapse step-up assurance to
knowledge-only, which is exactly what a phished-password attacker holds.
The factor-less password path also prevents an enrollment deadlock: the
enrollment endpoints are themselves step-up-gated.

On success the CURRENT AuthSession.reauthenticated_at is stamped and the
user is 303'd back to `next`. Interrupted POST actions are NOT replayed —
the user re-triggers them inside the fresh window.

Passkey step-up is the ceremony pair /auth/step-up/passkey/* (Task 2).
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Body, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from idraa.app import templates
from idraa.models._types import now_utc
from idraa.models.enums import WebAuthnChallengePurpose
from idraa.models.mfa import WebAuthnCredential
from idraa.models.session import AuthSession
from idraa.models.user import User
from idraa.routes.deps import (
    audit_client_ip,
    client_ip,
    current_session,
    get_db,
    require_user,
    resolve_throttle_source,
    safe_next,
)
from idraa.services import webauthn_service
from idraa.services.audit import AuditWriter
from idraa.services.auth import (
    clear_webauthn_stepup_challenge_cookie,
    is_locked,
    load_webauthn_stepup_challenge,
    register_failed_login,
    reset_login_throttle,
    set_webauthn_stepup_challenge_cookie,
    verify_user_password,
)
from idraa.services.login_throttle import is_ip_blocked, register_failed_source
from idraa.services.mfa_enrollment import user_has_strong_factor
from idraa.services.second_factor import verify_totp_or_recovery
from idraa.services.webauthn_challenge import audit_replay_once, consume_challenge

router = APIRouter()


async def _challenge_context(
    db: AsyncSession, user: User, next_url: str, error: str | None
) -> dict[str, object]:
    passkey_count = await db.scalar(
        select(func.count())
        .select_from(WebAuthnCredential)
        .where(WebAuthnCredential.user_id == user.id)
    )
    return {
        "current_user": user,
        "error": error,
        "next": next_url,
        "has_strong_factor": await user_has_strong_factor(db, user.id),
        "has_passkeys": bool(passkey_count),
    }


@router.get("/auth/step-up", response_class=HTMLResponse)
async def step_up_get(
    request: Request,
    next: str | None = None,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
) -> HTMLResponse:
    ctx = await _challenge_context(db, user, safe_next(next), error=None)
    return templates.TemplateResponse(request, "auth/step_up.html", ctx)


@router.post("/auth/step-up/verify")
async def step_up_verify(
    request: Request,
    code: str = Form(default="", max_length=32),
    password: str = Form(default="", max_length=1024),
    next: str | None = Form(default=None, max_length=2048),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
    sess: AuthSession | None = Depends(current_session),
) -> Response:
    target = safe_next(next)
    # Rebind BOTH state objects into THIS handler's db session before any
    # mutation (P1 detached-instance convention — see routes/mfa.py).
    user = await db.get(User, user.id) or user  # org-scope: ok — own session's user.id
    live_sess = await db.get(AuthSession, sess.id) if sess is not None else None
    if live_sess is None:
        return RedirectResponse("/login", status_code=303)

    async def _render_error() -> Response:
        # ONE generic body for wrong-code, wrong-password, AND locked —
        # no lockout oracle (mirrors /login's anti-enumeration posture).
        ctx = await _challenge_context(db, user, target, error="Invalid code or password")
        return templates.TemplateResponse(request, "auth/step_up.html", ctx, status_code=400)

    async def _fail() -> Response:
        await AuditWriter(db).log(
            organization_id=user.organization_id,
            entity_type="user",
            entity_id=user.id,
            action="user.step_up_failed",
            changes={},
            user_id=user.id,
            ip_address=client_ip(request),
        )
        await register_failed_login(db, user)
        if is_locked(user):  # this miss just tripped the lock -> audit
            await AuditWriter(db).log(
                organization_id=user.organization_id,
                entity_type="user",
                entity_id=user.id,
                action="user.login_locked_out",
                changes={},
                user_id=user.id,
                ip_address=client_ip(request),
            )
        return await _render_error()

    if is_locked(user):
        # Already locked: generic bounce with NO audit row and NO counter
        # bump — mirrors /login/mfa's locked short-circuit. Auditing here
        # would let a hostile session-holder grow the append-only audit_log
        # without bound (plan-gate Sec-N3; the 2026-06-29 outage was
        # SQLite-volume exhaustion).
        return await _render_error()

    method: str | None = None
    if await user_has_strong_factor(db, user.id):
        if code:
            method = await verify_totp_or_recovery(db, user, code, ip_address=client_ip(request))
        # NOTE: password deliberately ignored for strong-factor accounts.
    elif password and await verify_user_password(user, password):
        method = "password"

    if method is None:
        return await _fail()

    reset_login_throttle(user)
    live_sess.reauthenticated_at = now_utc()
    await AuditWriter(db).log(
        organization_id=user.organization_id,
        entity_type="session",
        entity_id=live_sess.id,
        action="user.step_up",
        changes={"method": method},
        user_id=user.id,
        ip_address=client_ip(request),
    )
    return RedirectResponse(target, status_code=303)


def _json_err(msg: str) -> Response:
    return Response(
        content=json.dumps({"error": msg}), status_code=400, media_type="application/json"
    )


@router.post("/auth/step-up/passkey/options")
async def step_up_passkey_options(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
    sess: AuthSession | None = Depends(current_session),
) -> Response:
    if sess is None:  # S8: nothing to bind the minted challenge to
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    creds = (
        (await db.execute(select(WebAuthnCredential).where(WebAuthnCredential.user_id == user.id)))
        .scalars()
        .all()
    )
    if not creds:
        return _json_err("no passkeys enrolled")
    options_json, challenge = webauthn_service.authentication_options(
        allow_credential_ids=[c.credential_id for c in creds]
    )
    resp = Response(content=options_json, media_type="application/json")
    set_webauthn_stepup_challenge_cookie(resp, challenge, sess.id)
    return resp


@router.post("/auth/step-up/passkey/verify")
async def step_up_passkey_verify(
    request: Request,
    payload: dict[str, Any] = Body(...),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_user),
    sess: AuthSession | None = Depends(current_session),
) -> Response:
    # Sec-N1: per-*source* (surface="stepup", distinct from "login") 429 gate
    # bounds the audit-log write below to a finite rate. A hostile
    # session-holder who has stolen a cookie but not the victim's passkey can
    # otherwise hammer this endpoint forever — each miss is an unconditional
    # audit_log INSERT (Sec-I1's forensic-value design). Deliberately does
    # NOT call register_failed_login (see _audit_failure) — that throttles
    # the ACCOUNT via /login, which would let this same hostile
    # session-holder lock the victim out of /login too, a worse DoS than the
    # audit flood this bounds.
    source = resolve_throttle_source(request, surface="stepup")
    blocked = await is_ip_blocked(db, source)
    if blocked is not None:
        from datetime import UTC, datetime

        retry = str(max(1, int((blocked - datetime.now(UTC)).total_seconds())))
        return Response(
            '{"error":"too_many"}',
            media_type="application/json",
            status_code=429,
            headers={"Retry-After": retry},
        )

    async def _audit_failure(reason: str) -> None:
        # Sec-I1: unknown-credential (hijacker probing with a foreign
        # passkey) and counter (cloned-authenticator signal) are this
        # feature's highest-value forensic events. No register_failed_login
        # for passkey misses — no guessable secret space to throttle
        # (deliberate; matches P1's lockout-exempt passkey login).
        await AuditWriter(db).log(
            organization_id=user.organization_id,
            entity_type="user",
            entity_id=user.id,
            action="user.step_up_failed",
            changes={"method": "passkey", "reason": reason},
            user_id=user.id,
            ip_address=client_ip(request),
        )
        await register_failed_source(db, resolve_throttle_source(request, surface="stepup"))

    signed = request.cookies.get("rf_webauthn_stepup")
    challenge = (
        load_webauthn_stepup_challenge(signed, sess.id if sess is not None else None)
        if signed
        else None
    )
    if challenge is None:
        return _json_err("challenge expired")
    credential = payload.get("credential")
    if not isinstance(credential, dict) or not credential.get("rawId"):
        await _audit_failure("malformed credential")
        return _json_err("malformed credential")
    try:
        raw_id = webauthn_service.parse_raw_id(credential)
    except ValueError:
        await _audit_failure("malformed credential")
        return _json_err("malformed credential")
    # OWNERSHIP CHECK (security invariant #1): only the CURRENT user's
    # credential may satisfy step-up — filter by user_id in the query so
    # another user's passkey is "unknown" before any crypto runs.
    cred = (
        (
            await db.execute(
                select(WebAuthnCredential).where(
                    WebAuthnCredential.credential_id == raw_id,
                    WebAuthnCredential.user_id == user.id,
                )
            )
        )
        .scalars()
        .first()
    )
    if cred is None:
        await _audit_failure("unknown credential")
        return _json_err("unknown credential")
    try:
        new_count = webauthn_service.verify_authentication(
            credential, challenge, cred.public_key, cred.sign_count
        )
    except Exception as exc:  # any bad/tampered assertion -> 400, not 500
        await _audit_failure(f"verification failed: {type(exc).__name__}")
        return _json_err(f"verification failed: {type(exc).__name__}")
    if not webauthn_service.sign_count_ok(cred.sign_count, new_count):
        await _audit_failure("counter")
        return _json_err("counter")
    # S3: claim the challenge BEFORE any ORM mutation (cred.sign_count below
    # is the first mutation). B5 (advisory GHSA-46jj-823j-mjj9): a False here
    # means this exact (assertion, challenge) pair already stamped
    # reauthenticated_at once — reject the replay. First replay writes TWO
    # rows (user.step_up_failed + user.webauthn_challenge_replayed); later
    # replays of the same challenge write one user.step_up_failed row each,
    # bounded by the stepup throttle above (audit_replay_once is guarded to
    # fire at most once per challenge — §11 S1).
    if not await consume_challenge(db, challenge, WebAuthnChallengePurpose.STEPUP):
        await _audit_failure("challenge already used")
        if await audit_replay_once(db, challenge):
            await AuditWriter(db).log(
                organization_id=user.organization_id,
                entity_type="user",
                entity_id=user.id,
                action="user.webauthn_challenge_replayed",
                changes={"surface": "stepup"},
                user_id=user.id,
                ip_address=audit_client_ip(request),
            )
        return _json_err("challenge already used")
    cred.sign_count = new_count
    cred.last_used_at = now_utc()

    user = (
        await db.get(User, user.id) or user
    )  # org-scope: ok — own user.id (rebind before throttle reset)
    live_sess = await db.get(AuthSession, sess.id) if sess is not None else None
    if live_sess is None:
        return _json_err("no session")
    reset_login_throttle(user)
    live_sess.reauthenticated_at = now_utc()
    await AuditWriter(db).log(
        organization_id=user.organization_id,
        entity_type="session",
        entity_id=live_sess.id,
        action="user.step_up",
        changes={"method": "passkey"},
        user_id=user.id,
        ip_address=client_ip(request),
    )
    raw_next = payload.get("next")
    target = safe_next(raw_next if isinstance(raw_next, str) else None)
    resp = Response(content=json.dumps({"next": target}), media_type="application/json")
    clear_webauthn_stepup_challenge_cookie(resp)
    return resp
