"""Password hashing + signed-cookie session helpers."""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

from itsdangerous import BadData, URLSafeSerializer, URLSafeTimedSerializer
from passlib.context import CryptContext
from passlib.exc import UnknownHashError
from sqlalchemy import case, delete, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value
from starlette.responses import Response

from idraa.config import get_settings
from idraa.models.session import AuthSession
from idraa.models.user import User

_pwd_ctx = CryptContext(schemes=["argon2"], deprecated="auto")

SESSION_COOKIE = "idraa_session"
SESSION_TTL = timedelta(days=14)

_T = TypeVar("_T")

# A3: dedicated Argon2 pool. Argon2 must NOT share the default event-loop
# executor that run_executor's Monte-Carlo computes (up to ~10 concurrent) +
# report renderers use — a login must never queue behind a ~36s run compute, and
# an auth flood must never starve runs. Sized by config against the actual VM
# (Settings.argon2_max_threads). LAZY singleton (mirrors db.py's
# get_engine/_get_sessionmaker) so importing this module carries no settings
# dependency and the configured size is read after the app/test env is set.
_HASH_POOL: ThreadPoolExecutor | None = None


def _get_hash_pool() -> ThreadPoolExecutor:
    global _HASH_POOL
    if _HASH_POOL is None:
        _HASH_POOL = ThreadPoolExecutor(
            max_workers=get_settings().argon2_max_threads, thread_name_prefix="argon2"
        )
    return _HASH_POOL


async def _hash_offload(fn: Callable[..., _T], *args: object) -> _T:
    """Run a CPU-bound Argon2 callable on the dedicated pool, off the event loop.

    NB: run_in_executor does NOT copy contextvars (unlike asyncio.to_thread).
    Harmless for the current callables (verify_password / _match_recovery_code /
    hash_recovery_code read no contextvars); a future offloaded fn that needs a
    request-scoped contextvar (e.g. a correlation id) must copy it in explicitly.
    """
    return await asyncio.get_running_loop().run_in_executor(_get_hash_pool(), fn, *args)


def hash_password(plain: str) -> str:
    return _pwd_ctx.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return _pwd_ctx.verify(plain, hashed)
    except UnknownHashError:
        return False


# Pre-computed at import time so wrong-username paths still pay the Argon2 cost.
# Not a real secret — it's hashed once at import, never used as a credential.
_DUMMY_PW_HASH = hash_password("unused-enumeration-blocker")


async def verify_user_password(user: User | None, plain: str) -> bool:
    """Timing-safe password check, Argon2 offloaded to the dedicated pool.

    Always runs exactly one Argon2 verify — offloaded in BOTH branches so
    "user does not exist" and "wrong password" take the same wall-clock time
    (anti-enumeration) AND the CPU-bound hash never blocks the single uvicorn
    event loop (A3). Return False for a missing, inactive, or wrong-password user.
    """
    if user is None or not user.is_active:
        await _hash_offload(verify_password, plain, _DUMMY_PW_HASH)
        return False
    return await _hash_offload(verify_password, plain, user.password_hash)


# Every signed cookie uses SHA-256. itsdangerous applies digest_method to both the
# HMAC and the per-salt key derivation (django-concat); its default is SHA-1.
_SIGNER_KWARGS: dict[str, Any] = {"digest_method": hashlib.sha256}

# Verify-only: accepts a SESSION cookie signed before the move to SHA-256, so an
# upgrade signs nobody out. New cookies are never signed with it. A session ends at
# most SESSION_TTL (14 days) after login, however much it is used, so this can go 14
# days after a release that signs with SHA-1 LAST served requests; a rollback to one
# restarts the count (idraa#351). The short-lived cookies below have no fallback on
# purpose: they live 5 or 10 minutes, and one in flight during the upgrade takes the
# normal "expired" path, where the user starts that one step again.
_SESSION_SHA1_FALLBACK: dict[str, Any] = {"digest_method": hashlib.sha1}


# Salt convention: every signed-payload type MUST use a distinct salt. Reusing
# "rf-session" for a password-reset or email-confirm signer would mean a leaked
# reset link is a valid session cookie. New types get their own salt:
# "rf-reset", "rf-email-confirm", "rf-csv-export", etc.
def _serializer() -> URLSafeSerializer:
    return URLSafeSerializer(
        get_settings().session_secret,
        salt="rf-session",
        signer_kwargs=_SIGNER_KWARGS,
        fallback_signers=[_SESSION_SHA1_FALLBACK],
    )


def _timed_serializer(salt: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(
        get_settings().session_secret, salt=salt, signer_kwargs=_SIGNER_KWARGS
    )


def sign_session_id(session_id: uuid.UUID) -> str:
    return _serializer().dumps(str(session_id))


def unsign_session_id(signed: str) -> uuid.UUID | None:
    try:
        raw: str = _serializer().loads(signed)
    except BadData:
        return None
    try:
        return uuid.UUID(raw)
    except ValueError:
        return None


# --- Short-lived signed MFA tokens. Each type gets its OWN salt (see the
# salt-convention note above _serializer) so a leaked/expired token of one
# kind can never validate as another. Timed (not plain) serializers, since
# these represent an in-progress login/enrollment step that must expire. ---
def _mfa_pending_serializer() -> URLSafeTimedSerializer:
    return _timed_serializer("rf-mfa-pending")


def sign_mfa_pending(user_id: uuid.UUID) -> str:
    return _mfa_pending_serializer().dumps(str(user_id))


def load_mfa_pending(token: str, max_age: int = 300) -> uuid.UUID | None:
    try:
        raw: str = _mfa_pending_serializer().loads(token, max_age=max_age)
    except BadData:
        return None
    try:
        return uuid.UUID(raw)
    except ValueError:
        return None


# Shared TTL for every WebAuthn challenge (login + step-up + registration):
# cookie max_age on both setters, the `max_age=` default on both loaders, AND
# the single-use claim's expires_at window in services/webauthn_challenge.py
# (consume_challenge). One constant so the three can never drift apart
# (advisory GHSA-46jj-823j-mjj9 B5 plan-gate A2/S6).
WEBAUTHN_CHALLENGE_MAX_AGE = 300


def _webauthn_challenge_serializer() -> URLSafeTimedSerializer:
    return _timed_serializer("rf-webauthn-challenge")


def sign_webauthn_challenge(challenge_b64url: str) -> str:
    return _webauthn_challenge_serializer().dumps(challenge_b64url)


def load_webauthn_challenge(token: str, max_age: int = WEBAUTHN_CHALLENGE_MAX_AGE) -> str | None:
    try:
        value: str = _webauthn_challenge_serializer().loads(token, max_age=max_age)
    except BadData:
        return None
    return value


def _totp_pending_serializer() -> URLSafeTimedSerializer:
    return _timed_serializer("rf-totp-pending")


def sign_totp_pending(secret: str) -> str:
    return _totp_pending_serializer().dumps(secret)


def load_totp_pending(token: str, max_age: int = 600) -> str | None:
    try:
        value: str = _totp_pending_serializer().loads(token, max_age=max_age)
    except BadData:
        return None
    return value


# --- Short-lived MFA cookie helpers (DRY: one place derives the secure flag,
# mirroring set_session_cookie — plan-gate: prevents a missed secure= flag). ---
def _secure() -> bool:
    return get_settings().environment == "prod"


def set_mfa_pending_cookie(response: Response, user_id: uuid.UUID) -> None:
    response.set_cookie(
        "rf_mfa_pending",
        sign_mfa_pending(user_id),
        max_age=300,
        httponly=True,
        samesite="lax",
        secure=_secure(),
        path="/",
    )


def clear_mfa_pending_cookie(response: Response) -> None:
    response.delete_cookie("rf_mfa_pending", path="/")


def set_webauthn_challenge_cookie(response: Response, challenge_b64url: str) -> None:
    response.set_cookie(
        "rf_webauthn_challenge",
        sign_webauthn_challenge(challenge_b64url),
        max_age=WEBAUTHN_CHALLENGE_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=_secure(),
        path="/",
    )


def clear_webauthn_challenge_cookie(response: Response) -> None:
    response.delete_cookie("rf_webauthn_challenge", path="/")


def set_totp_pending_cookie(response: Response, secret: str) -> None:
    response.set_cookie(
        "rf_totp_pending",
        sign_totp_pending(secret),
        max_age=600,
        httponly=True,
        samesite="lax",
        secure=_secure(),
        path="/",
    )


def clear_totp_pending_cookie(response: Response) -> None:
    response.delete_cookie("rf_totp_pending", path="/")


# --- Step-up WebAuthn challenge: DISTINCT salt + cookie from the login/
# registration ceremony (P2 plan-gate Sec-N1). Same payload shape, different
# PURPOSE: a challenge minted for the anonymous login ceremony must never
# validate for an authenticated step-up re-verify, per the salt convention
# above _serializer.
#
# S8 (advisory GHSA-46jj-823j-mjj9, rev 3 N2-N4): the payload additionally
# binds the CURRENT AuthSession id, so a captured step-up ceremony cannot be
# replayed to stamp a different (stolen) session of the same user — the
# loader returns the challenge only when the bound session id matches. ---
def _webauthn_stepup_serializer() -> URLSafeTimedSerializer:
    return _timed_serializer("rf-webauthn-stepup")


def sign_webauthn_stepup_challenge(challenge_b64url: str, session_id: uuid.UUID) -> str:
    return _webauthn_stepup_serializer().dumps({"c": challenge_b64url, "s": session_id.hex})


def load_webauthn_stepup_challenge(
    token: str, session_id: uuid.UUID | None, max_age: int = WEBAUTHN_CHALLENGE_MAX_AGE
) -> str | None:
    """Return the signed challenge iff it is bound to ``session_id``.

    ``session_id=None`` (no live session at verify time) rejects BEFORE any
    comparison. An old-format cookie — a plain signed string, as minted
    before this session-binding shipped — decodes to a ``str``, not a
    ``dict``, and loads as ``None`` rather than raising (no TypeError/500 on
    a pre-deploy cookie still in flight).
    """
    if session_id is None:
        return None
    try:
        value = _webauthn_stepup_serializer().loads(token, max_age=max_age)
    except BadData:
        return None
    if not isinstance(value, dict):
        return None
    challenge, sid = value.get("c"), value.get("s")
    if not isinstance(challenge, str) or not isinstance(sid, str):
        return None
    if sid != session_id.hex:
        return None
    return challenge


def set_webauthn_stepup_challenge_cookie(
    response: Response, challenge_b64url: str, session_id: uuid.UUID
) -> None:
    response.set_cookie(
        "rf_webauthn_stepup",
        sign_webauthn_stepup_challenge(challenge_b64url, session_id),
        max_age=WEBAUTHN_CHALLENGE_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=_secure(),
        path="/",
    )


def clear_webauthn_stepup_challenge_cookie(response: Response) -> None:
    response.delete_cookie("rf_webauthn_stepup", path="/")


async def create_session(db: AsyncSession, user_id: uuid.UUID, ip: str | None) -> AuthSession:
    now = datetime.now(UTC)
    # Invariant: load_active_session assumes expires_at is UTC-aware (see auth.py
    # tz-reattach comment). Guard the only current write path so naive datetimes
    # can never land in the column.
    assert now.tzinfo is UTC, "create_session must persist UTC-aware datetimes"  # noqa: S101
    sess = AuthSession(
        id=uuid.uuid4(),
        user_id=user_id,
        created_at=now,
        last_seen_at=now,
        expires_at=now + SESSION_TTL,
        ip_address=ip,
        reauthenticated_at=now,  # login IS a re-auth (design §Step-up)
    )
    db.add(sess)
    return sess


def set_session_cookie(response: Response, session_id: uuid.UUID) -> None:
    """Attach a signed idraa_session cookie to the outgoing response.

    CSRF invariant (GHSA-46jj-823j-mjj9 B4): CSRF tokens are bound to this
    cookie's value, so a response that sets (or clears) it must be a redirect
    or JSON — never a rendered form, whose token would be bound to the
    pre-change session. The next GET re-mints a matching token.

    Mirrors CSRFMiddleware's precedent: Secure is gated on environment=="prod"
    because dev/test use http:// where a Secure cookie would be silently dropped.
    samesite="lax" permits login-via-external-link (OAuth, email-confirm flows)
    to carry the cookie; httponly=True blocks JS from reading it; path="/" so
    the cookie applies to every path including the ones that will carry
    authenticated API calls in later phases.
    """
    settings = get_settings()
    response.set_cookie(
        SESSION_COOKIE,
        sign_session_id(session_id),
        httponly=True,
        samesite="lax",
        secure=(settings.environment == "prod"),
        max_age=int(SESSION_TTL.total_seconds()),
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    """Expire the idraa_session cookie on the outgoing response.

    Same CSRF invariant as ``set_session_cookie``: redirect or JSON only.

    Mirrors set_session_cookie's attribute set: Starlette's delete_cookie
    echoes `path` and nothing else by default; browsers may treat a mismatch
    on other attributes (SameSite, Secure) as a non-matching cookie and
    leave the original in place. Future subdomain / cross-origin
    deployments make this stricter — encode every attribute once here.
    """
    settings = get_settings()
    response.delete_cookie(
        SESSION_COOKIE,
        path="/",
        samesite="lax",
        secure=(settings.environment == "prod"),
        httponly=True,
    )


async def load_active_session(db: AsyncSession, session_id: uuid.UUID) -> AuthSession | None:
    sess = await db.get(AuthSession, session_id)
    if sess is None:
        return None
    # SQLite's aiosqlite driver strips tzinfo on DateTime(timezone=True) columns
    # when a row is first read by a session that did NOT originate it (cross-engine
    # / cross-connection read). Our write path always stores UTC-aware datetimes
    # via create_session, so a naive value here is known to be UTC — re-attach
    # tzinfo before comparing rather than crashing on
    # "can't compare offset-naive and offset-aware datetimes". Postgres is
    # unaffected (its timestamptz column carries UTC through the driver).
    expires_at = sess.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    if expires_at <= datetime.now(UTC):
        return None
    return sess


# --- Minimal login throttle (idraa#81 slice, plan-gate B1). Per-account only
# (no per-IP dimension yet — full idraa#81 management UI/admin unlock/per-IP
# throttle stays P3). ---
def is_locked(user: User) -> bool:
    lu = user.locked_until
    if lu is None:
        return False
    if lu.tzinfo is None:  # aiosqlite may strip tzinfo on cross-connection read
        lu = lu.replace(tzinfo=UTC)
    return lu > datetime.now(UTC)


async def register_failed_login(db: AsyncSession, user: User) -> None:
    """Atomically count a failed attempt and lock the account at the threshold.

    DB-side ``failed_login_count + 1`` (never a Python-computed value) so N
    concurrent misses each count — the same lost-update fix as the recovery-code
    burn (B6). Correctness comes from the atomic increment under the row/write
    lock, NOT from the reflect mechanic. ``RETURNING`` + ``set_committed_value``
    (under ``synchronize_session=False``) reflects the authoritative values onto
    ``user`` as COMMITTED (clean) state, so callers' immediate reads
    (``_FAILED_LOGIN_AUDIT_CAP``, ``is_locked``) are correct without a redundant
    blind ``UPDATE`` at flush and without leaving a dirty-state landmine.
    """
    settings = get_settings()
    max_failed = settings.auth_max_failed_logins
    new_count = User.failed_login_count + 1  # SQL expression
    values: dict[str, object] = {"failed_login_count": new_count}
    if max_failed:  # 0 disables lockout (existing convention)
        lock_at = datetime.now(UTC) + timedelta(seconds=settings.auth_lockout_seconds)
        # Set the lock only when the NEW count crosses the threshold; otherwise
        # keep whatever is there (a no-op self-write on sub-threshold misses).
        # Re-locking on a past-threshold miss matches the prior behavior; callers
        # gate on `not is_locked`, so it only recurs within one concurrent burst.
        values["locked_until"] = case((new_count >= max_failed, lock_at), else_=User.locked_until)
    row = (
        await db.execute(
            update(User)
            .where(User.id == user.id)
            .values(**values)
            .returning(User.failed_login_count, User.locked_until)
            .execution_options(synchronize_session=False)
        )
    ).one_or_none()
    if row is None:
        # User row deleted concurrently (admin delete mid-failed-login). The
        # attempt simply doesn't count — don't turn a failed login into a 500.
        return
    set_committed_value(user, "failed_login_count", row.failed_login_count)
    # NB: on SQLite, RETURNING hands back a tz-NAIVE locked_until. Only is_locked()
    # consumes user.locked_until (it re-attaches UTC) — do NOT add a naive-vs-aware
    # comparison elsewhere without re-attaching, or it raises TypeError.
    set_committed_value(user, "locked_until", row.locked_until)


def reset_login_throttle(user: User) -> None:
    user.failed_login_count = 0
    user.locked_until = None


def is_step_up_fresh(sess: AuthSession, *, max_age: int | None = None) -> bool:
    """True when the session's last re-auth is inside the step-up window.

    ``max_age`` defaults to the effective window; max_age == 0 disables
    step-up (operator opt-out, mirrors auth_max_failed_logins). A caller that
    must never be disarmed passes an explicit positive ``max_age`` (B1). A
    NULL reauthenticated_at (pre-P2 row) is stale — fail closed, the user
    re-verifies once and gets stamped.
    """
    from idraa.services.security_settings import effective_step_up_window

    if max_age is None:
        max_age = effective_step_up_window()
    if max_age == 0:
        return True
    ra = sess.reauthenticated_at
    if ra is None:
        return False
    if ra.tzinfo is None:  # aiosqlite may strip tzinfo on cross-connection read
        ra = ra.replace(tzinfo=UTC)
    return datetime.now(UTC) - ra <= timedelta(seconds=max_age)


async def load_user_by_email(db: AsyncSession, email: str) -> User | None:
    # Normalize email: lowercase + strip whitespace. Trailing spaces from form
    # input would otherwise false-mismatch the (organization_id, email) unique
    # constraint at insert time and the equality lookup here.
    result = await db.execute(select(User).where(User.email == email.lower().strip()))
    return result.scalars().first()


async def revoke_user_sessions(db: AsyncSession, user_id: uuid.UUID) -> int:
    """Delete every AuthSession row for user_id (idraa#80 L13). Returns count.

    Effective immediately: SessionMiddleware resolves the cookie against the
    DB on every request, so a deleted row means the very next request is
    anonymous. Callers audit `user.sessions_revoked` with the count.
    """
    result: CursorResult[Any] = await db.execute(  # type: ignore[assignment]
        delete(AuthSession).where(AuthSession.user_id == user_id)
    )
    return int(result.rowcount or 0)
