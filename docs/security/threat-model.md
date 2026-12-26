# Idraa threat model

This document maps the trust boundaries in `src/idraa/` + `fair_cam/` and its
Fly.io deployment, and runs a STRIDE pass over each. Since 2026-12-18 it also covers
the path by which code reaches that deployment (§11b). It is the artifact the
security-auditor persona (`CLAUDE.md` → Review ceremony) consults and updates
at milestone PR-gates and whenever a change touches a boundary listed below.

**Scope.** The application and its own deployment. Not in scope: the
FAIR-methodology sense of "threat modeling" — i.e. how Idraa helps *users*
characterize threats in their own risk scenarios (MITRE ATT&CK crosswalk,
Threat/Asset/Method/Effect scenario taxonomy). That's a product feature, not
an app-security artifact, and isn't covered here.

**Status.** Drafted 2026-08-05 from a live code sweep (not carried forward
from an earlier doc — none existed). **First full re-audit 2026-08-05, second
2026-10-23, third 2026-12-26** — each time every file:line citation was re-opened and every
counting claim re-derived against the tree by three parallel reviewers, with
corrections to this document applied in one consolidated pass (see §13 for what the first caught
and why the periodic pass exists). Every claim below cites a file:line as of
the latest re-audit; re-verify before trusting an old citation, per the
project's own "point-in-time observation" convention.

## 1. System overview

```
Internet ──TLS (ends at the Fly edge)──▶ Fly.io edge/proxy ──(B1)── trusted client-IP header (Fly secret) or XFF hop-count
   │  HTTP, port 8000 only — no other port published (operators reach the VM over Fly's private ssh: §3 factor reset)
   ▼
Idraa FastAPI process (single VM: performance / 2 cpu / 4096mb, fly.toml:91-94)
   │  Request path, outermost first: all 8 middleware (LIFO-registered, app.py:1231-1295), then
   │  per-route dependencies (step-up resolves before role on every gated route); [ ] = no letter.
   │  B0/B3 reject before B2's session lookup; [setup_guard] still reads the user count first.
   ├─ RequestFramingMiddleware (outermost, pure ASGI) ──(B1)── ambiguous framing refused (desync defence)
   ├─ uat_basic_auth (UAT-hosted only) ──(B0)── no credential ↔ shared HTTP Basic credential
   ├─ [setup_guard] — no user yet → 307 /setup, the first-run admin claim (§3; allowlist §6)
   ├─ [SecurityHeadersMiddleware] — CSP, X-Frame-Options, nosniff, HSTS (prod) on responses from below
   ├─ CSRFMiddleware ──(B3)── state-changing request ↔ verified-origin request
   ├─ SessionMiddleware (ASGI-wide, before routing) ──(B2)── unauth ↔ authenticated
   ├─ EnrollmentGuardMiddleware ──(B4)── authenticated ↔ MFA-enrolled
   ├─ [MaintenanceBadgeCountMiddleware] (innermost) — navbar count only, no access decision
   ├─ require_step_up dependency ──(B5)── authenticated ↔ freshly-reauthenticated
   ├─ require_role dependency ──(B6)── role tier (viewer/analyst/reviewer/admin)
   ├─ organization_id scoping ──(B7)── org boundary (single-org today, schema-ready)
   ├─ Jinja2 template rendering ──(B8)── user data as template *variable*, never *source*
   ├─ file import/export paths ──(B9)── external file content ↔ internal data model
   └─ Monte Carlo run executor ──(B10)── request ↔ shared-VM compute/memory budget
   │
   ▼
SQLite (Fly volume, /data/riskflow.db) — local to the VM, not network-reachable
```

The eight middleware, outermost first, are `RequestFramingMiddleware`, `uat_basic_auth`,
`setup_guard`, `SecurityHeadersMiddleware`, `CSRFMiddleware`, `SessionMiddleware`,
`EnrollmentGuardMiddleware` and `MaintenanceBadgeCountMiddleware`; `uat_basic_auth` and
`setup_guard` are function-style layers Starlette wraps in `BaseHTTPMiddleware`, so they are
named by their dispatch functions. `tests/arch/test_threat_model_names_every_middleware.py`
fails when an installed middleware (its class name, or its dispatch name for those two) is not
named in backticks in this document's prose.

Eleven labeled boundaries (B0–B10), each taken in turn below under a STRIDE
pass. **S**poofing / **T**ampering / **R**epudiation / **I**nformation
disclosure / **D**enial of service / **E**levation of privilege — only the
rows with a real control or a real residual risk are listed per boundary;
blank categories means "not a meaningfully distinct risk at this boundary;
covered by another boundary's row."

A twelfth boundary, B11, is not on the request path and is not in the diagram: the
development and release path from the developer machine through the repository to the
deployment (§11b).

## 2. B1 — Public internet ↔ Fly edge

- **S**: `request.client.host` is **never** trusted for a security decision
  (`routes/deps.py:62-69,98-99`): behind the edge it is the proxy hop unless
  `FORWARDED_ALLOW_IPS` is set (a `*` makes it an attacker-chosen XFF entry). Two opt-in
  strategies: a Fly-secret header (`trusted_client_ip_header`, `fly.toml:27-31`) or an N-hop XFF
  walk (`trusted_proxy_count`, `config.py:390-397`). Both unset → the per-IP throttle no-ops rather than
  trusting a spoofable value (`routes/deps.py:120-130`); audit logging falls back to
  best-effort `request.client` instead (`routes/deps.py:133-154`) — a deliberate
  forensic-vs-security-critical asymmetry.
- **T (request smuggling / desync, 2026-09)**: the back-end parser
  (uvicorn + httptools) rejects every classic gadget (dual CL, CL.TE, TE.CL,
  obfuscated TE, bare LF — advisory GHSA-46jj-823j-mjj9 dynamic pass). The
  two shapes it accepted — a body on GET/HEAD/OPTIONS and
  `Transfer-Encoding` on HTTP/1.0 — are gadgets only if the Fly edge frames
  them differently, which cannot be tested locally. The outermost
  `RequestFramingMiddleware` (`middleware/request_framing.py:33-49`) refuses
  both with 400 and any method outside GET/HEAD/POST/PUT/PATCH/DELETE/OPTIONS
  with 405 + `Allow`, always with `Connection: close` (`middleware/request_framing.py:78-82`), before any other layer reads the
  request. Live uvicorn probe: GET+body with a pipelined second request →
  one 400, connection closed, the pipelined request never runs; pinned by
  `tests/unit/test_request_framing.py`.
- **I (C5, 2026-09)**: `/healthz` is exempt from the B0 pre-gate and the
  setup guard, so it is liveness-only — `{"status": "ok"}`, no version and no
  security-settings state (`app.py:1427-1435`). The idraa#107 cache-state
  signal renders on the admin-only `/settings/security` page instead.
- **D**: boot-time warning fires in prod if the per-IP login throttle is
  enabled with no trust strategy configured (`app.py:1076-1093`) — misconfig is
  loud, not silent.
- Gap: `fly.toml:4` comments that it's "read on every `fly deploy` (run by
  `.github/workflows/uat-deploy.yml`)" — that workflow does not exist in
  `.github/workflows/` (only `ci.yml`, `dependency-review.yml`). Deploys
  actually run through `./scripts/fly` per project convention; the comment is
  stale, as is line 5's "bootstrap workflow". Low severity (comment, not behavior) — worth a follow-up cleanup.

## 2a. B0 — UAT basic-auth pre-gate (hosted UAT only)

**Omitted from the original 2026-08-05 sweep** — caught by the 2026-08-05
full-doc re-audit. This is the app's outermost **authentication** layer (only
the B1 request-framing guard sits outside it, since 2026-09)
(`middleware/uat_basic_auth.py`, wired at `app.py:1289`; confirmed order
`app.py:1231-1295`) — outside even `setup_guard` (which carries no boundary
letter of its own; see §6), the security headers (so it stamps the same header map on its own 401s, HSTS included in prod; pinned by `tests/integration/test_uat_basic_auth.py` and `tests/integration/test_security_headers.py`), B3's CSRF and B2's session auth. A single
shared HTTP Basic credential gating the hosted UAT
deployment, layered ON TOP of the app's normal `/login` session auth (compromising
the edge credential does not equal compromising the app, per the module
docstring).

- **S/E**: when `UAT_BASIC_AUTH_PASSWORD` is unset (dev/test/local docker),
  the middleware is a pure no-op (`uat_basic_auth.py:93-94`) — this boundary
  doesn't exist outside the hosted UAT runtime. When set, every request
  without a valid `Authorization: Basic` header 401s
  (`_check_auth`, `uat_basic_auth.py:115-153`), except the exact paths in
  `EXEMPT_PATHS` (`uat_basic_auth.py:34-49` — `/healthz` plus enumerated PWA install assets),
  and only for `GET`/`HEAD` on those paths (`uat_basic_auth.py:90`) — a guard against a future
  POST handler on one of those paths silently inheriting an unauthenticated
  write.
- **T (misconfiguration)**: an empty-string `user` with a real password set
  fails closed rather than matching any caller (`uat_basic_auth.py:98-99`,
  explicit trap comment).
- **S (weak credential, C6, 2026-09)**: the credential is read from
  `Settings.uat_basic_auth_user` / `uat_basic_auth_password`
  (`config.py:351-352`), not straight from `os.environ`, so it gets boot
  hardening like `SESSION_SECRET`: in prod an enabled pre-gate needs a 16+
  character password, a non-empty user and password ≠ user
  (`_check_uat_basic_auth_hardening`, `config.py:502-527`), else the app
  refuses to boot. Unset stays allowed (self-hosted, no pre-gate).
- **S (timing)**: `secrets.compare_digest` on both user and password,
  assigned to locals and AND-ed at the end rather than short-circuited
  (`uat_basic_auth.py:149-153`) — the docstring explains the short-circuit
  form would leak "wrong user" vs. "wrong password" via response timing.
- **Residual risk**: single shared credential (not per-user), by design for a UAT gate —
  compromise exposes the instance only to the inner (still-intact) session auth. Guesses are not
  throttled and leave only uvicorn's access line, so the strength is C6's 16-character floor.
  Its *presence* and *position* are pinned by
  `tests/unit/test_app_middleware_order.py::test_middleware_wire_order`,
  which asserts the 8-element `app.user_middleware` class list (framing guard
  outermost) and, because `uat_basic_auth` and `setup_guard` are both
  `BaseHTTPMiddleware`, their dispatch names at indices 1–2
  (that test's last assertion), so removing, reordering or swapping them fails;
  a same-named replacement would still pass.
  That THIS DOCUMENT still names every middleware of the real stack is checked by
  `tests/arch/test_threat_model_names_every_middleware.py` (named, not analysed; see §12 item 6).

## 3. B2 — Unauthenticated ↔ authenticated (session)

- **S/T**: session cookie `idraa_session`, `itsdangerous.URLSafeSerializer`
  signed (`services/auth.py:28,93-138`) with HMAC-SHA256 (since 2026-12; the short-lived MFA,
  WebAuthn and TOTP cookies likewise). A session cookie that an earlier release signed with
  HMAC-SHA1 is still accepted, so an upgrade signs nobody out: verify only, session salt only,
  removable 14 days after a release that signs with SHA-1 last served requests, counted again
  from any rollback (#351). Cookie attributes —
  `httponly`, `samesite=lax`, `secure` in prod — set in `set_session_cookie`
  (`services/auth.py:340-364`). `SessionMiddleware.dispatch` (`middleware/session.py:33-64`)
  unsigns and loads `AuthSession`+`User` before any route runs, ASGI-wide —
  cannot be bypassed per-route (verified while checking B8/HTMX below: every
  fragment handler still resolves through the same dependency graph).
  Absolute 14-day TTL, does not slide (`services/auth.py:29,321-337,388-404`).
  **CSRF depends on this cookie value never changing mid-session** (GHSA-46jj-823j-mjj9 B4
  binding, §4): today it is a timestamp-free `URLSafeSerializer` signature and
  `SessionMiddleware` never re-issues it. A future sliding re-sign or rotation
  would invalidate every open page's forms (one 403 + reload each) — design it
  with that in mind.
- **S** (credential stuffing): Argon2 password hashing with a precomputed dummy hash, so
  a nonexistent/inactive user pays the same single verify (`_DUMMY_PW_HASH`/`verify_user_password`,
  `services/auth.py:76-90`); a known user's miss also writes the lockout UPDATE and C2 audit row
  (unmeasured timing gap; ≤5 samples per lockout window by default). **A3 (2026-08-15):** the Argon2
  verify — BOTH the real and the dummy branch — now runs via `_hash_offload` on
  a DEDICATED, config-sized `ThreadPoolExecutor` (`_get_hash_pool`,
  `services/auth.py:40-60`; `Settings.argon2_max_threads`, `config.py:367`), isolated
  from the default executor that Monte-Carlo run computes saturate (§10). This
  keeps the single event loop non-blocking (was a measured 13.7× head-of-line
  block) while preserving the timing-equal anti-enumeration property (both
  branches offloaded identically, exactly one verify each). Hashing a NEW password (`/setup`,
  the admin invite) is not offloaded: one Argon2 hash on the event loop, on first-run setup
  and on a step-up-gated admin route only.
- **S (weak or shared secrets at boot)**: the app refuses to boot with the checked-in default
  `SESSION_SECRET` in any environment but `test`, and in `prod` with one under 32 characters
  (`config.py:463-499`). In `prod` it also refuses a missing, short (under 32) or
  `SESSION_SECRET`-equal `MFA_ENCRYPTION_KEY` (`config.py:574-622`; dev and test fall back to
  deriving the TOTP key from `SESSION_SECRET` when it is unset), and a `localhost` RP-ID or an origin that is not https or not on
  the RP-ID's host (`config.py:531-571`). The pre-gate credential has its own boot check (§2a).
- **D/brute-force**: two independent DB-backed throttles — per-account lockout (5 attempts/900s,
  `config.py:355-356`; `services/auth.py:410-460`; a store error fails the request) and per-source
  `LoginAttempt` (20/900s/900s, `config.py:401-403`; fail-open, `services/login_throttle.py`).
  `/login` and `/login/mfa` apply both, passkey login only per-source; step-up code/password verify
  only per-account (`routes/step_up.py:124`), step-up passkey only per-source (`routes/step_up.py:217,245`).
  An admin can clear a per-account lockout early (`POST /users/{user_id}/unlock`,
  `routes/users.py:556-586`: ADMIN role and step-up, org-scoped, audited `user.login_unlocked`);
  per-source blocks are not cleared and expire on their own.
  **Both counters are now atomic (2026-08-15).** The per-account counter
  (`register_failed_login`) was a non-atomic read-modify-write that lost
  increments under concurrency (~1 of 5 retained); it now does a guarded
  `UPDATE users SET failed_login_count = failed_login_count + 1` with a `CASE`
  lock and `RETURNING` (reflected via `set_committed_value`), so N concurrent
  misses each count and the lock trips at the true threshold — matching the
  per-source throttle's `ON CONFLICT ... failed_count + 1` atomicity. Closes §12
  gap #8. Side benefit: the `user.login_locked_out` audit, which the lossy
  counter could silently suppress (threshold never crossed under a burst), now
  fires reliably.
- **E**: MFA — TOTP (pyotp, single-use-per-step replay guard,
  `services/totp.py:21-55`) and WebAuthn/passkeys
  (`services/webauthn_service.py:176-246`) both live. **Passkey algorithms (2026-12):** new
  passkeys must use an algorithm on the application's own list (`REGISTRATION_ALGORITHMS`: ML-DSA-65,
  ML-DSA-87, ML-DSA-44, Ed25519, RS256). The list is the offer and the server-side check, so a
  client that ignores the offer and returns ES256 gets a 400; a key that does not load, or is not
  of the type its COSE `alg` names, is refused too. Login and step-up take the algorithm from the
  STORED key, never from the request, and have no allow-list, so ES256 passkeys registered
  earlier keep working. No policy value requires a passkey specifically (`mfa_policy` is
  `required` or `optional`, and an authenticator app satisfies `required`), so a device without
  an accepted algorithm does not lock its user out. Residual, usability only: some clients are
  reported to ignore the offer and save an ES256 passkey before the server refuses it; that
  passkey is unknown to the server, cannot sign in, and the refusal message says to delete it.
  Every registration options call lists all of the user's credentials in `excludeCredentials`, so a conforming
  client stops before it replaces a working one; a client that ignored that list too could
  replace it, and the user would sign in with password and second factor. **WebAuthn challenge
  single-use (advisory GHSA-46jj-823j-mjj9 B5, 2026-09):** challenges are
  stateless signed cookies, and `sign_count_ok` must allow 0 → 0 (platform
  authenticators never increment), so a captured (assertion, challenge cookie)
  pair used to replay within the 300 s TTL — every replay minted a new login
  session or re-stamped a step-up. Each verify route (login, step-up,
  registration) now claims the challenge atomically AFTER the signature checks
  and BEFORE any side effect: `consume_challenge`
  (`services/webauthn_challenge.py`) is an `INSERT ... ON CONFLICT
  (challenge_digest) DO NOTHING RETURNING` into `webauthn_challenge_consumed`
  (auth-layer table, no `organization_id`, like `login_attempt`); a second use
  of the same challenge gets 400 `challenge already used`. Rows expire at TTL +
  60 s and are swept at boot and by the periodic reaper
  (`services/run_reaper.py::sweep_expired_webauthn_challenges`). The step-up
  challenge cookie is additionally bound to the minting session
  (`services/auth.py::load_webauthn_stepup_challenge` compares `sess.id.hex`),
  so a captured step-up ceremony cannot stamp a different session of the same
  user. `user_has_strong_factor`
  (`services/mfa_enrollment.py:19-30`) accepts either.
  `EnrollmentGuardMiddleware` (`middleware/enrollment_guard.py:36-54`)
  force-redirects unenrolled users to `/account/security` when the effective
  MFA policy is `required`. **Recovery-code single-use (finding B6, 2026-08-15):** a
  matched recovery code is burned by an atomic guarded UPDATE
  (`_claim_recovery_code`, `UPDATE ... WHERE used_at IS NULL` + `rowcount==1`,
  `services/second_factor.py:47-79`), mirroring the TOTP step claim — replacing
  a plain attribute set that let two concurrent redemptions of one code both
  mint a session. The recovery-loop Argon2 (`_match_recovery_code`) is offloaded
  to the same dedicated pool. A lost claim audits `user.recovery_code_claim_lost`
  (§11) and rejects; the caller additionally audits `user.login_mfa_failed` /
  `user.step_up_failed`, so a lost claim emits TWO rows by design.
- **S (malformed passkey id, 2026-12):** a `rawId` that cannot be decoded is refused with a
  400 before any lookup. The login route counts it toward the per-source throttle
  (`routes/auth.py:391-394`), the step-up route audits it (`routes/step_up.py:260-263`); before
  this it was an uncounted 500.
- **S (open redirect):** every `next` target passes `safe_next` (`routes/deps.py:207-222`), which
  accepts only a same-origin absolute path. It refuses `//`, `/\` and, since 2026-12, any ASCII control
  character: URL parsers drop tab, LF and CR, so `/<tab>/host` reached the passkey step-up
  script's `window.location.assign` as `//host`.
- **S/E (first-run bootstrap)**: while no user exists, `setup_guard` (§6) sends every
  non-allowlisted request to `/setup`, and `POST /setup` creates the organization, the first
  ADMIN and a logged-in session for whoever submits it first; no credential is checked, by
  design. Residual: from first boot
  until the operator completes `/setup`, any client that reaches the port can claim the
  instance. The hosted UAT closes that window with B0 (`/setup` is not in `EXEMPT_PATHS`); a
  self-hosted install without the pre-gate must finish `/setup` before exposing the port.
- **E/R (factor reset: admin UI and operator CLI, idraa#256)**: both paths run `reset_user_mfa`
  (`services/mfa_enrollment.py:62-85`: deletes the user's passkeys, TOTP and recovery codes and
  clears `mfa_enrolled_at`), then `revoke_user_sessions` (`services/auth.py:498-508`: deletes
  every `AuthSession` row of the user, so the next request is anonymous), and write
  `user.mfa_admin_reset` and `user.sessions_revoked` rows; neither path sets or reveals a
  credential. (1) `POST /users/{user_id}/reset-mfa` (`routes/users.py:512-553`): ADMIN role,
  ADMIN step-up (§5), CSRF, a `confirm` field and an org-scoped `get_user` (cross-org 404); the
  rows name the admin. (2) `python -m idraa auth reset-mfa <email>` (`__main__.py:22-61`), the
  backstop for a locked-out sole admin, has no HTTP entry point and no in-app gate (no session,
  role, step-up or CSRF): whoever can run a process with the app's environment and database runs
  it (on Fly, a `scripts/fly ssh console` shell behind Fly org authentication). That access can
  already write the database directly, so the command adds nothing to host access. It looks the
  email up across every org (`services/auth.py:490-495`, `.first()`; one org today) and writes
  its rows with `user_id` and `ip_address` NULL and `"via": "cli"`: the trail shows that an
  operator acted, not which one. The `idraa` console script is the task runner; only
  `python -m idraa` reaches this command. Deactivating a user runs the same revoke
  (`routes/users.py:349-351`, and the set-active toggle); logout deletes its own row (§6).
  **Residual (both paths):** a reset leaves a password-only account until it re-enrolls. A
  password login then mints a full session (`routes/auth.py:246-252`), the enrollment guard
  (policy `required`) holds it on `/account/security`, and step-up accepts the password from an
  account with no factor (§5), so whoever signs in next with the password enrolls the next
  factor. Invite passwords are chosen by the admin and there is no self-service password change,
  so an admin who resets a user's factors can sign in as that user before they re-enroll; the
  reset row names that admin. Coordinate each reset with its user.

## 4. B3 — CSRF (state-changing request ↔ verified-origin request)

- **T**: session-bound double-submit HMAC pattern (`middleware/csrf.py`).
  Cookie = `<nonce>.<HMAC-SHA256(key, nonce || binding)>`
  (`csrf.py:170-261`), named `__Host-csrf_token` when the app runs with Secure
  cookies (`environment == "prod"`) and plain `csrf_token` otherwise
  (dev/test over http — a browser rejects a `__Host-` cookie that lacks
  `Secure`, so the prefix is tied to the Secure flag): `key` is derived once from `session_secret`
  (`derive_csrf_key`, info `idraa-csrf-v2` — tokens signed the pre-2026-09 way
  never verify), and `binding` (`csrf_binding`, `csrf.py:191-210`) is
  `sha256` of the raw `idraa_session` cookie value — read through exactly the
  accessor `SessionMiddleware` authenticates with (`request.cookies.get`,
  last-wins on duplicates; empty = absent) — or a fixed 32-byte anon binding
  when there is no session cookie. **Advisory GHSA-46jj-823j-mjj9 B4
  (2026-09):** before this, a token proved only "this server minted it", so an
  anonymously minted token rode an authenticated admin write and a session-A
  token rode session B. `HttpOnly=False` (must be JS-readable),
  `SameSite=Strict`. **Cookie name (#294):** the `__Host-` prefix makes a
  browser accept the cookie only over HTTPS with `Secure`, `Path=/` and no
  `Domain`, so a sibling subdomain or a plain-HTTP response can neither plant
  nor shadow it. In prod the middleware reads ONLY `__Host-csrf_token` — a
  legacy `csrf_token` cookie is never consulted (accepting it would keep the
  shadowing hole open), so a browser holding only the old cookie is treated as
  having none (a GET mints the new cookie; an unsafe request gets the
  cookie-missing 403 below, and HTMX reloads) — and a stale `csrf_token` cookie
  the browser sends is expired on every response that came from the route
  (including a route-level 403 such as an RBAC or step-up refusal), but not on
  the middleware's own CSRF 403s. That deletion is host-only (no `Domain`), so a
  `csrf_token` cookie set for a parent domain cannot be removed by it: the
  deletion is re-sent on each response and that cookie is never read. Validation requires the cookie present and valid **under
  the current binding** and the header-or-form token to
  `hmac.compare_digest`-match it (`csrf.py:396-427`). A cookie that fails the
  current binding is re-minted (every GET after login/logout hands the page a
  fresh token). Rejections are an opaque 403 (`_forbid`, `csrf.py:467-505`):
  the body carries no reason; a present-but-stale cookie gets a fresh
  `Set-Cookie` on the 403 (its presence tells only the cookie's own holder
  that their half was stale — not a cross-session oracle), a missing cookie
  does not (that is the cross-site-POST shape; minting there would let a
  cross-site page reset the victim's cookie), and every 403 to an
  `HX-Request` carries `HX-Refresh: true` so HTMX reloads instead of swapping
  "Forbidden" into the page. **No exemption list** — module docstring and
  inline comments (`routes/register_import.py:45`, `routes/library.py:345-346`)
  state nothing is exempted; fail-closed by design. Non-form JS reads the
  token through `window.idraaCsrfToken()` (`static/js/csrf.js`: the
  `__Host-csrf_token` cookie first, then `csrf_token` — each a last exact-name
  match, like the server — then `<meta name="csrf-token">`, `templates/base.html:7`): `<body hx-boost>`
  swaps only body + title, so the `<head>` meta can hold a pre-login token
  after a boosted login. A test pins that nothing else reads the meta tag.
- **What survives if a lower layer fails (GHSA-46jj-823j-mjj9 B4):**

  | If… | Authenticated writes | Still open |
  |---|---|---|
  | SameSite on the CSRF cookie is relaxed | still need a token bound to the victim's session cookie, which a cross-site page can neither read nor compute | pre-login forms (`/login`, `/login/mfa`, `/login/passkey/*`, `/setup`) share the one anon binding, so an attacker-minted anon token is valid there |
  | a subdomain writes cookies (cookie tossing) | in prod the CSRF cookie is `__Host-`-prefixed, so a subdomain can neither plant nor shadow it, and a tossed plain `csrf_token` is never read. Where the prefix is absent (dev/test over http), a tossed `csrf_token` is bound to the attacker's session or to anon, so it fails. The prefix does not cover `idraa_session` (not `__Host-`-prefixed): tossing it makes the request run AS the attacker (a session swap, not CSRF) | the same pre-login gap: login CSRF is NOT prevented (an earlier design draft's "prevents login CSRF" claim was withdrawn) |
  | a token leaks | usable only with its own session's cookie | for that session's whole life (14-day absolute TTL, no per-token rotation) |

  The open column is §12 items 9–10. Plain (non-HTMX) form POSTs that hit a
  stale token get a 403 whose text tells the user to reload; HTMX requests
  reload automatically.
- **Non-ASCII-token hardening (D1, 2026-08-14)**: `hmac.compare_digest` raises
  `TypeError` (not a clean non-match) when either operand carries a
  non-ASCII character, so an attacker-crafted non-ASCII token used to escape
  as an unhandled 500 rather than the intended 403. Both `compare_digest`
  call sites in this middleware now guard with `.isascii()` first, rejecting as a normal
  verification failure instead: `verify_csrf_token`'s `sig_hex` check
  (`csrf.py:252-258`) covers the cookie-signature compare — this one closes
  an **unauthenticated 500-on-every-request** class, since `verify_csrf_token`
  runs unconditionally near the top of `dispatch` (even on safe GETs) and
  `sig_hex` is never hex-validated before reaching it (unlike `nonce_hex`);
  `dispatch`'s `submitted` check (`csrf.py:413-419`) covers the double-submit
  compare against the form-field-or-header token. Regression:
  `tests/integration/test_csrf_nonascii_token.py`.
- **DoS ceiling (A4, 2026-08-09)**: this middleware buffers the FULL body of
  every unsafe-method request before the route runs (to replay it for
  downstream form parsing — `_CachedRequest.wrapped_receive`). That buffer is
  now size-capped: `_read_body_capped` (`csrf.py:141-167`) reads via
  `request.stream()` under `settings.max_request_body_bytes` (default 8 MB,
  `config.py:384`) and returns a 413 before the whole body is buffered
  (`csrf.py:351-368`). The cap sits ABOVE `MAX_UPLOAD_BYTES` (5 MB,
  `routes/deps.py:23`) + multipart framing so legitimate imports pass; a test
  pins that inequality (`tests/unit/test_csrf_body_cap.py`). Before this an
  unauthenticated 50 MB `POST /login` grew RSS ~50 MB before its guaranteed
  403. Not attacker-authenticated; a single-machine availability hardening.

## 5. B5 — Step-up & elevated-action freshness (B4, the enrollment guard: §3 E)

- **E**: `StepUpCategory` = `EXPORTS | DESTRUCTIVE | ADMIN | CREDENTIALS`
  (`models/enums.py:15-19`). `require_step_up(category)`
  (`routes/deps.py:248-284`) 401s if unauthenticated, else requires
  `now - session.reauthenticated_at <= effective_step_up_window()` (default
  600s, `config.py:372`; per-category admin override,
  `services/security_settings.py:146-188`). **43** real call sites (37 as of
  the 2026-08-05 re-derivation; +6 from finding B2 on 2026-08-09; the first-ever sweep
  said "~40 / 16 exports" by counting a docstring example at
  `routes/deps.py:254` and a prose mention at
  `routes/scenario_export_routes.py:20` as call sites): **14** exports, 9
  destructive (7 deletes, overlay deactivate, run sample purge), **14** admin/user-mgmt (7 in
  `routes/users.py:110,160,256,376,467,510,557`, 1 in
  `routes/settings.py:176`, and the **6 finding-B2 additions** — `POST /organization`,
  `POST /fx-rates`, and the four admin-only SME-directory mutations
  new/edit/archive/unarchive), 6 credential changes
  (`routes/mfa.py:96,136,190,232,259,337`). Re-verification
  (`routes/step_up.py:90-337`) is throttled per route (§3 D/brute-force; five failed attempts there
  also lock `/login`, which the passkey route avoids on purpose) and stamps `reauthenticated_at`;
  login itself counts as a re-auth (`create_session`, `services/auth.py:334`).
- **Finding B1 — the settings write is never disarmed (2026-09).** The global
  kill-switch (window ≤ 0) and the per-category ADMIN override both live in the
  settings that `POST /settings/security` writes. `step_up_required()` honours
  them, so one fresh write could previously switch step-up off for good —
  every later write, including re-arming it, passed with any stale admin
  cookie. That route alone is wired `require_step_up(ADMIN, unconditional=True)`
  (`routes/settings.py:172-177`, `routes/deps.py:277-280`): it ignores both
  switches and checks freshness against `settings_write_step_up_window()`
  (`services/security_settings.py`) — the env default (600 s floor when the env
  opts out), which a configured window can only TIGHTEN (`min`), so neither the
  kill-switch, the ADMIN override nor a huge window disarms it. Configured
  windows are bounded to one day (`MAX_STEP_UP_WINDOW_SECONDS`, validated in
  `routes/settings.py::_parse_window`), which also keeps `is_step_up_fresh`
  clear of a `timedelta` overflow. Switched-off categories stay off everywhere
  else. Pinned by `tests/integration/test_step_up_categories.py::test_b1_*`.
- **Findings B6/A3, inherited (2026-08-15):** step-up re-verify shares
  `verify_totp_or_recovery` and `verify_user_password` with login
  (`routes/step_up.py:148,150`), so it inherits both the atomic recovery-code
  burn (§3 E) and the dedicated-pool Argon2 offload (§3 S) with no step-up-
  specific code.
- **Finding B2 (2026-08-09)**: `POST /organization` and `POST /fx-rates` mutate inputs
  that feed org-wide FAIR/financial computation (industry, risk_appetite,
  security_maturity, preferred_currency; the FX rates behind every ALE), so a
  stale admin session could previously change them freely while being bounced
  from `/settings/security`. All six are now `StepUpCategory.ADMIN`-gated. The
  count-regression tripwire (`tests/unit/test_step_up_call_sites.py`, now 43)
  is joined by a COMPLETENESS guard (`tests/unit/test_step_up_completeness.py`):
  it introspects the live route table and fails if any state-changing route gated by
  `require_role(ADMIN)` alone is neither step-up-gated nor on an explicit exemption
  allowlist (the routine reference-data / multi-step-import surface) — so a NEW
  admin-only route can no longer ship ungated unnoticed, the exact hole a count cannot
  see (a broader role list or an in-handler role check is outside its scope, by its docstring).

## 6. B6 — RBAC (role tier)

- **E**: `UserRole` = `ADMIN | ANALYST | REVIEWER | VIEWER`
  (`models/enums.py:8-12`). `require_role(*roles)` (`routes/deps.py:163-190`)
  403s outside the allowlist; the 403 path now also emits a structured
  `rbac_denied` WARNING (actor UUID, role, required roles, path —
  `deps.py:180-186`) so privilege-probing leaves a trace (C1, 2026-08-09; a
  WARNING not a DB `AuditLog` row, to keep it bounded by log rotation rather
  than an attacker-driven write amplifier). Gating is 100% per-route (no
  `APIRouter(dependencies=...)` blanket gate found) — all 80 state-changing
  handlers across `routes/*.py` (every one a POST: no PUT/PATCH/DELETE route exists;
  re-derived 2026-12-26) were diffed against an auth dependency; the 6 unguarded are the
  pre-authentication login POSTs (`routes/auth.py:129,274,360,368`) plus
  `POST /logout` (`routes/auth.py:476-480`, takes `user: User | None =
  Depends(current_user)` — no-op on an already-logged-out session, correct
  by design) and `/setup` (`routes/setup.py:59`), whose only first-run check is its own
  `_has_any_user` re-check (`routes/setup.py:83-84`): the outer `setup_guard`
  (`app.py:1248-1282`) allowlists `/setup` (`app.py:851-854`) and never blocks it.
  That re-check and the insert are serialised by `acquire_write_lock` (`db.py:163`), taken
  before the deciding count, so of two simultaneous submissions one creates the organization and admin
  and the other is redirected (or, if its wait exceeds `sqlite_busy_timeout_ms`, gets an error
  and creates nothing). A request that arrives once a user exists takes no lock. Before 2026-12 both could succeed on SQLite, because SQLAlchemy's
  `SERIALIZABLE` option takes no write lock there.
- **Doc-drift flag — RESOLVED 2026-08-05**: `CLAUDE.md`'s scope-discipline
  section named three roles ("analyst / reviewer / admin"); the code has
  four. `VIEWER` is named in **7** read-only routes (9 until #315 moved the two
  CSV exports among them to the export role, below; the first sweep said "2", an
  undercount): 3 inline in `routes/library.py:96,259,382` and 2 via the
  `_VIEWER_PLUS` allowlist (`routes/control_library.py:52`, applied at
  `routes/control_library.py:217,256`), plus 2 Threat Agent Library read-only pages behind
  their own `_ALL_ROLES` allowlist — `routes/threat_communities.py:19`,
  applied at `GET /library/threat-communities` (`routes/threat_communities.py:23`, role dependency
  `routes/threat_communities.py:27`) and `GET /library/threat-communities/{slug}` (`routes/threat_communities.py:39`, role
  dependency `routes/threat_communities.py:44`). Routes that name no role at all
  (bare `require_user`) are open to every role as well, so the 7 count allowlists, not
  VIEWER's whole reach. Never a security defect, only
  a doc-accuracy one; CLAUDE.md (local, untracked) now names all four roles — its
  "Corrected 2026-08-05" note was dropped in a later consolidation (re-checked 2026-10-23).
- **New analyst+ POST (Threat Agent Library, 2026-10-01):** `POST
  /scenarios/{scenario_id}/confirm-threat-community`
  (`routes/scenarios.py:1575`) is gated `require_role(UserRole.ANALYST,
  UserRole.ADMIN)` (`routes/scenarios.py:1581`) — REVIEWER and VIEWER get 403. It is the
  dedicated confirm path; edit-form and wizard saves also resolve it (§11).
- **Role assignment and the last-admin invariant (added by the 2026-10-23 re-audit):** only
  an ADMIN with a fresh ADMIN step-up can change a role or deactivate a user (`/users/{id}/edit`
  and `/set-active`, §5). An admin cannot demote or deactivate themselves
  (`routes/users.py:280-287`), and disarming the last active admin is refused inside the
  write itself — `guarded_admin_disarm`'s UPDATE re-checks that another active admin
  remains (`routes/users.py:321-344`, `services/users.py:153-188`, idraa#83). The role is
  re-read from the `users` row on every request (`middleware/session.py:58-60`), so a
  demotion takes effect on the next request; deactivation also revokes live sessions
  (cited in §3). `/users/{id}/delete` holds the same invariant: self-delete is refused and the
  DELETE carries the same another-active-admin predicate. Measured 2026-12-26: REVIEWER is named only in the same
  four-role allowlists as VIEWER (five since #315, on the 7 GET routes above), so its reach equals VIEWER's.
- **Interactive API docs:** outside `ENVIRONMENT=prod`, `/api/docs` and `/api/openapi.json` are
  served without authentication (`app.py:1214-1216`; schema only, no data); `prod` disables both.
  The default is `dev`, so an internet-facing install must set `ENVIRONMENT=prod`.
- **Export role (#315, 2026-11):** taking data away as a file needs ANALYST or ADMIN. One
  dependency, `require_export_role` (`routes/deps.py:198-199`, the `EXPORT_ROLES` pair), gates
  13 of the 14 routes behind EXPORTS step-up (§5): the scenario, control, control-library,
  overlay, library, analyses and reports exports, the verification workbook, the attribution
  matrix and the raw samples. VIEWER and REVIEWER get 403 there, and the role check answers
  before any lookup, so an id-bearing export gives them 403 whether or not the id exists.
  Before #315 these routes took any authenticated user or a four-role allowlist. One route is
  left open to every role on purpose: the run PDF (`GET /reports/run/{run_id}`), the report a
  read-only reader takes away. `GET /users/export.csv` is ADMIN-gated and under ADMIN step-up,
  not EXPORTS. `tests/unit/test_export_role_gate.py` walks the live route table and fails if an
  EXPORTS-gated route admits a role outside the pair without being on its one-entry exemption
  list, so a new export cannot ship open to every role unnoticed. A second walk in the same file
  takes every GET route whose path ends in `.csv`, `.json`, `.xlsx`, `.gz`, `.zip` or `.pdf`, or
  contains `/export`, and fails unless it carries EXPORTS step-up or is one of five pinned
  exemptions with a reason (the `GET /users/export.csv` ADMIN-step-up export and four static,
  ADMIN-only import templates and samples); mutation tests over a synthetic router pin each
  suffix, the `/export` form and the ADMIN-is-not-EXPORTS case. The residual is a route that
  exports under a path the pattern does not match and carries no EXPORTS step-up. Templates hide the export buttons with
  `can_export()`, a display convenience only. That includes the per-chart "Download data"
  button, which no route serves: `static/js/charts.js` builds that CSV in the browser from
  the points embedded in the page, so hiding it removes the button, not the data. A read-only
  role can still read a chart's plotted points from the page it is allowed to view.

## 7. B7 — Multi-tenancy / org boundary (IDOR)

- **I/E**: repository reads of org-scoped tables take `organization_id` (`repositories/scenario_repo.py:65-86`,
  `repositories/run_repo.py:27-39`); the pin-resolution lookup `get_override_by_version`
  (`repositories/scenario_library_repo.py:361-384`, no production caller) also requires
  `organization_id` since #292, though its shape is invisible to the checker below;
  the codebase follows a "no bare-PK / no existence-oracle" convention —
  cross-org IDs 404, not 403, so lookups don't leak existence
  (`routes/overlays.py:458`, `routes/scenarios.py:747,789`,
  `routes/qualitative_bands.py:224,262`). `routes/controls.py:711`'s check
  (`assignment.control_id != control_id`) is not itself an org check — it's
  transitively safe because `control` was org-verified earlier in the same handler
  (`routes/controls.py:706-707`).
- **Correcting Misaligned Decisions link is a same-control slug, never a
  client id (issue #268):** the link is a top-level form field, not a `ControlForm` field,
  parsed to a sub-function slug (`routes/controls.py:972-987`); the server resolves it to the
  row of the SAME, already org-verified control by an explicit control + org select
  (`services/controls.py:249-267`), so it can never name another control's or org's row.
  A client `assignments[N][derived_from_assignment_id]` is dropped before validation
  (`routes/controls.py:83-90`); one that survives, a submitted `dsc_corr_misaligned` row and
  an ineligible or absent source are refused by a pure check (`services/controls.py:196-246`),
  and an unknown slug by the route parse, before the service is called. That check and the
  org-wide eligibility check in the next bullet are both pure and both run before any mutation
  in create and update, so a refusal leaves no row and no audit entry. The 422 messages are
  fixed text or enum values (the org-wide refusal is fixed text too); the slug comes back only
  as JSON via `| tojson` in a single-quoted `x-data` (`templates/controls/form.html:343`;
  breakout-tested, `tests/routes/test_controls_derived_link_form.py`).
- **Org-wide controls (issue #299):** the run-create freeze, the scenario create, detail and
  edit pages (error re-renders included) and the run-create preview read org-wide controls through
  `ControlRepo.list_org_wide_meta` (`repositories/control_repo.py:68`), and the run-detail
  legacy note through `ControlRepo.count_org_wide_meta` (no line number of its own), both
  filtered by `organization_id` plus the published-and-operating predicate, so another org's
  flagged control is never inherited. The wizard's step-5 list uses neither method: it filters
  the org-scoped `ControlRepo.list_for_org` result by the flag, which applies the same
  predicate, so it shows only the caller's own effective org-wide controls too
  (`tests/services/test_org_wide_meta_eligibility.py::test_list_and_count_org_wide_meta_filter_status_stage_and_org`,
  `tests/services/test_run_service_inherited_controls.py::test_other_orgs_org_wide_controls_never_inherited`).
  The flag is set only through the existing analyst/admin control form (§6, B6): the importer,
  library adopt and duplicate never set it. `duplicate_control` resets it to False
  (`services/controls.py:867`), and the importer's `Control(...)` constructor
  (`services/controls_importer.py:313-323`) names no `org_wide_meta`, so the column default
  False applies. A save that sets the flag without an inheritable Variance Management or
  Decision Support assignment is refused with fixed text before any mutation, and run-create
  independently refuses, again with fixed text, an org-wide control that has none (defence
  in depth). Every change to the effective org-wide set flags the org's COMPLETED runs stale
  and writes one `control.org_wide_sweep` audit row (§11).
- **Gate-enforced, not just convention (2026-08-05):** `scripts/
  lint_org_scoped_lookups.py`, run in every local gate + CI `gate` job, ASTs
  every file under `src/idraa/{routes,services,repositories}` and flags any
  bare `<expr>.get(Model, id)` on an org-scoped model with no
  `organization_id` check (or `*_for_org*` delegated-safety call) in the
  enclosing function. Since #151 the `organization_id` check is bound to the
  looked-up row whenever the result is assigned to a simple name (see the
  residual-risk bullet below). Its first real run found exactly one live gap
  and ten correct-but-undocumented exemptions (eleven suppressions today, listed below):
  - **Fixed**: `services/controls.py`'s `get_control()` — the concrete
    example this section used to cite as "no org check at all at that
    line, safe only by caller discipline" — is now `get_control_for_org(db,
    organization_id=..., control_id=...)`, checking internally like every
    other `*_for_org` method. All 8 former call sites in `routes/
    controls.py` dropped their now-redundant duplicate check.
  - **Suppressed with a recorded reason** (`# org-scope: ok — <reason>`,
    same line as the call — the checker enforces a non-empty reason):
    6 sites rebinding the *current session's own* `user.id` across a
    detached-instance boundary (`routes/mfa.py:148,198,270,348`,
    `routes/step_up.py:103,318`); 3 sites resolving a user id from a
    source that's already unforgeable — a server-signed pending-MFA
    cookie (`routes/auth.py:301`) and an already-verified WebAuthn
    credential's owner (`routes/auth.py:426,441` — the B5 replay-audit lookup
    and login); 2 sites in
    `services/retention.py:195,237` that are a system-wide background
    sweep by design (iterates every org's rows on a schedule, not a
    per-request handler with an attacker-suppliable id).
  - **Walked, not predicate-checked (#299):** the two org-wide `ControlRepo` methods above
    live under `repositories/`, which `--all` walks, and the lint run
    (`uv run python scripts/lint_org_scoped_lookups.py --all`) exits 0 with them in place.
    That is all it establishes. It flags only a bare `.get(Model, id)`; these are
    `select(Control).where(...)` queries, the shape the residual-risk bullet below says it
    never flags, and their own `organization_id` comparison would satisfy its function-wide
    no-binding fallback for any unbound `.get` added to them later. Their org predicate is held by the two
    cross-org tests named above, and their published-and-operating filter by
    `test_repo_filter_matches_predicate` in `tests/test_control_repo_active_stage.py`.
- **Residual risk, narrowed but real (fact-checked 2026-08-05; `organization_id` check bound to
  the looked-up row, #151):** when a flagged lookup's result is assigned to a simple name
  (`x = await db.get(Model, id)`, the unawaited or annotated forms, or the walrus
  `(x := await db.get(...))`), it is cleared only by a Compare in the same function with
  `x.organization_id` as an operand, positioned after that assignment, so the
  parent-fetch-then-child-fetch handler is flagged on the child lookup:
  ```python
  async def get_two(db, control_id, run_id, org):
      control = await db.get(Control, control_id)
      if control is None or control.organization_id != org.id:
          raise NotFound()
      run = await db.get(RiskAnalysisRun, run_id)  # different id, NEVER checked: FLAGGED
      return control, run
  ```
  A row made safe transitively by a check on a *different* variable (a child fetched by id
  whose parent was already org-checked) needs an explicit `# org-scope: ok — <reason>`
  naming that check. What stays heuristic, and is still a blind spot: (1) the
  `*_for_org*`-named-call clearance is **function-wide and name-based, bound to nothing**: a
  decoy-named helper that checks nothing clears every lookup in its function, and a
  `*_for_org*` call on one id clears a bare `.get` on another (the analogous gap, deferred in
  #151 to its own design pass); (2) a lookup with **no simple binding** (inline use in a
  return or condition, a chained call, tuple unpacking, a `... or default` value) keeps the
  original permissive search, where any `organization_id` Compare anywhere in the function
  clears it; (3) the binding is a name match, not flow analysis: a Compare on `x` after a
  later rebinding of `x` also clears the earlier lookup of `x`, a Compare on a same-named variable
  inside a nested function, lambda or comprehension also clears it, and any comparison on
  `x.organization_id` counts (including `is None`), not only one against the caller's organisation. Additionally, the checker parses only the
  `<expr>.get(Model, id)` shape on a bare model name: a `select(Model).where(Model.id == x)`
  with no org predicate (six fetch-then-check sites, two in the library-override service and
  four in the import-preview confirms, compare `organization_id` right after the fetch; the run
  executor polls its own run's status by id; and three functions in `services/reports.py` make
  no check of their own and are reached only with an org-checked run: `_resolve_scenarios` at `services/reports.py:1114` and `_build_scenario_provenance` at
  `services/reports.py:1765`, which run for every PDF, and the null-snapshot fallback at
  `services/reports.py:1709-1735`; the run's scenario ids were frozen from an org-scoped fetch
  at run creation), an aliased or attribute-qualified model, and the two org-child tables in
  `NON_ORG_COLUMN_MODELS` are never flagged; allowlist staleness is closed by the parity
  test below (2026-10-01). A suppression's *reason* is human-asserted, never verified — the
  security-auditor persona (`CLAUDE.md` → Review ceremony) is the backstop for both: reading
  new lookups of those shapes and each suppression's reason for whether it is really true.
- **Org scoping has two sources; one is single-org-only (re-checked 2026-12-26; #293, open):** 44
  `require_sole_org(db)` call sites in 11 route modules (controls 15, overlays 9, reports 4,
  runs 3, users 3, six more with 1–2 each) scope by `select(Organization).first()` — the
  first org row, no ORDER BY (`services/org.py:25-33`) — not by the caller's
  `user.organization_id`. Correct only while exactly one org exists (the sole constructor is
  `/setup`, `routes/setup.py:112`); all of them pass the checker. Any
  multi-tenancy work must replace them, and the three unscoped report selects above, first.
- **Threat Agent Library canonical catalog is deliberately NOT org-scoped
  (2026-10-01):** `ThreatCommunity` (`models/threat_community.py`) has no
  `organization_id` column — P1 ships a single canonical, shared catalog
  (`source` is always `"seed"`), mirroring `ScenarioLibraryEntry`. It is
  listed in `NON_ORG_COLUMN_MODELS`
  (`scripts/lint_org_scoped_lookups.py:122`), and the list's own header
  comment (`scripts/lint_org_scoped_lookups.py:109`) is a standing tripwire: "P2's org-authored threat-community
  table MUST go in `ORG_SCOPED_MODELS`" — P2 (spec §9) adds a *separate*,
  org-scoped table for org-authored communities, it does not add an
  `organization_id` column to this canonical one. `ORG_SCOPED_MODELS` and
  `NON_ORG_COLUMN_MODELS` together are a closed partition, enforced by
  `tests/contracts/test_org_scoped_models_parity.py`: every SQLAlchemy mapper
  must appear in exactly one of the two lists (`tests/contracts/test_org_scoped_models_parity.py:15-16`), so a new model
  (P2's org-authored table included) that lands in neither — or in the
  wrong one — fails CI rather than silently falling through the
  `lint_org_scoped_lookups.py` checker unclassified.

## 8. B8 — Templating (XSS and template injection)

Two distinct injection classes, checked separately (2026-08-05 sweep,
prompted by a review flag that Jinja2 is a known SSTI vector):

- **Output escaping (XSS)** — every render goes through
  `Jinja2Templates(directory=..., context_processors=[...])`
  (`app.py:103-106`), which Starlette constructs with
  `select_autoescape(["html", "htm", "xml"])`; confirmed live
  (`templates.env.autoescape` is the `select_autoescape` closure) and
  confirmed total — all 147 tracked templates are `.html`, so autoescape covers every
  one; the two `| safe` bypasses emit app-built markup only (`app.py:158`'s `csrf_field()`
  Markup, the segno TOTP SVG at `templates/account/_totp.html:12`), and three further `Markup` constructors
  (`app.py:581,603`, `formatting.py:59`) escape every interpolated value. **Alpine `x-data` is the sharp edge**: an attribute the browser
  HTML-decodes before Alpine evaluates it as a JS expression, so autoescape is
  no defense there — the value must be JSON-encoded via `| tojson` inside a
  single-quoted attribute. The money-field / loss-readout `x-data` sites do
  this and were fuzzed with breakout payloads (quote / angle-bracket /
  attribute-injection) during the PR #148 review — neutralized. **Correction
  (B3, 2026-08-09)**: the earlier "all `x-data` neutralized" reading was WRONG —
  three distribution selectors in `scenarios/form.html` (tef/pl/sl) interpolated
  the reflected POST value RAW into a single-quoted `x-data` string with no
  `| tojson`. Arbitrary JS executed against the app's own vendored Alpine in a
  headless-Chromium PoC (self-XSS: `form_raw` reflects only the requester's own
  submission, and CSRF blocks cross-site forging, so not remotely weaponizable
  today — but any future feature reflecting ANOTHER user's data through this
  pattern makes it cross-user). Now fixed: the two that remain (pl/sl;
  the tef selector was removed in #318) use the single-quoted + `| tojson` idiom, `data_table.html`'s `page_size` x-data gets a defensive
  `| int`, and a source-grep guard (`tests/unit/test_scenario_form_xdata_escaping.py`)
  fails if any dist selector regresses to the raw shape; #268's link select reflects its slug the same way (§7).
- **4xx JSON error bodies** — encoded so markup characters are inert when HTMX swaps them
  into the page: `HtmlSafeJSONResponse` (`utils/safe_json.py:29`) writes `<`, `>` and `&` as JSON
  unicode escapes, and the `HTTPException`, framework-exception and request-validation handlers in
  `app.py` all return it. `tests/arch/test_json_error_bodies_use_safe_response.py` fails on a raw
  `JSONResponse` in `src/idraa` and pins the hand-built JSON responses per file.
- **URL-context injection (href)** — a third class, distinct from both:
  autoescape escapes `&<>"'` in an `href` value, preventing attribute
  breakout, but does not validate the URL scheme, so `javascript:` survives
  escaping intact — a raw `<a href="{{ url }}">` would still let a
  `javascript:`-scheme citation URL execute on click. Two gates share one allowlist rule (https scheme + non-empty
  host; everything else — `javascript:`, `data:`, `http:`, malformed —
  renders inert): `formatting.linkify_https` (`formatting.py:29`, issue
  #349) auto-links `https://` URLs inside free-text citation strings, used
  in `templates/library/entry_detail.html`'s citations block; and
  `formatting.safe_https_href` (`formatting.py:62`, issue #349/Sec-I5),
  registered as the Jinja filter `https_href` (`app.py:528`), gates a
  citation URL used directly as an `href=` attribute value — e.g. the
  Threat Agent Library's community detail page
  (`templates/library/threat_community_detail.html:74`:
  `{% set href = c.url | https_href %}`, so a non-https/malformed citation
  URL resolves to `href = None` and the template omits the anchor rather
  than emitting a live link). Both gates are total (never raise) and both
  explicitly reject `javascript:` — regression-tested in
  `tests/unit/test_formatting_linkify.py`
  (`test_linkify_https_javascript_scheme_stays_inert`,
  `test_safe_https_href_rejects` parametrized with `"javascript:alert(1)"`;
  `test_linkify_https_malformed_url_is_total_and_inert` for totality on `https://[`)
  plus a route-level end-to-end check that a stored `javascript:` citation
  URL actually renders as inert text on a real response body
  (`tests/routes/test_threat_community_pages.py:128`,
  `test_javascript_citation_url_renders_as_text`).
- **Template injection (SSTI)** — the distinct, more severe class: attacker
  text becoming the template *source* (`Environment.from_string()`,
  `Template(user_text)`, `render_template_string`), not just a substituted
  variable. Swept the full `src/` and `fair_cam/` trees: **zero application
  call sites** of `from_string(`, `Template(`, or `render_template_string`.
  The only textual hit is an explanatory comment in `app.py:108-113` about a
  CSRF context-var patch that defensively also covers `from_string` *in case
  it's ever called* — it documents an environment capability, not a used
  one. Since 2026-12 the sweep is kept by `tests/arch/test_no_template_from_string.py`, an AST
  walk over `src/idraa` and the non-test `fair_cam` tree that fails on any `from_string`,
  `from_code` or `compile_expression` attribute, a `from_string` or `render_template_string`
  name, any reference (called, aliased by assignment, or held in a container) to `Template` or
  `NativeTemplate` imported from `jinja2` (a type annotation alone is not flagged, and a local
  name bound to a jinja2 module, `j = jinja2`, is followed), and any `from jinja2 ... import *`;
  its allowlist is pinned empty, and mutation tests over synthetic sources show each shape
  flagged while a comment, a string and `string.Template` are not. **Residual, what the walk
  does not see:** a dynamic lookup such as `getattr(env, "from_string")`;
  `env.template_class(source)` (the application reads `templates.env.template_class` to patch
  `render`, so that attribute is not flagged); and template source reaching a loader (a
  `DictLoader` or `FunctionLoader` fed request-derived text, then `get_template`). 125 of 128 `TemplateResponse` calls pass a literal path; the wizard step template
  (`routes/scenarios.py:2412-2414`, consumed at `routes/scenarios.py:2592`) indexes a **fixed
  6-element literal list** by an int bounds-checked to `1..6` (`routes/scenarios.py:2404`), and
  two more pick one of two literals by a flag (`routes/scenarios.py:3039-3041`, `routes/help.py:134`);
  one `{% include %}` joins a registry slug into a path (`templates/help/_article.html:28`;
  slugs are code constants, `help_content.py:169`). None takes attacker-controlled text.
- **CSP is not an XSS backstop (2026-10-23)** — `SecurityHeadersMiddleware` (§1) sends a
  CSP whose `script-src` still carries `'unsafe-inline'` and `'unsafe-eval'`
  (`CSP_POLICY`, `middleware/security_headers.py:68-80`; the latter is Alpine's expression
  evaluator), so it does not stop injected inline script or an injected Alpine expression:
  output escaping, `| tojson` in `x-data` and the href gates above are the only defence.
  Tracked publicly: dropping `'unsafe-eval'` via the `@alpinejs/csp` build (#281) and a
  nonce-based `script-src` that drops `'unsafe-inline'` (#282).
- **Invariant to protect**: no future code may call
  `Environment.from_string()` / `jinja2.Template()` /
  `render_template_string()` with any request-derived string (a "custom
  report template" or "custom email template" feature would be the natural
  way to reintroduce this class). The static shapes listed above now
  fail `tests/arch/test_no_template_from_string.py`; a legitimate use would have to be named in
  its pinned-empty allowlist, which review sees. The residual shapes (a dynamic lookup, a call
  of `env.template_class`, request-derived text handed to a template loader) are for the
  reviewer. The security-auditor persona
  (`CLAUDE.md` → Review ceremony) checks new templating code against this
  invariant explicitly.

## 9. B9 — File import / export

**Import** — five admin-only upload routes, each size- and row-capped; zip-bomb-guarded
only where it applies (the XLSX-capable register path — the others have no zip path).
`services/register_import_parsers.py` accepts CSV and XLSX, sniffed by
extension/content-type/zip-magic (`register_import_parsers.py:160-183`).
`services/scenario_import_parsers.py` accepts CSV and JSON only (per its own module docstring — it has no XLSX path); `services/library_bundle_import.py` parses JSON bundles into the GLOBAL library catalog every org reads; `services/controls_importer.py` and `services/overlays_importer.py` parse CSV.
Guards: 5 MB upload cap via a forgeable
`Content-Length` pre-check plus a post-read length check that holds when the header lies (the `MAX_UPLOAD_BYTES` constant in `routes/deps.py` cited in §4 (B3); enforced in
`routes/register_import.py:253-264`, `routes/scenario_import.py:124-133`,
`library_import.py:80-89`, `routes/controls.py:506-515`, `routes/overlays.py:303-312`); a zip-bomb guard on the XLSX path that reads only
central-directory metadata before `load_workbook` — max 200 members / 50 MB
per member / 500x per-member compression ratio above a 1 MB floor
(`register_import_parsers.py:80-94,112-147`). `zipfile` bounds every read to the
declared `file_size` (verified: a 210 MB member yields exactly 210 MB), so
declared sizes ARE the extraction bound. The residual, characterised 2026-08-08
and consciously accepted: openpyxl (`read_only`) STREAMS worksheet sheet-data
(a 120k-row sheet costs ~1 MB RSS) and never reads media, so a large SHEET is
cheap — the only memory amplifier is the fully-buffered parts (`sharedStrings`/
`styles`, ~7.6x RSS), and each is already bounded to 50 MB by the per-member cap
(~380 MB RSS per part, ~760 MB if both are maxed). No metadata-only cap tightens
this without either false-rejecting legit files or being bypassed: openpyxl
resolves `sharedStrings` by manifest `PartName` (attacker-controlled), not by
path, so a path-based buffered cap is trivially evaded; a value cap false-rejects
legit Excel workbooks (workbook-global `sharedStrings` compresses ~10x); the
ratio cap only denies degenerate/accidental bombs since valid XML maxes ~412x
and 5 MB of wire reaches 50 MB at any ratio. This is tolerated because the whole
surface is ADMIN-only (every `register-import` route is `require_role(ADMIN)` —
`routes/register_import.py:234,248,322,358,402,436,519,578,662,736,775,837`; the
`delete_profile` route additionally requires step-up, `routes/register_import.py:831`) and ~760 MB
transient is
survivable on the 4 GB VM. The non-bypassable tightening (parse
`[Content_Types].xml` to bound buffered parts by role) is deferred as
disproportionate for an admin-only surface; revisit if import ever becomes
non-admin. Row caps: one shared
`MAX_ROWS = 500` constant (`scenario_import_parsers.py:85`) enforced at
the scenario and register entry points — CSV (`scenario_import_parsers.py:275`)
and JSON (`scenario_import_parsers.py:325`) in that module, and re-imported and enforced again
for XLSX (`register_import_parsers.py:221-222`) and CSV
(`register_import_parsers.py:250-251`) in the other; the other three importers carry their own — `MAX_ENTRIES = 500` (`services/library_bundle_import.py:57`), `MAX_CSV_ROWS = 500` (`services/overlays_importer.py:103`) and `MAX_CSV_ROWS = 10_000` (`services/controls_importer.py:104`), the last truncating with a logged warning rather than rejecting the file; `defusedxml`
auto-substitution blocking XML entity expansion (billion-laughs class,
`register_import_parsers.py:29-37`). Parsed cells are coerced to
`str(v).strip()` only — no formula evaluation on import.

**Threat Agent Library slug resolution (2026-10-01):** both import paths
resolve a free-text `threat_community` cell against actual DB membership, not
just syntactic shape — `services/scenario_import.py:348` (`raw_tc not in
published_slugs`) for scenario CSV/JSON import and
`services/library_bundle_import.py:253` (`tc_slug not in published_slugs`)
for library-bundle JSON import; both build `published_slugs` from the same
live query, `ThreatCommunityService(db, organization_id=org_id)
.list_published()` (`services/scenario_import.py:713-715`,
`library_bundle_import.py:419-420`) — constructed with the caller's required
`organization_id`, but that parameter is **unused in P1** against the
canonical catalog (`_latest_seed()` filters only `source == "seed"`,
`services/threat_communities.py:58-73`, never `self._organization_id`); it
is the hook that keeps P2's org-authored union (§7's new bullet) from ever
running unscoped (`services/threat_communities.py:50-52`). An
unrecognized slug is a per-row `422`-shaped preview error, never a silent
pass-through or a foreign-key constraint violation surfacing as a 500. The
**either-of header rule** (`services/scenario_import.py:276-281`): a row may carry
`threat_community` OR the legacy `threat_actor_type` column but never both —
both present is an `"ambiguous"` per-row error
(`services/scenario_import.py:311-317`), matching the CSV header-level check
(`scenario_import_parsers.py:250,256`); neither present is a legitimate
blank ("unassigned"), not an error. The library-bundle importer is looser:
`resolve_entry_threat_community()` (`services/library_bundle_import.py:172-176`) lets a present `threat_community` key win silently over a legacy
`threat_actor_type` key in the same entry rather than rejecting the row as
ambiguous — the shipped seed library JSON deliberately carries both on every
entry for back-compat — whereas the scenario importer rejects that same
combination outright; both importers' resolved slug is still checked
against the published set before acceptance. The **legacy column is never
exported**:
`scenario_export.py`'s `CSV_EXPORT_HEADERS` is built directly from the
canonical `CSV_HEADERS` list (`scenario_export.py:64`), which has no
`threat_actor_type` entry; `library_bundle_export.py`'s `EXPORT_FIELDS`
explicitly excludes `LEGACY_SEED_FIELDS` (`library_bundle_export.py:41`);
and the third export path, the library catalog's own `library.csv` download,
hardcodes its header list with `threat_community` and no legacy column
(`routes/library.py:176`) — a
round-tripped export always re-imports through the canonical slug path, never
the legacy one, so legacy-format acceptance is import-only, one-directional,
and shrinking (back-compat for bundles exported before P1), not a live
dual-write surface.

**Export — download header (C9, 2026-09)**: every download in `src/idraa`
(CSV, scenario JSON, library bundle, PDF reports, the verification workbook, samples export, the four
template/sample downloads) builds `Content-Disposition` through one helper,
`attachment_disposition()` (`utils/download.py`), which quotes the name and
replaces `"`, `;`, `\` and every control character. The scenario JSON and
library-bundle exports used to interpolate `filename` raw (safe only because
every caller passed a literal or a UUID). A guard in
`tests/unit/test_csv_export_helper.py` fails on any hand-built
`"Content-Disposition"` key in the source tree.

**Export**: CSV/XLSX formula-injection guarded by single-quote-prefixing any
cell starting with `=+-@\t\r` (`utils/csv_export.py:33-40`, applied by `csv_response` to every cell and reused by
`services/sample_export.py:68,181`); the XLSX verification workbook has its own superset guard, `_neutralize` (`services/verification_workbook.py:52-70`), which also prefixes a leading `\n` and
legacy `{=...}` array-formula braces. PDF report
strings pass through `rl_escape()` before hitting a reportlab `Paragraph`
(`services/pdf_report.py:25-27,515-517,561` plus the by-threat-community
names/amounts at `services/pdf_report.py:1363,1371`). The TOC/URI fix
(`pdf_report.py:298-321`, `_RunReportDoc.afterFlowable`) re-escapes heading
text a second time before the `TOCEntry` notify call — without it, a
scenario/run name containing markup could smuggle a live `/URI` Action into
the generated table of contents, because `Paragraph.getPlainText()` returns
raw (unescaped) markup even when the input was already escaped once. Both
CSV/XLSX formula injection and the PDF TOC/URI vector have explicit, already
mitigated, code paths — not open findings, but exactly the class of thing a
new export format must re-implement, not assume is "someone else's problem."

**Who may export:** every data export needs the export role (analyst or admin, §6) and EXPORTS
step-up (§5). The run PDF is open to every role under the same step-up; the user list is
ADMIN-only under ADMIN step-up.

## 10. B10 — Run execution / Monte Carlo (resource exhaustion)

- **D (RAM / OOM)**: `mc_iterations_max` (`config.py:65-81`, default
  1,000,000, env `MC_ITERATIONS_MAX`) is enforced server-side in the one service gate both dispatch
  routes share (`services/runs.py:144-153`) — `POST /analyses` re-checks it (`routes/runs.py:1238-1249`), the legacy `POST /scenarios/{id}/run` adapter (`routes/runs.py:1282`) relies on the service gate alone — and the HTML form's `max=`
  attribute (`templates/analyses/new.html:173`) is explicitly documented
  in-code as client-side sugar only. Two GLOBAL (not per-org) concurrency caps
  bound simultaneous in-flight runs, since RAM and the DB connection pool are
  shared across all orgs on one VM (`config.py:253-295`): high-fidelity
  (≥250k effective-iteration, i.e. iterations × scenarios) runs to
  `max_concurrent_high_fidelity_runs` (default 2), and standard (sub-250k)
  BACKGROUND runs to `max_concurrent_standard_runs` (default 8). A standard
  (sub-250k) sub-1000-iteration INLINE run is intentionally UNGATED, because gating such
  runs would put the unindexed candidate-count query on the latency-sensitive
  inline path; an inline run of 250k or more effective iterations is high-fidelity
  and IS gated. Its Monte Carlo phase is bounded by iterations × scenarios below 250k
  (about 100 MB at the top, the sizing in `config.py`; an inline AGGREGATE can reach
  it, so this is not a few-MB run). Its own attribution does not shrink with iterations:
  it can take tens of seconds or minutes (a 64-control SINGLE run took 39 s in the
  bench) and runs in the same one-at-a-time slot (the attribution-memory bullet
  below). Since #299 the request also WAITS for any attribution ahead of it, so it can
  sit for minutes behind a background run's attribution, holding no pooled connection
  while it waits.
  Memory-cleanup pattern in `services/run_executor.py` — staged deletes across
  the run pipeline (`del enhanced` at `services/run_executor.py:2602`; `del calculator, fc_controls`
  at `services/run_executor.py:2790` and again at `services/run_executor.py:2986`; `del per_scenario_inputs` at `services/run_executor.py:2987`;
  `del aggregate` at `services/run_executor.py:2805`; `del results_payload` at `services/run_executor.py:3020`), with
  explicit `gc.collect()` passes after `del aggregate` and before the samples split (`services/run_executor.py:2806`, `services/run_executor.py:3006`) — breaks numpy reference
  cycles before SQLite serialization; comments tie this directly to a prior
  OOM incident (issue #211).
- **D (connection-pool exhaustion)**: the Monte-Carlo / Shapley / ensemble
  compute runs inside `asyncio.to_thread`, and the executor's cancel-checks
  plus scenario/control loads autobegin an uncommitted transaction — so absent
  a release a run would PIN its pooled DB connection for the whole compute
  window. A burst of concurrent runs would then drain the 15-slot pool (size 5
  + overflow 10 — SQLAlchemy's pool defaults, which `db.py` leaves unset), and every other request — INCLUDING `/login` — 500s
  after the 30s pool timeout. This is the SAME DoS shape as the 2026-06-15
  reports.py production outage (`routes/reports.py:223-235,335-353`). Control
  (A1 / #508 Part 1): `_release_conn_for_compute` (`run_executor.py:2172`) runs
  `session.expunge_all()` + `await session.close()` to return the connection to
  the pool BEFORE each compute-offload `to_thread` (8 sites) plus once before the
  on-loop split/encode in the AGGREGATE terminal window (9 releases total); the
  next DB op autobegins a fresh transaction. `expire_on_commit=False` (`db.py`) keeps
  already-loaded scalar columns readable on the now-detached ORM objects, so no
  run holds a pooled connection across heavy off-loop work. The
  `max_concurrent_*` caps above additionally bound how many runs can be
  mid-compute at once. Note the standard cap is a GLOBAL reject-not-queue gate,
  so it can 503 a run from an org whose own analysts are driving all 8 in-flight
  standard runs (fail-closed, far likelier to hit in normal use than the
  high-fidelity cap of 2).
- **D (Argon2 executor isolation, A3, 2026-08-15).** Argon2 password/recovery
  hashing runs on a DEDICATED `ThreadPoolExecutor` (`_HASH_POOL`, the
  `services/auth.py` pool cited in §3 (B2), size `argon2_max_threads` default 4), NOT the
  default event-loop executor that the Monte-Carlo `to_thread` computes above
  saturate. Without this isolation, offloading Argon2 (A3) would have made a
  login queue behind up to ~10 concurrent multi-second run computes on the
  6-thread (2-vCPU) default pool — and an auth flood starve runs — trading A3's
  event-loop block for a cross-boundary starvation DoS. New RAM term: each
  concurrent Argon2 verify holds ~64 MiB (`m=65536`), so the pool adds
  `argon2_max_threads × 64 MiB` ≈ 256 MiB transient at the default, atop the run
  budget, which now includes one attribution phase; the sizing note is `config.py:275-287`
  (its attribution figures are from a macOS bench, not measured on Fly). Re-derive with the MC
  caps if the VM shape changes.
- **D (inputs that size the sampler and the wizard fit, #256).** Two caps bound
  user-supplied inputs before they reach the engine or the elicitation fit; both
  predate the 2026-08-05 audit and were simply never listed here. (1) **σ cap:** a
  lognormal σ above 10 (`_SIGMA_MAX`, `services/fair_cam_validation.py:44-47`, "a
  user-controllable OOM/DoS path to the engine sampler") is refused for a scalar
  lognormal (`services/fair_cam_validation.py:156-157`) and for every mixture
  component (`services/fair_cam_validation.py:206-210`); a mixture also carries 1 to
  `max_smes_per_fieldset` components (`services/fair_cam_validation.py:168-173`).
  The check sits in `validate_fair_distributions`, which every distribution write
  path calls — form create and update, wizard save, scenario and library-bundle
  import, loss pinning, library overrides. (2) **SME-row cap:**
  `max_smes_per_fieldset` (`config.py:180-184`, default 20, env
  `MAX_SMES_PER_FIELDSET`) bounds the SME-estimate rows per fieldset through one
  shared validator (`schemas/wizard_step3.py:58-64`) that both fieldset models call;
  the wizard applies it on every step-3/4 POST (`routes/scenarios.py:2726-2727`) and
  again before finalize (`routes/scenarios.py:3274`). The finalize fit is further
  bounded per fit (`quantile_fit_maxiter` 200, `config.py:188`;
  `quantile_fit_wall_clock_ms` 500 ms, `config.py:193`) and per call
  (`finalize_wall_clock_ms` 5000 ms, `config.py:196`). The row schema rejects a
  non-finite `low` or `high` (`allow_inf_nan=False`, #141), so a hand-built POST gets the same
  422 as a negative number.
- **D (disk).** A dispatch is refused while the DB volume has less than
  `min_free_disk_bytes` free (`config.py:241`, default 300 MB;
  `services/runs.py:155-168`), the 2026-06-29 full-disk outage class; per-iteration
  samples are reclaimed by the operator-set retention purge
  (`retention_sample_purge_days`, off by default). Check-then-dispatch with no byte
  reservation: it stops sequential accumulation, not a concurrent burst nor one run
  whose samples outgrow the space left. This is the disk guard §11's C1 note means.
- **D (export and report compute).** The raw-samples export runs one at a time
  process-wide (`_SAMPLES_EXPORT_GUARD`, `routes/runs.py:402`; a concurrent request
  gets 429), and the verification workbook builds its in-Excel Monte Carlo for at
  most K = 15 scenarios with per-run N ≤ 50,000 and ΣN ≤ 150,000
  (`config.py:86-108`). Both, like the PDF report, sit behind EXPORTS step-up and
  the per-user export rate limit at the §11 bulk-export choke point.
- **Attribution memory (issue #299):** attribution (Shapley, leave-one-out and the
  weight-robustness ensemble) is a memory-heavy phase of a run, and its footprint does not
  scale with iterations, so the iteration caps above do not bound it. A "player" here is a
  control in a scenario's attribution game: a scenario with n controls (explicit links plus
  inherited org-wide controls) is an n-player game. Work is bounded per scenario by
  `MAX_ATTRIBUTION_CONTROLS` (64; Shapley and the ensemble skip a scenario above it) and per
  run by `MAX_ATTRIBUTION_TOTAL_EVALS` (2,000,000 evaluations per pass; a scenario whose
  cost no longer fits the remainder is skipped). An evaluation's cost grows with its subset
  and leave-one-out has no control cap, so its time per scenario grows as n² and the budget
  bounds only the evaluation count. Memory is bounded by four rules. (1) Each composition
  cache is bounded three ways: no subset of more than `MAX_ATTRIBUTION_CONTROLS` controls is
  stored (leave-one-out has no control cap and used to fill the cache with near-full subsets,
  1.3 GiB at 100 controls and 2.4 GiB at 200); at most 75,000 entries
  (`MAX_COMPOSITION_CACHE_ENTRIES`); and at most `MAX_COMPOSITION_CACHE_BYTES`
  (`services/run_executor.py:792`, 512 MiB) of ESTIMATED entry bytes. The byte bound is the
  one that matters because an entry grows with its subset and with each member control's
  Loss-Event and currency assignments, up to 9 per control: about 14 KB for 64 controls with
  one assignment each and about 69 KB with nine, so 75,000 entries ranged from about 1.0 GiB
  (75,000 x 14 KB) to about 4.8 GiB (75,000 x 69 KB). The estimate (`4,000 + 130 per control +
  115 per assignment` bytes) is an envelope fitted to tracemalloc over 324 measured shapes (1.06
  to 2.0 times the measured bytes there; up to 1.4% under on some 20- and 21-control shapes), so
  one cache holds about 512 MiB of traced allocations (tracemalloc; resident memory up to about
  1.08 times that). Past any bound a miss recomputes the value
  instead of storing it; controls are composed in sorted-id order, so results are
  bit-identical and only speed changes. Whole-run peak RSS measured with the bench (macOS,
  not Fly; 64 controls; Monte Carlo included; default ensemble settings) is 1,031, 1,183 and
  1,223 MiB for a SINGLE run with 1, 5 and 9 assignments per control, and 1,070 MiB for an
  AGGREGATE of 6 scenarios with 5, against the 4,096 MiB VM. (2) At most one composition cache
  is alive at a time: SINGLE and AGGREGATE both free the canonical cache before the ensemble
  builds its own, and the ensemble's per-(scenario, subset) draw-vector cache is cleared on
  entering each scenario. That draw-vector cache has no byte limit: it holds one scenario's
  subsets, about 628 MiB at the default ensemble settings (measured at 64 controls, the
  per-scenario maximum), and grows with
  `WEIGHT_ENSEMBLE_DRAWS` and with `WEIGHT_ENSEMBLE_EVAL_BUDGET` (which has no upper bound), so
  the peaks above hold only at the defaults.
  (3) One attribution phase runs at a time: an asyncio lock per event loop
  (`services/run_executor.py:899`), entered only after the run has returned its pooled
  connection, so a queued run holds none. Production runs one uvicorn process with one loop
  (no `--workers`), so the lock serializes attribution process-wide; as with the
  samples-export guard above, a second worker process or a second machine would get its own
  lock and need a shared limiter. (4) Only standard inline runs are ungated by the
  concurrency caps above: their Monte Carlo phase is small, but their own attribution runs in
  the same slot, can take minutes, and waits for attribution ahead of it (first bullet).
- **CLAUDE.md drift flag — RESOLVED 2026-08-05.** The original sweep found
  CLAUDE.md's "Production deploy + operational envelope" section claiming
  `VM size: shared-cpu-1x / memory_mb = 2048` while `fly.toml:91-94` had
  actually read `performance / 2 cpus / 4096mb` since 2026-06-29 (PR #428/
  #429) — a ~5-week drift. **CLAUDE.md carries the corrected figures** (it is operator-local, untracked since 2026-07-23);
  the inline "Corrected 2026-08-05" note it gained then has since been removed. Kept here (rather than
  deleted) because the underlying coupling still matters: `config.py:71-78`
  ties the 1,000,000-iteration cap directly to the 4GB headroom (~700MB peak
  RSS at N=1M/M=30), so if the VM shape is ever downgraded, that cap must be
  re-benchmarked, not just inherited. This document defers to `fly.toml` as
  ground truth, per its own "Source of truth is `fly.toml`" convention.

## 11. Audit logging (repudiation coverage)

`AuditLog` (`models/audit_log.py:36-64`, indexed on `(org, timestamp)` and
`(entity_type, entity_id)`) is written via `AuditWriter.log`
(`services/audit.py:140-168`), which JSON-safe-coerces Decimal/UUID/
datetime/Enum. Confirmed call sites at login success (`routes/auth.py:262`), failed
login and lockout (`routes/auth.py:188` `user.login_failed`, `routes/auth.py:198`
`user.login_locked_out`), role change (dict built at `routes/users.py:317`,
logged at `routes/users.py:362` under the generic `"update"` action — not a role-specific
action string), and the
request-driven run lifecycle — create (`services/runs.py:414`), cancel (`services/runs.py:468`),
delete (`services/runs.py:528`), sample-purge (`services/runs.py:561`); the executor and reaper add start/complete/fail/reap — plus bulk export via its
own rate-limit-then-audit choke point
(`services/audit.py:171-252`). Emails redacted to `*****@domain` — the domain is kept; hash-based redaction is #283
(`redact_email`, `audit.py:95-116`; the two user-create sites that logged a
raw email — `routes/users.py` invite and `routes/setup.py` first admin — were
fixed in 2026-09 (advisory C4) and an AST guard,
`tests/unit/test_audit_email_never_raw.py`, now fails on any email-keyed
`changes=` payload not passed through `redact_email`, whether a literal at the call or a bare
name built in the same function (an assignment, `name[...] = ...`, `name.update(...)`,
`dict(...)`; a bare name in place of the literal, `payload = base`, `payload.update(base)`,
`payload |= base`, is followed to the dict it names in the same function) — a tripwire. It
does not see a dict built in another function, received as a parameter or passed through a
helper, and it accepts a value when `redact_email` (or any name containing "redact") appears
anywhere inside it, so a value that mixes a redacted and a raw address passes). **Accepted residual:**
user-create rows written BEFORE the C4 fix still hold the raw email — including
for users since hard-deleted, whose own `user.delete` row is redacted, so the
old create row is then the only place the address survives. They are not
rewritten automatically, because rewriting audit history undermines its
tamper-evidence; an erasure request for such a user needs a manual, audited
redaction of that one row. Financial values are NOT redacted: the SME-estimate row stores the raw low/high
next to an order-of-magnitude bucket (`bucket_amount`, `audit.py:119-137`; both at `services/wizard_finalize.py:759-762`). 70+ of what are now about
110 call sites spot-checked across controls/runs/scenarios/users all logged correctly; **not**
verified as an exhaustive per-route coverage matrix — flagged as a known
gap, not a finding of an actual miss.
The operator CLI `python -m idraa auth reset-mfa` (§3) writes its `user.mfa_admin_reset` and
`user.sessions_revoked` rows with `user_id` and `ip_address` NULL and `"via": "cli"`: those rows show
that an operator acted, not which one.

**Detection hardening (C1/C2, 2026-08-09).** Two blind spots closed:
- **C2** — every failed password attempt by a known, unlocked user now writes
  a `user.login_failed` row (the `routes/auth.py` call cited above), not only the attempt that trips
  the lockout. A low-and-slow campaign staying under the threshold (or running
  with lockout disabled, `auth_max_failed_logins=0`) is no longer invisible.
  Mirrors the `/login/mfa` path's per-attempt audit. **Row-count bounds, in
  order:** the per-account lockout when enabled (`auth_max_failed_logins`,
  default 5); the per-source IP throttle when enabled
  (`auth_ip_max_failed_logins`, default 20); and — independent of BOTH, so it
  still holds on a self-hosted deploy that disables them — a hard per-account
  ceiling `_FAILED_LOGIN_AUDIT_CAP` (50, `routes/auth.py:101,183`). The ceiling matters
  because the first N misses ARE the detection signal; past N, more rows add
  only disk cost. Unknown emails still write nothing (no user to attribute to;
  no enumeration oracle).
- **C1** — RBAC denials now emit a `rbac_denied` WARNING at the `require_role`
  chokepoint (§6, the `rbac_denied` log call in `deps.py` cited there). Deliberately a log line, not an
  `AuditLog` row: an unauthenticated/cross-org prober must not be able to drive
  unbounded DB writes (that would compound §10 / the disk-guard). The
  complementary gap — a request-level access log carrying user identity on
  cross-org `*_for_org` **404s** — is NOT closed here (those 404s are raised at
  many scattered call sites with no shared user-carrying chokepoint); it is
  tracked as a follow-up (§12).

**New action (B5, 2026-09): `user.webauthn_challenge_replayed`.** Written when
a verified WebAuthn assertion arrives for a challenge that was already
consumed — the forensic signal of the replay B5 closes (`changes.surface` =
login / stepup / register). **Write-amplification bound:** it needs a valid
captured assertion (random submissions fail signature verification first), and
it is self-limiting per challenge: `audit_replay_once` flips
`replay_audited` with a guarded UPDATE (`rowcount == 1`), so each challenge
yields at most ONE such row however often it is replayed. On step-up, every
replay additionally writes the existing `user.step_up_failed` row (first replay
= two rows, later replays = one each), bounded by the per-source step-up
throttle when a client-IP trust strategy is configured (without one the
throttle no-ops, as for every other step-up failure reason — a replay still
needs the victim's session plus a captured assertion).

**New action (2026-12): `user.login_passkey_inactive`.** Written by `login_passkey_verify` when a
WebAuthn assertion VERIFIED (signature, counter, single-use challenge claim) for a credential
whose owner is deactivated; `changes` is empty, `user_id` and `entity_id` are the owner, and the
IP is the best-effort audit IP. Closes the gap in §12 item 13. **Write-amplification bound:** it
needs a valid assertion from the deactivated user's own authenticator (random submissions fail
verification first) and yields at most one row per challenge, because the challenge is claimed and
the counter persisted before the branch: a resend of the same assertion fails the counter check or
the claim. The per-source login throttle also counts the attempt when a client-IP trust strategy
is configured. **No per-account ceiling:** the bound is one row per consumed challenge, and,
unlike the failed-password-login rows (`_FAILED_LOGIN_AUDIT_CAP`, above), nothing caps these
rows per account. Where a source throttle applies it limits the rate per source, not the total;
where none applies (no client-IP trust strategy configured, or `auth_ip_max_failed_logins` of
0) only the number of assertions the owner's authenticator will sign does. Each row still needs
a valid assertion from the account owner's own authenticator.

**New action (B6, 2026-08-15): `user.recovery_code_claim_lost`.** Written by
`verify_totp_or_recovery` (`services/second_factor.py:159-172`) when a submitted
recovery code hash-matched an unused row at SELECT time but LOST the atomic
claim (`rowcount==0`) — i.e. a concurrent request burned it first. This is the
forensic signal of the exact double-redemption the B6 fix defends against.
**Write-amplification bound:** it fires ONLY on a hash-match, so it requires
possession of a valid recovery code (random guesses never match — 2⁴⁰ space);
per burst it is bounded by `argon2_max_threads` (4) and by the route's attempt
limits, which differ. `/login/mfa` consults the per-source `LoginAttempt`
throttle before verifying (when a client-IP trust strategy is configured), bounces
a locked account, and counts every miss, a lost claim included, against the
per-account lockout and the source (`routes/auth.py:281-323`). The step-up
code/password route has no per-source throttle and is bounded by the per-account
lockout alone: it bounces a locked account before verifying, with no audit row,
and counts each miss (`routes/step_up.py:138-148`; §3). It is also self-limiting —
once the code is burned, the
`used_at IS NULL` SELECT filters it, yielding a clean `None` with NO further
`claim_lost` row (regression-pinned by
`tests/services/test_recovery_code_atomicity.py::test_already_consumed_code_rejects_cleanly`).
A lost claim therefore emits this row PLUS the caller's `user.login_mfa_failed` /
`user.step_up_failed` — two rows by design.

**New action (threat-agent library P1, 2026-10): `scenario.threat_community_confirmed`.**
`changes` carries `threat_community` `[old_slug, new_slug]`,
`threat_community_provenance` `[old, "assigned"]` and `row_version`. The
create audit (`scenario.create`) now carries `threat_community` and
`threat_community_provenance` as `[None, value]`. Provenance leaves a review
state only through an analyst-visible choice: the confirm route; an edit-form
save made with the review notice shown; or a wizard save after an active
step-2 selection (the wizard seeds a blank community for a flagged scenario
and finalize refuses a draft without one) — both saves audited as
`scenario.update` with a `threat_community_provenance` diff. The migration
backfill writes no audit rows (the `vuln_framing` precedent). Write
amplification: analyst/admin + CSRF; at most one confirm row per scenario,
because an already-`assigned` scenario returns 409 with no audit — absent a
concurrent race (SQLite; accepted, see the service docstring at
`services/scenarios.py:815-819`: two in-flight confirms can both pass the
review check, so the later one overwrites or fails `BUSY`, and both writes
are audited).

**New action (#199 slice 1, #299, 2026-10, per-function prevention routing, 2026-12): `run.flagged_stale`.** Three
deploy-gated writers, none request-reachable: migration `c4d2e8f1a6b9` (`changes.reason` names the
engine change), the downgrade of migration `a7c2e9f14b63` (#299; `changes.reason` is
"issue-299 org-wide meta controls rollback") and migration `d5b8f3a1c7e2` (prevention routed
per function, register C4a; `changes.reason` is "prevention routed per function") each write one
`run.flagged_stale` row per COMPLETED run they mark stale (`user_id` NULL), bounded by the run
count and idempotent (already-stale rows are skipped).

**New action (#299, 2026-10): `control.org_wide_sweep`.** Written by `_org_wide_sweep`
(`services/controls.py:129`) when a control create, update or soft delete changes the
EFFECTIVE org-wide set (published, operating and flagged org-wide): a flag, status or stage
flip, or an assignment or Correcting Misaligned Decisions link edit on a control that is
effective now. Every COMPLETED run in the org is flagged stale, because an org-wide control
changes every scenario's composition, not only the linked ones. `changes` carries
`runs_flagged_stale` `[None, count]` and `trigger` `[None, name]`, the name one of
`create`, `flag`, `status`, `stage`, `assignments` or `delete`. A library re-sync of an
effective org-wide control sweeps the whole org inside its own `control.resync_from_library`
row (its `runs_flagged_stale` count) and writes no separate sweep row; a save that only
re-stamps confirmations changes nothing and writes nothing. Write amplification: it sits
behind the existing control-write RBAC and CSRF, is at most one row per qualifying save, and
the sweep is idempotent and org-scoped (already-stale runs are skipped; only id, status and
`is_stale` are loaded).

**Changed row (#299, 2026-10): `risk_analysis_run.create`.** `changes` now also carries
`inherited_control_ids_per_scenario` (`services/runs.py:364`, the SINGLE `audit_changes` dict;
the AGGREGATE dict carries the same key), the frozen org-wide inheritance map as plain
hyphenated UUID strings, one key per scenario in the run. The run column is the source of
truth and the audit row is its immutable echo; the list repeats per scenario by design, so it
is bounded by the run's scenario and control counts. A run created before the feature has no
such key in its audit row.

## 11a. Cryptography inventory (CBOM)

Not a trust boundary: an inventory that the boundary sections above draw on. The
cryptography the application uses is recorded as a CycloneDX 1.7 Cryptography Bill of
Materials in `docs/security/cbom.cdx.json`, following the CycloneDX "Authoritative Guide to
CBOM": one `cryptographic-asset` component per algorithm, protocol and class of key material,
the libraries that implement them at the versions pinned in `uv.lock`, `provides` /
`dependsOn` links between them, and the source files where each is used.

**Scope.** The file describes the software: what `src/idraa` and its pinned libraries do,
whatever the deployment, plus the cryptography in the developer scripts, the container build
and the CI definitions. It records classes of key material (type, size, how derived and
where stored), never a value. Operator- and vendor-controlled cryptography (TLS at the edge,
certificates, platform tunnels, operator API tokens, and the TLS settings of a PostgreSQL
connection) depends on where and how the application is hosted and is kept by the operator
as a separate deployment inventory outside this repository. The application itself
terminates no TLS and makes no outbound HTTP(S) request at run time. Its only possible
outbound connection is the database, when the operator configures PostgreSQL; the driver
then authenticates with the method the server requests (SCRAM-SHA-256, MD5 or a cleartext
password), and uses TLS as the operator's `DATABASE_URL` says.

**Not in the inventory, on purpose.** `random.Random` in `src/idraa/services/shapley.py` and
the numpy generators in `fair_cam` are statistical samplers, not cryptography. `uuid4` used as
a row identifier is not listed (the session identifier is). Cookie attributes and security
headers are not cryptographic assets; the boundary sections cover them. Compression and
archive checksums are not listed, nor are HTTP clients in scripts that only reach a local
test server.

**Method.** Each entry was derived by reading the call site, and each library default by
reading or calling the installed version (for example the password-hash parameters come from
a hash the application's own context produced, and the passkey algorithm list from the
registration options the library emits), not from library names. The document was validated
against the CycloneDX 1.7 JSON schema with `cyclonedx-python-lib` (strict validator) and with
`check-jsonschema` against the published `bom-1.7.schema.json`. The manual inventory was
cross-checked with `semgrep` (registry Python and security-audit rule packs), `bandit`
(cryptography, randomness, TLS and urlopen tests) and `cbomkit-theia` (certificate, key,
secret and OpenSSL-configuration files in the tracked tree). Tool versions are in the file's
`metadata.tools`. The scanners reported two `urlopen` build tasks (in the inventory as the
TLS client) and the statistical sampler excluded above, and nothing else cryptographic. They
are vulnerability and file scanners, not inventory tools: the uses that reach cryptography
through a library (the database driver, the PDF library, name-based UUIDs) were found by
review, not by them.

**Kept true by** `tests/unit/test_cbom.py`: the file validates against the CycloneDX 1.7
schema, its references resolve, every library it lists is at the `uv.lock` version
(except the Python standard library and the OpenSSL bundled in the `cryptography` wheel, whose
version is checked by hand), every
cited file exists, and every file under `src/idraa` that imports a listed cryptographic
module (or names one of a few cryptographic standard-library functions) is cited. So a new
file that starts using cryptography, or a version change of a listed library, fails that
test until the inventory is reviewed and updated. The test does not see a new cryptographic
call inside a file that is already cited, cryptography reached through a library that is not
on its list, or a dynamic import; those rest on review under §13. To validate by hand after
an edit, from the repository root:

```
uv run python -c "import sys; from cyclonedx.schema import SchemaVersion; from cyclonedx.validation.json import JsonStrictValidator; e = JsonStrictValidator(SchemaVersion.V1_7).validate_str(open('docs/security/cbom.cdx.json').read()); sys.exit(str(e)[:2000] if e else 0)"
```

**Quantum-vulnerable assets.** The file marks these with a `nistQuantumSecurityLevel` of 0 (its
convention for the level of every other algorithm is stated in `metadata.properties`). The
public-key algorithms at level 0 are three passkey signature algorithms and nothing else:

| Asset (`bom-ref`) | Algorithm | Where | Why it is in use |
|---|---|---|---|
| `alg:ed25519` | Ed25519 (COSE -8) | `src/idraa/services/webauthn_service.py` | On the application's registration list, after the ML-DSA parameter sets, for authenticators without ML-DSA |
| `alg:ecdsa-p256-sha256` | ECDSA P-256 with SHA-256 (COSE -7) | same | Verification only, for passkeys registered before it left the list; new ones are refused |
| `alg:rsassa-pkcs1-sha256` | RSASSA-PKCS1-v1_5 with SHA-256 (COSE -257) | same | As Ed25519 |

New passkeys are offered ML-DSA-65, ML-DSA-87 and ML-DSA-44 (FIPS 204; COSE -49, -50, -48)
first; `alg:ml-dsa-65`, `alg:ml-dsa-87` and `alg:ml-dsa-44` are the post-quantum signature
algorithms in the inventory. Which one a passkey uses is the authenticator's choice from the
list, and the account security page shows it for each passkey.

The three in the table verify authentication signatures at the moment of login; no stored
ciphertext or long-lived confidentiality depends on them. The application implements no key exchange and
no public-key encryption. Everything else in the inventory is symmetric or hash-based:
Argon2id, HMAC-SHA256 (signed cookies, CSRF tokens), HMAC-SHA1 (TOTP, by library default; and
verify-only for session cookies signed by a release before 2026-12, #351), HKDF-SHA256,
Fernet (AES-128-CBC with HMAC-SHA256), SHA-256 / SHA-384 digests and, with PostgreSQL, the
driver's SCRAM-SHA-256.

Two digests are also at level 0, for a different reason: they are classically weak. No
security property of the application's own code rests on either. `alg:sha1` is unkeyed SHA-1
in name-based UUIDs and git commit ids. `alg:md5` is the PDF library's file identifier. MD5
has one conditional security use, which the operator controls and the inventory marks as
such: the database driver answers with its legacy MD5 password method if a PostgreSQL server
asks for it.

## 11b. B11 — Development and release path (developer machine ↔ repository ↔ deployment)

Not on the request path of §1. This is the path by which code and configuration reach the
running application, and every control in §2–§11 is only as good as the code that is
deployed, so it is a boundary in its own right. Added 2026-12-18. Two kinds of evidence
are used: tracked files, cited by line as elsewhere, and GitHub-side settings, which are not
in the tree and cannot be pinned by the citation manifest (§13). The settings below were
read from the GitHub API on 2026-12-26 and are re-read at each periodic re-audit.
`docs/supply-chain.md` describes the same tooling from the dependency side; this section
does not repeat its detail.

**What is on each side.**

- **Developer/operator machine.** One maintainer account administers the repository and
  the deployment, and development, review and deployment are all done from that machine.
  It holds the credentials that act for the maintainer, among them the GitHub CLI's
  credential, the hosting platform's API token and the DNS provider's API token, kept in
  the operating system's credential store and not in the working tree, and the review
  tooling's API key (§12 item 11). Deployment
  configuration and the deploy wrapper are operator-local files that the repository
  refuses to track, as are agent and tool state directories and environment files
  (`scripts/lint_tracked_paths.py:21-69`, run at every commit:
  `.pre-commit-config.yaml:96-99`).
- **Coding-agent sessions.** Implementation and review are largely done by coding-agent
  sessions (the review ceremony's implementers and reviewers; their commits carry a
  `Co-Authored-By` trailer). A session runs on the developer machine under the
  developer's operating-system account, so it is on the developer side of this
  boundary, not a separate principal. What a session may do is set by the operator's
  agent configuration, which is operator-local. The project's route into `main` is the
  same for a session's work as for hand-written work: commit hooks, the pre-push gate, a
  pull request and the required checks.
- **Repository (GitHub).** `main` is a protected branch: GitHub merges a pull request
  into it only when three status checks have passed (`ci-success`,
  `secrets (gitleaks, full history)` and `dependency-review`) on a branch that is up to
  date with `main`, and it refuses force-pushes to and deletion of `main`. The rules
  apply to administrators too. They do not require a pull request or an approving review: what
  GitHub enforces is the three checks; that changes arrive by reviewed pull request is project
  policy (for gate-integrity paths, assumption 3). `ci-success`
  is the aggregator §12 item 12 describes. These rules are repository settings, which
  the account that administers the repository can change (assumption 1).
- **CI (GitHub Actions).** Two tracked workflows. Both run with a read-only token
  (`.github/workflows/ci.yml:22-23`, `.github/workflows/dependency-review.yml:15-16`; the
  repository's default workflow token permission is also read-only), check out without
  persisting that token, and trigger on `pull_request` (`.github/workflows/ci.yml:14-15`),
  never `pull_request_target`, so a pull request from a fork runs without write access.
  No workflow reads a repository secret (`tests/arch/test_workflows_no_secrets.py`, in
  the `gate` job), and the repository defines no Actions secret or variable. Every
  third-party action is pinned to a commit SHA; `zizmor` checks the workflows in the
  `sast` job (`.github/workflows/ci.yml:62-63`), which `ci-success` needs. The `gate` job
  runs the local gate script itself (`.github/workflows/ci.yml:45-46`), so CI and the
  pre-push gate run the same steps from the same file.
- **Deployment.** No workflow deploys the application or holds a deployment credential:
  the only image build in CI does not push (`.github/workflows/ci.yml:146-149`). A
  deployment is a manual act by the operator, on the operator machine. The operator's
  procedure is to deploy through an operator-local wrapper whose deploy command fetches
  `origin/main` and checks that commit out afresh for the build, so that what is
  deployed is a commit on `main` and not the state of a working tree. This is a
  procedure, not something the platform enforces: the platform accepts a deployment
  from whoever holds its token (assumption 1). (The wrapper is untracked, so it has no
  line citation; it was read on the operator machine on 2026-12-26, and refuses to
  release unless the operator names that commit.) The image is built from the hash-pinned
  lock (`uv sync --frozen --no-dev` in the `Dockerfile`) on a digest-pinned base image.
  These build inputs are pinned neither by the lock nor by a hash: the `uv`
  installer, which the `Dockerfile` pins by version only; the Dockerfile frontend image
  (`docker/dockerfile`, tag 1.7), pinned by tag only; and the build backends of the two first-party
  packages (`hatchling`; `setuptools` and `wheel`), resolved from PyPI at build time (§12 item 15).
  The repository also publishes a static site from a separate branch through GitHub
  Pages; that site is not the application, and it rests on the same assumptions as the
  repository.

**STRIDE.**

- **S (acting as the maintainer)**: the credentials that act for the maintainer are held
  in the operating system's credential store, never in a tracked file, and the scanners
  in the **I** row exist to keep them out of the repository.
- **T (code on the way into `main`)**: the required checks above, run by GitHub on its
  own runners, not on the developer machine; the pre-push stage runs the same gate
  locally first (`.pre-commit-config.yaml:138-144`). Run-time and development
  dependencies are installed from `uv.lock` by hash (the build backends are not: §12 item 15), and a pull request that introduces a dependency with a known
  high-severity vulnerability fails `dependency-review`
  (`.github/dependency-review-config.yml:3`). Changes to the workflows, the gate scripts,
  their tests and this document are gate-integrity paths under the review ceremony
  (§12 item 12).
- **T (`main` on the way to production)**: the deploy procedure above takes its source
  from `origin/main`; CI has no route to the platform at all.
- **R**: every commit on `main` after the initial seed is the squash merge of a pull
  request (re-derived from the first-parent history on 2026-12-18), which GitHub records
  together with its checks. Agent-written commits name the model in a trailer. A commit
  hook guards against committing to the project's private archive by mistake: it refuses
  a commit in a checkout whose `origin` is named as that archive
  (`.pre-commit-config.yaml:104-107`).
- **I (secrets leaving the machine)**: gitleaks at commit, over the full history at push
  (`.pre-commit-config.yaml:79-89`) and again in CI (`.github/workflows/ci.yml:119-136`);
  GitHub secret scanning with push protection on the repository; the tracked-path
  denylist above. CI holds no secret, so a workflow run has none to disclose.
- **E (from CI to the repository or to production)**: a workflow run has a read-only
  token, no secret and no deployment credential, so code that runs in CI (a pull
  request's own changes, a dependency, an action) cannot write to the repository or
  reach the deployment from there.

**Scanners.** Each sees a different thing; none is a substitute for another.

| Scanner | Looks at | Where it acts |
|---|---|---|
| gitleaks | committed content, full history | commit and push hooks; required check |
| GitHub secret scanning | pushed content, provider token formats | push protection; Security tab |
| `scripts/sca_gate.py` (pip-audit) | the runtime dependency set (`scripts/sca_gate.py:121-125`) | local gate (`scripts/run_local_gate.py:458`), so also the `gate` job |
| `dependency-review` | dependencies a pull request adds or changes | required check |
| Dependabot alerts and security updates | the whole lock file, dev dependencies included | Security tab; pull requests (security updates enabled 2026-12-18) |
| Dependabot version updates | the lock file, the workflows' actions, the base image (`.github/dependabot.yml:5-40`) | monthly pull requests; a release-age cooldown for packages and the base image |
| CodeQL (GitHub default setup) | first-party code and the workflows | pull requests, pushes to `main` and a weekly run; Security tab |
| `ruff` security rules, `zizmor` | first-party Python; the workflows | `sast` job, needed by `ci-success` |

Findings that land in the Security tab are triaged by the maintainer; the checks that
block a merge are the three required ones.

**Assumptions this boundary rests on.** The repository cannot enforce these itself.

1. The maintainer's machine, its operating-system account, and the maintainer's GitHub,
   hosting-platform and DNS accounts are under the maintainer's sole control. The
   controls above check the content of what is pushed and merged; they do not
   distinguish the maintainer from another holder of the maintainer's credentials.
2. Agent sessions act within the permissions the operator gives them, and treat text
   from outside the repository as data, not instruction.
3. Changes to gate-integrity paths are reviewed before they merge. That is project
   policy, carried out by the review ceremony.
4. What is deployed is what `main` holds at that moment, so the checks on the way into
   `main` are the checks on what reaches production. The exception is the deployment
   configuration (VM shape, environment, mounts), which is operator-local and passes through
   none of these checks.
5. GitHub, the hosting platform and the DNS provider enforce branch rules, run workflows
   and store credentials as they document.

The credentials on the operator machine are part of the operator's deployment inventory
(§11a, scope), together with their rotation; neither is recorded in this repository.

## 12. Known gaps / follow-ups

None of these are active vulnerabilities as of this sweep — they're the
places where the *control* depends on convention/review rather than an
automated gate, which is exactly what the security-auditor persona (§13, and
`CLAUDE.md` → Review ceremony → Security-auditor persona) exists to keep
watching:

1. Org-scoping discipline (§7) is **gate-enforced as of 2026-08-05**
   (`scripts/lint_org_scoped_lookups.py`) for its one specific shape (bare
   `.get(Model, id)`), with the `organization_id` Compare bound to the looked-up row when the result is assigned to a simple name (#151) but the `*_for_org*` name heuristic and the no-binding fallback still function-wide; still convention-only for any other shape a future
   lookup might take. Allowlist currency is gate-enforced since 2026-10-01 by the parity test cited in §7.
2. Audit-logging coverage (§11) is spot-checked, not exhaustively matrixed.
3. ~~`CLAUDE.md`'s role list (§6) and VM-envelope figures (§10) are stale~~ —
   **CLOSED 2026-08-05**: both corrected in CLAUDE.md the same day, each with
   an inline "Corrected 2026-08-05" note (both notes since removed from the now operator-local file) recording the stale value (the VM
   note dates the drift to ~5 weeks; the role note records the duration as
   unknown). See §10's and §6's resolved drift flags. Note the first closure
   attempt carried the pre-audit VIEWER undercount ("2 routes") into
   CLAUDE.md's own correction note — fixed to 7 in the same re-audit, which
   is the kind of thing only a cross-document check catches.
4. `fly.toml:4`'s `uat-deploy.yml` comment (§2) references a workflow file
   that doesn't exist, and the operator-local deploy wrapper's token-rotation note still says to
   copy the deploy token into an Actions secret for it. No such secret exists (checked
   2026-12-26), but following the note would put a deployment credential in CI, against §11b.
   Both are operator-local comments to correct. Still open.
5. ~~`REVIEWER` (§6) functions almost entirely as a read-only allowlist member~~
   — **CLOSED 2026-10-23**: the owner kept the reviewer role read-only by design;
   promotion stays analyst/admin (#51; help copy #285). Not a defect.
6. The `uat_basic_auth` boundary (§2a) was **entirely absent** from this
   document's first version — found only by the 2026-08-05 full re-audit, not
   by any per-PR review. Since 2026-12
   `tests/arch/test_threat_model_names_every_middleware.py` fails when an installed middleware
   (its class name, or the dispatch name of a function-style one) is not named in backticks in
   this document, so a future middleware can no longer go unmentioned the same way. Residual: it
   checks that each middleware is NAMED, not that its boundary analysis is adequate; §13's
   cadence remains the only control for that.
7. **Cross-org 404 access logging (C1 partial, 2026-08-09).** RBAC 403s now log
   (§6/§11), but a cross-org `*_for_org` **404** — the IDOR-probe signal — still
   leaves no request-level trace carrying user identity. A proper fix is a
   request-access-log middleware (bounded, authenticated-only, to avoid
   amplifying anonymous asset 404s), out of scope for the C1/C2 cheap-win batch
   because it changes the middleware stack. Tracked in GHSA-46jj-823j-mjj9's open checklist (C1).
8. ~~**Non-atomic per-account lockout counter**~~ — **CLOSED 2026-08-15.**
   `register_failed_login` (`services/auth.py:419-460`) was a plain
   read-modify-write (`user.failed_login_count += 1`) that lost increments under
   concurrency (~1 of 5 retained). It now does a guarded
   `UPDATE users SET failed_login_count = failed_login_count + 1` with a `CASE`
   lock and `RETURNING` (reflected via `set_committed_value` under
   `synchronize_session=False`), so N concurrent misses each count and the lock
   trips at the true threshold (verified 5-of-5 vs the old 1-of-5). See §3
   D/brute-force. `reset_login_throttle` stays a blind set (not a
   read-modify-write, mutually exclusive with the failure path). The deferred
   follow-up that this document previously named is done.

9. **CSRF: pre-login forms share one anon binding (GHSA-46jj-823j-mjj9 B4 residual, 2026-09).**
   `/login`, `/login/mfa`, `/login/passkey/*` and `/setup` bind to the fixed
   anon value, so an attacker-minted anon token is valid there: login CSRF is
   not prevented on the pre-login forms; they rest on SameSite=Strict + the
   cookie's host scoping alone. The cookie rename is done (#294): in prod
   the cookie is `__Host-csrf_token`, which blocks subdomain cookie tossing of
   the CSRF cookie; the shared anon binding REMAINS (an anon token is mintable
   by anyone and valid on those forms). Follow-up: optionally bind
   `/login/mfa` to the MFA-pending cookie.
10. **CSRF: a leaked token lives as long as its session (GHSA-46jj-823j-mjj9 B4 residual).** It is
    bound to one session cookie but not rotated, so a leak is usable for that
    session's 14-day absolute TTL. A forced reload on the first POST after a
    session change discards typed-but-unsaved values on that page (drafts are
    server-side and intact); a one-shot "session changed" notice is a UX
    follow-up.
11. **Out of scope: developer tooling.** Two developer-machine tools send excerpts of this
    repository and review text (claims, findings) to the TypeSafe API: the curation checker
    (`scripts/curation_check/`) and the review clerk (configured by `clerk.toml`; see
    `.clerk/README.md`). Unpublished head-commit content leaves the machine through the clerk's
    judge only on a run given `--external` (`clerk.toml` sets `allow_external_judge = "per-run"`);
    embargoed work and every plan-gate run `--no-external`, which refuses `--external`; the
    curation checker has no `--no-external` switch: a live run (`--judge jev`, the default) sends
    the working tree's library entries, unpushed edits included, and `--judge replay` sends
    nothing. The clerk reads the
    API key only from the OS keyring (macOS Keychain; on Linux the secret service); the checker
    from the Keychain or, off macOS, from a per-command environment variable. CI never
    holds the key (pinned by `tests/arch/test_workflows_no_secrets.py` since 2026-10-23), and neither tool is a boundary of the running application. Listed so the
    quarterly re-audit knows the flows exist. §11b covers the developer machine as a
    boundary; this item covers only what these two tools send off it.
12. ~~**Merge-gate integrity (#277)**~~ — **CLOSED 2026-12-12.** Every test this document
    names as a pin blocks a merge only through `ci-success`. It used to fail only when a
    needed job's result was `failure` or `cancelled`, so a needed job that gained a
    job-level `if:` (result `skipped`), `continue-on-error`, or a step ending in `|| true`
    stopped gating silently — including §13's citation-freshness test (in the `gate` job)
    and, since 2026-10-23 (#158), `dast`. It now also fails on `skipped`
    (`.github/workflows/ci.yml:216-218`), and keeps `if: always()` so a failed need cannot
    skip it. `tests/arch/test_ci_runtime_smoke_wiring.py` (run in the `gate` job) pins that
    condition (one bare `exit 1` step carries it) and closes the known ways a needed job
    reports success without running the check its `run:` names: no job-level `if:` or `continue-on-error`, no step-level
    `continue-on-error` or `if:`, no `IDRAA_GATE_SKIP_*` or `PYTEST_ADDOPTS` in a workflow,
    no `shell:` override or `defaults.run.shell`, no reusable-workflow job or local or
    container action standing in for steps the rules cannot see (SHA-pinning of the remote
    actions is zizmor's, in `sast`), no `||` and no `set +e` / `set +o errexit` in a `run:`,
    and exactly one job named `ci-success` across the workflows. Residual: the `run:` check
    matches shell shapes, not exit status, so a command that masks its own status inside a
    script or tool a step invokes is not matched (changing those scripts is its own reviewed
    gate-integrity change), nor is a failing command that `bash -e` does not stop on or
    whose status the script overrides (the default `run:` shell is `bash -e` without
    `pipefail`): a pipeline whose failing command is not the last one, a non-final `&&`
    member, an `if` / `while` / `!` test, a backgrounded command, a `$(...)` inside another
    command, a `trap ... exit` handler, or a switch name assembled inside the script. Nor
    does the test pin what each needed job's check command is (only the runtime-smoke
    command is pinned), so replacing a check outright is an ordinary content edit to a
    gate-integrity path. The pin lives in the same repository as `ci.yml`; every edit to
    `.github/**` or `tests/arch/**` is, by project policy (the review ceremony's
    gate-integrity paths, not a GitHub-enforced review), a reviewed change.
13. ~~**WebAuthn login: an inactive user's passkey use leaves no audit row (C3 in
    GHSA-46jj-823j-mjj9).**~~ — **CLOSED 2026-12.** `login_passkey_verify` still writes
    `sign_count`/`last_used_at` before its active-user check; the inactive branch
    (`routes/auth.py:438-457`) now also writes a `user.login_passkey_inactive` row (§11) when
    the credential's owner exists, pinned by `tests/integration/test_login_passkey.py`. The
    counter still advances for an inactive account (the request-end commit persists it).
    Accepted: the assertion did verify, the account is already inactive, and the advance only
    makes a resend of that assertion fail the counter check. The new rows are bounded one per
    consumed challenge, with no per-account ceiling (§11).
14. **Attribution leave-one-out time grows with the square of a scenario's control count
    (#299, #301).** Leave-one-out has no control cap, there is no per-scenario cap
    on links (explicit plus inherited org-wide), and the evaluation budget (§10) counts
    evaluations, not their cost, so one run can hold the attribution slot for a long time while
    every other run's attribution queues behind it. Availability only: memory stays bounded by
    the byte budget. Tracked in #301.
15. **Build backends and two image-build inputs are not hash-pinned.** `hatchling`, `setuptools` and `wheel` are resolved from
    PyPI whenever the first-party packages are built, and the image installs `uv` by version
    without a hash. A malicious release of a build backend, or of one of its own
    dependencies, would run in the image build, in CI and on the developer machine, outside the
    lock, its hashes and the release-age cooldown. The exposure from the other two is narrower, in the
    image build only: a tampered file for the pinned `uv` version, or a moved tag for the
    Dockerfile frontend image. Fix: pin the backends and `uv` by hash (hashed build constraints,
    or a hash-checked install) and the frontend image by digest.
16. **Tracked elsewhere, listed so the re-audit sees them:** the first-org scoping source (§7,
    #293); the audit-bucket side channel if audit access is ever widened (#284); removal of the
    verify-only SHA-1 session-cookie fallback (§11a, #351).

## 13. Keeping this document current

This is a living document, kept current three ways.

**Reactive (per-PR).** `CLAUDE.md` → Review ceremony → Security-auditor
persona (operator-local, as is the `security-auditor` skill it loads) requires the security-auditor role to check, at every milestone
PR-gate and whenever a PR touches a boundary listed in §2–§11b, whether this
document needs updating — and to include that update in the same PR rather
than deferring it; since #262 every design spec's Risk-assessment table names the boundaries it changes, checked at the plan-gate. A boundary section whose file:line citations no longer
match the code is itself a finding.

**Periodic (full re-audit).** The reactive pass alone is provably
insufficient — the **first** full re-audit (2026-08-05, same day the doc
was written) found: an entire boundary missing (§2a, `uat_basic_auth`, the
outermost layer in the request path); the §1 diagram ordering B2 before B3
when the wire order is the reverse; a citation pointing 18 lines past a
file's EOF; two independently miscounted claims (step-up call sites, VIEWER
routes); and several citations silently invalidated by a *later, unrelated* PR
that inserted comment lines earlier in a cited file. None of those were the
kind of thing a per-PR review would surface, because none of them were "a
PR touched this boundary."

Cadence: **a full re-audit at least quarterly, and after any PR that adds or
removes middleware, an auth mechanism, or a route-gating dependency.** The
method that works (used for the 2026-08-05 pass): three parallel reviewers
split §1–§5 / §6–§8 / §9–§13, each instructed to open every cited file:line
and independently re-derive every counting claim, rather than confirming the
doc's own prose. Findings are then applied as one consolidated pass.
This section records corrections to the document. A suspected defect in the code goes through
the private route in `SECURITY.md` and is described here once its fix is published.

**Cryptography inventory (§11a).** Re-derive `docs/security/cbom.cdx.json` from the code, and
ask the operator to refresh the deployment inventory, after any change to a cryptographic
library (added, removed or version-bumped) or to a cryptographic call site, and whenever
the published post-quantum transition dates change: NIST IR 8547,
the CA/Browser Forum's certificate requirements, or the browsers' and authenticators' support
for post-quantum signature and key-exchange algorithms. The drift test catches only part
of the first trigger; §11a says which part.

**Development and release path (§11b).** Re-read §11b against the tree and against the
GitHub-side settings (branch protection, the default workflow token permission, the defined
Actions secrets and variables, and which scanners are enabled) at every periodic re-audit, and
after any change to a workflow's triggers, permissions or secrets, to branch protection, to
who can administer the repository, the deployment or the domains, to where or how a deployment is started,
to where the operator's credentials are kept, or to the set of scanners. The citation manifest
pins the tracked files §11b cites; it cannot pin a GitHub setting or the untracked deploy
wrapper, so those are checked by hand each time.

Practical note for re-auditors: the highest-yield check is not "is this
mechanism still correct" (they usually are) but "did an unrelated edit to a
cited file shift the line numbers." Insertions early in a long file
invalidate every later citation into it silently and en masse.

**Second full re-audit (2026-10-23).** Run by the method above, in the same split: three parallel
reviewers over §1–§5 / §6–§8 / §9–§13, each opening every cited file:line and re-deriving every
counting claim from the tree. Cited ranges checked: 81 + 60 + 87 (HOLDS 75 / 58 / 85, DRIFTED 1 / 0 / 0,
WRONG 5 / 2 / 2, DEAD 0 / 0 / 0). The findings were applied as one consolidated pass (#263). The two
highest-yield classes this time were counting claims gone stale after later PRs, and mechanisms with
no entry at all (the `reset-mfa` factor reset in B2, the σ and SME-row caps in B10; both now documented).

**Third full re-audit (2026-12-26).** Same method and split. It was due early: #315 added a
route-gating dependency (`require_export_role`) in November, which the cadence above makes a
trigger, and the audit was not run then. 307 cited ranges were opened and 56 counting claims
re-derived. The corrections in this document were applied as one consolidated pass. The most
useful classes this time were prose left behind by a later fix (a removed selector still counted, a lookup
still called unscoped after #292), a memory budget that had gained a term its citation did not cover,
and build inputs outside the lock (§12 item 15).
Last full re-audit: 2026-12-26; the next is due 2027-03-26.

**Automated (citation freshness, 2026-10).** The backticked `file:line` citations in this
document and in `docs/reference/fair-departures-register.md` are compiled by
`scripts/clerk_manifests.py` into `.clerk/manifests/citations.json`, one entry per cited
range, each pinned to the text of its first substantive line, on which the citation starts.
`tests/scripts/test_clerk_manifests.py::test_committed_manifest_is_fresh` fails the merge gate
when a cited anchor line moves or a citation is edited without regenerating. The generator
refuses to re-anchor code that moved under an unchanged citation when that anchor text is no
longer anchored as often in the same document and file, unless the author names the site with
`--accept-drift`, recorded as a line in the commit and PR bodies; it accepts a re-cite collision (a
correct re-cite whose new anchor line held another citation's anchor); and it refuses a second
citation of the same site within one document, so each site is cited once per document and later
mentions refer back to it in prose. What this pins: the first anchor line of every cited range.
What it does not: lines inserted, deleted or edited after the anchor inside a range, and where a
range ends; which occurrence an anchor means when its line recurs in the same file (46 do today;
`--verbose` lists them), so a sibling block inserted, deleted or reordered above such an anchor
can leave a stale citation green; cited lines swapped or rotated in the code under unchanged
citations; a stale citation offset by a newly added citation on the moved text (one new citation
can cover a whole chain of stale ones, or an in-place edit when it lands on an identical line, or
copy an old line number while the original is re-cited); a citation re-cited to the wrong line,
which can let a forgotten neighbour pass (the pre-flight accepts these three; the orchestrator's
base-manifest `clerk gate` run reports them, not CI); the prose counting claims; the
meaning of a citation (a correct line can still support a wrong sentence);
citations of `fly.toml` (deployment config, deliberately untracked); citations without a line
number or not written in backticks; anything inside the fenced section 1 diagram. For this
document those remain this section's re-audit scope; for the departures register they are owned
by the per-PR methodology review (the `methodology-reviewer` skill's register checklist), not by
this section's periodic re-audit, which covers this threat model only. A bare file name that
exists in two places (`auth.py`) and a bare continuation (`:NNN`) are refused by the generator,
so every citation here names its file and, where needed, its directory. The drift guard is the
author's pre-flight: a hand-edited manifest, or one regenerated with `--accept-drift`, passes
the CI freshness test; the orchestrator's base-manifest `clerk gate` run and the security
review of the manifest diff are the checks that catch it.
