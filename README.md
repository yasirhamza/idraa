# Idraa

Quantitative cyber-risk analysis platform — FAIR methodology, control-aware modeling (FAIR-CAM), Monte Carlo simulation, financial impact analysis, and executive reporting.

**Status:** in production UAT; evaluation self-hosting supported via Docker Compose. See [ROADMAP.md](ROADMAP.md) and the [intro deck](https://yasirhamza.github.io/idraa).

## Screenshots

| Dashboard | Loss exceedance | Scenario wizard |
| --- | --- | --- |
| [![Idraa dashboard for an evaluation org: residual annualized loss $494.99k with a $67.79k–$1.51M modeled range, control value $801.93k/year (modeled 62% reduction, 26.7× control ROI), and loss-exceedance curves with and without controls](docs/readme/dashboard-2026-07.png)](docs/readme/dashboard-2026-07.png) | [![Aggregate-run detail: loss-exceedance curves comparing with-controls and without-controls loss distributions against an $8M-at-5% risk appetite line, with PDF report and Excel verification-workbook export buttons](docs/readme/loss-exceedance-2026-07.png)](docs/readme/loss-exceedance-2026-07.png) | [![Scenario wizard, step 1 of 6: picking a starting scenario from the curated library, filterable by asset class and threat actor](docs/readme/wizard-2026-07.png)](docs/readme/wizard-2026-07.png) |

## What it does

- **Scenarios** — FAIR-grounded risk scenarios (Threat / Asset / Method / Effect), authored via a guided SME-elicitation wizard with mixture-pooled multi-SME estimates, cloned from the curated library, imported from CSV/JSON, or drafted from an existing qualitative risk register (converter output is a prior for analyst review, never auto-final).
- **Library** — 99 published curated scenario archetypes (102 seed rows; 3 deprecated by merges) with primary-cited FAIR distributions (IRIS sector anchors), three-tier provenance, and a per-org override layer with versioning + audit.
- **Controls** — FAIR-CAM control modeling with sub-function assignments, framework crosswalks (NIST CSF, CIS v8, MITRE ATT&CK), an ATT&CK coverage view, and a curated control library.
- **Analysis** — native Monte Carlo engine (single-scenario and portfolio AGGREGATE runs), full sample persistence, VaR/ES tail ladder, loss-exceedance curves, and per-control Shapley + if-removed attribution with control values reported as weight-robustness ranges.
- **Reporting** — executive web dashboards and tiered PDF reports with snapshot provenance; audited CSV/JSON exports.
- **Platform** — session auth with passkey/TOTP MFA and step-up re-authentication for sensitive operations, RBAC (analyst / reviewer / viewer / admin), a first-class audit log, multi-currency support, and a mobile-responsive, installable UI.

This is the v3 ground-up rebuild, succeeding a Streamlit prototype (v1 RiskFlux) that validated the FAIR math but whose UI didn't survive, and an unfinished Node/Remix/MongoDB attempt (v2 RiskFlow). The validated `fair_cam` engine from v1 carries forward as v3's calculation core.

## Try it (evaluation)

```bash
git clone https://github.com/yasirhamza/idraa && cd idraa
cp .env.example .env   # then set SESSION_SECRET + MFA_ENCRYPTION_KEY (see file)
docker compose up -d --build   # (Docker Compose ≥ 2.24)
open http://localhost:8000/setup   # first-run admin creation
```

That's a Postgres + app stack: the `app` container runs `alembic upgrade head` before it starts serving, and `docker-compose.yml` reads `.env` via `env_file:` — every uncommented line there lands in the app's environment (see `.env.example` for which vars are safe to leave commented). If this instance is reachable from anywhere other than your own machine, set `ENVIRONMENT=prod`, a real `WEBAUTHN_RP_ID` + `WEBAUTHN_ORIGINS` (passkeys are bound to the RP-ID for good — get it right before the first enrollment), and put a TLS-terminating reverse proxy in front of it with `FORWARDED_ALLOW_IPS` set to the proxy's address so uvicorn trusts its forwarded headers. The current license permits this kind of evaluation self-hosting; it does not permit other use (see License below).

## How it's built

**Stack:** FastAPI + Jinja2 + HTMX/Alpine for the UI (no JS build step), SQLAlchemy 2 + Alembic for persistence, SQLite for dev/test, Postgres for compose, and SQLite or Postgres in production (the reference production deployment runs SQLite on a persistent volume).

**Engine:** a native Monte Carlo simulator drives FAIR-CAM Boolean control composition (with κ meta-reliability coupling for meta-controls), per-control Shapley and if-removed attribution, and weight-robustness ensembles that express FAIR-CAM's composition-weight uncertainty as ranges rather than a single point estimate. `fair_cam` is first-party and is the only place FAIR math is computed — the app layer never re-derives it.

**Verification discipline:** every run ships an independent in-Excel verification workbook (LET/RANDARRAY dynamic-array Monte Carlo) that reproduces sampling and ALE from the same inputs, hand-derived math anchors pin the engine's statistical assumptions in tests, and a pre-push local gate (ruff + mypy + pytest) mirrors what CI would run.

**Methodology, in the open:** Jones & Freund warn that anyone who changes the FAIR model's branches, relationships, or weights must be prepared to defend the change and have it evaluated in an open forum (*Measuring and Managing Information Risk*, 2nd ed., Elsevier, 2026, p. 42). The documents below are that defence; open an issue against a specific entry to challenge one.

- [Register of departures from FAIR and FAIR-CAM](docs/reference/fair-departures-register.md) — every branch, operator, weight, and default where Idraa differs from or fills a gap in the standards, each with a provenance class, rationale, code location, and how to evaluate it. Mirrored in plain English in the in-app Help ("Where Idraa departs from FAIR").
- [Why composition weights are not identifiable from one organisation's data](docs/reference/control-weight-identifiability.md) — the argument behind reporting control value as a range instead of a point.
- [FAIR-CAM methodology notes](docs/reference/fair-cam-methodology.md) — the Standard's structure as implemented, what was removed as not-FAIR, and the known limitations.
- [Reference docs index](docs/reference/) — calibration sources, loss-form model, τ calibration, weight robustness, and the rest.
- [Threat model](docs/security/threat-model.md) — the security boundaries the app is audited against.

## Configuration

Full reference: [`.env.example`](.env.example) (copy to `.env`; every variable there is either active or ships commented out with an example value — uncomment what you set).

| Variable | Purpose |
| --- | --- |
| `SESSION_SECRET` | Cookie-signing secret. Required; compose refuses to start without it; prod requires 32+ characters. |
| `ENVIRONMENT` | `dev` \| `prod` \| `test`. `prod` turns on secret/WebAuthn/MFA-key boot hardening — set it for any instance reachable over a network. |
| `DATABASE_URL` | SQLAlchemy DSN. Ignored under `docker compose` (compose pins the bundled Postgres service); applies to non-compose runs. |
| `AUTH_MFA_POLICY` | `required` (default) or `optional` — whether every user must enroll a second factor at first login. |
| `MFA_ENCRYPTION_KEY` | Encrypts stored TOTP secrets at rest. Falls back to a `SESSION_SECRET`-derived key in dev/test; prod refuses to boot without a distinct 32+ character value. |
| `WEBAUTHN_RP_ID` | Passkey relying-party ID — your registrable domain, no scheme/port. Permanently binds enrolled passkeys; prod refuses to boot on the `localhost` default. |
| `WEBAUTHN_ORIGINS` | Comma-separated `https://` origins that must match `WEBAUTHN_RP_ID`'s host (or a subdomain). |
| `FORWARDED_ALLOW_IPS` | IP address(es) of your reverse proxy, so uvicorn trusts its forwarded headers. Set it to the proxy's actual address, never `*` — a proxy appends to `X-Forwarded-For` rather than replacing it, so `*` (which trusts the leftmost entry) lets any client that can reach the app port directly forge a trusted "client IP". |
| `TRUSTED_CLIENT_IP_HEADER` / `TRUSTED_PROXY_COUNT` | The per-source login throttle needs one of these set to attribute failures per client — a dedicated overwrite-protected header (`TRUSTED_CLIENT_IP_HEADER`, e.g. Fly/Cloudflare/Azure) for edges that provide one, or an exact hop count (`TRUSTED_PROXY_COUNT`) for `X-Forwarded-For`-only edges (AWS ALB, GCP LB, nginx); unset, the per-source throttle no-ops (the per-account throttle still applies) — see `.env.example` for per-platform values. |

## Development

Prerequisites: Python 3.11.5+, [uv](https://docs.astral.sh/uv/), Docker Desktop.

```bash
# First-time setup — BOTH pre-commit stages are required
uv sync --extra dev
uv run playwright install chromium
uv run pre-commit install                       # per-commit lints
uv run pre-commit install --hook-type pre-push  # branch gates + local verification gate

# Local verification gate (a fast local mirror of the CI gate; runs on push):
# ruff check + ruff format --check + mypy + fast pytest. Runs automatically
# on `git push`; run manually with:
uv run python scripts/run_local_gate.py

# Individual tasks
uv run python -m idraa.tasks lint
uv run python -m idraa.tasks typecheck
uv run python -m idraa.tasks test
uv run python -m idraa.tasks e2e

# Run the dev server
docker compose up -d --build
curl http://localhost:8000/healthz
docker compose down -v

# Database migrations
uv run alembic upgrade head
```

Operational tuning (MC iteration caps, retention, memory patterns) is documented in `src/idraa/config.py` docstrings and `.env.example`.

## License

**Source-visible, all rights reserved.** No license is currently granted: you may
read this code, but you may not use, copy, modify, or redistribute it. A license
will be chosen at product launch. Evaluation self-hosting (running your own instance to assess the product) is welcome; any other use needs a license grant.

## Third-party components

Idraa incorporates a small amount of third-party open-source code, which remains
under its own (permissive) license — the "all rights reserved" above covers
Idraa's own code, not these incorporated portions. Notices and full license
texts are in [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md), most notably a
Python port of the `collector` (tidyrisk) quantile-fitting and opinion-pooling
routines, used under the MIT License (© 2018 David F. Severski).

## Trademarks

FAIR™ and FAIR-CAM™ (Factor Analysis of Information Risk / FAIR Controls
Analytics Model) are trademarks of the FAIR Institute; Open FAIR™ is a trademark
of The Open Group. Idraa implements these published methodologies and is **not
affiliated with, sponsored by, or endorsed by** the FAIR Institute or The Open
Group. References to the standards are nominative — they describe what the
software implements.
