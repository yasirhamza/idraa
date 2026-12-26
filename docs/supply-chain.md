# Supply-chain security posture

This document describes the supply-chain controls on `yasirhamza/idraa`: what
runs, where, what it catches, and how to check whether an advisory affects a
checkout of this repo. It is the posture as shipped; design rationale is
maintained operator-locally.

## 1. Six layers

| # | Layer | Mechanism | Enforcement point |
|---|---|---|---|
| 1 | Dependency integrity | `uv.lock` pins every run-time and dev package by exact version + sha256 hash (the first-party packages' build backends and the image's `uv` installer are outside it: `docs/security/threat-model.md` §12 item 15); `uv lock --check` fails the gate on pyproject/lock drift | local gate + CI `gate` job |
| 2 | Dependency vulns (SCA) | `dependency-review-action` on PRs (delta, severity-based) + Dependabot alerts (standing tree) + `pip-audit` in the local gate (queries the PyPI vulnerability service; fixability-based) | PR checks + Security tab + pre-push |
| 3 | CI/build hardening | `ci.yml`'s `gate` job runs `scripts/run_local_gate.py` verbatim, so CI cannot drift from the local authority; every `uses:` is SHA-pinned with a version comment; top-level `permissions: contents: read` | GitHub Actions |
| 4 | Build/release transparency | Docker base image digest-pinned (both stages); CycloneDX SBOM generated from `uv.lock` on every `main` push, uploaded as a sha-keyed artifact | CI + `Dockerfile` |
| 5 | First-party SAST | `ruff check --select S` in the local gate, re-checked by the named blocking `sast` CI job (`ruff check --select S` — same tool + same pyproject config, so findings cannot diverge); `zizmor` lints the workflows; CodeQL (Python, JavaScript and the workflows) advisory on PRs, pushes to `main` and a weekly run | gate + `ci-success` + Security tab |
| 6 | Outbound-leak control | gitleaks (staged at commit; full-history at push via a dedicated pre-push hook; full-history again in CI) + a tracked-path denylist (`scripts/lint_tracked_paths.py`) independent of content scanning | pre-commit / pre-push / CI `secrets` |

This is the standard GitHub-native toolkit, wired so the local gate stays the
actual merge authority and CI is its drift-proof mirror, not a second,
independently-maintained copy of the same rules.

**Enforcement keystone (branch protection, armed 2026-07-19):** merging to
`main` requires three status checks — `ci-success` (an aggregator over the
deterministic core: `gate`, `secrets`, `sast`, `dast`, `runtime-smoke`; it fails
unless every one of them reports `success`, so a skipped job fails it too),
`secrets (gitleaks, full history)`, and `dependency-review`. `runtime-smoke`
installs with `--no-dev` and imports every `idraa` / `fair_cam` module plus an
async SQLAlchemy round-trip, so a runtime dependency masked by a dev extra
fails CI. `docker-build` (image build exercised on every PR against the
digest-pinned base) and `notebook-smoke` run visible-but-advisory so a flaky
job can never wedge merges; the advisory
Playwright e2e job and the Windows matrix job were retired 2026-07-19
(rationale recorded in `ci.yml`).

## 2. SCA triage policy

Two SCA layers, deliberately different rules — they will not always agree.

- **PR delta gate — `dependency-review-action`, severity-based.** Runs on
  every PR into `main`; fails when the PR *introduces* a dependency with a
  known vulnerability at `HIGH`+ (`fail-on-severity: high` in
  `.github/dependency-review-config.yml`). It only sees what changed in the
  PR, so it cannot wedge on a pre-existing finding — those are
  Dependabot-alert territory.
- **Local gate — `scripts/sca_gate.py`, fixability-based.** Runs
  `pip-audit` against the locked runtime set on every push. The export is
  flattened marker-agnostically (#182): every runtime-export pin is audited whatever its
  environment marker, including `python_full_version` forks and
  platform-only pins the running interpreter would otherwise skip; forked
  pins of one package are spread across separate requirement files and the
  results unioned. A pin pip-audit skips or drops fails the gate closed.
  Dev-extra and `curation`-extra packages (`curation` pulls in typesafe-sdk,
  httpx2, httpcore2, truststore and, emscripten-only, httpx2-jsfetch) are
  outside this gate and are covered by Dependabot alerts and the
  dependency-review PR check.
  **Severity-data caveat:** pip-audit's JSON reports fixability, not
  severity, so the local gate cannot replicate the PR gate's severity rule —
  it fails on any *fixable, unsuppressed* vulnerability and warns on
  unfixable/suppressed ones. Strictly stronger on the dimension it can see
  (also catches standing-tree and MEDIUM/LOW fixables), but not a severity
  gate.

Both use the same suppression shape — one advisory id per line, immediately
preceded by a reason + review-by-date comment — in two separate,
non-interchangeable files: `.github/dependency-review-config.yml`
(`allow-ghsas`, PR gate) and `scripts/sca_suppressions.txt` (local gate,
format machine-enforced — `parse_suppressions()` raises on a bare id).

Expected response to a fixable local-gate finding: bump the dependency in the
same change. Suppress only when a bump is itself breaking. Offline hatch:
`IDRAA_GATE_SKIP_AUDIT=1` skips only the audit step; document why in the
commit that uses it.

**Release-age cooldown (added 2026-08-19).** The `uv` and `docker` Dependabot
updaters never select a release younger than 7 days (`cooldown:
default-days: 7` in `.github/dependabot.yml`). Rationale: hash-pinning
(layer 1) verifies the integrity of whatever version is bumped to — it does
nothing if the bump lands on a release that is *itself* malicious. The
March 2026 Trivy → LiteLLM campaign sat exactly in that gap: a poisoned
build of a *security scanner* was live for days and poisoned LiteLLM wheels
for ~40 minutes, exfiltrating CI secrets from ~2,500 organizations before
quarantine. A release-age floor structurally outlasts that
detection/quarantine window. The cooldown applies to version updates only —
Dependabot **security** updates bypass it by design, so CVE fixes still
arrive immediately. The `github-actions` updater does not support cooldown;
the equivalent control there is SHA-pinned `uses:` plus human-merged monthly
group PRs.

## 3. Outbound-leak surface

- **gitleaks**, three points: staged-content at commit; a genuine full-history scan at push (a dedicated pre-push hook running `gitleaks git`); and full-history again in CI as the backstop against a bypassed local hook. False positives are suppressed via the tracked `.gitleaks.toml` allowlist — reason-annotated, so suppressions are reviewable diffs rather than lost knowledge.
- **Tracked-path denylist** (`scripts/lint_tracked_paths.py`): fails if any
  *tracked* file matches local tool/agent state, secrets-shaped files, or
  databases — content-independent, catches whole-file/dir accidents gitleaks
  can miss.
- **Must never leave the machine:** `.env`/`.env.*` (`.env.example` is the
  sole allowlisted template), SQLite DB files and their WAL/SHM/journal
  siblings, agent/tool state dirs (`.claude/`, `.superpowers/`,
  `.memsearch/`, `.design-sync/`, `docs/memory/`), and key material (`.pem`,
  `.p12`, `.jks`, `.keystore`, `local.properties`).
- **Image build context:** `.dockerignore` excludes `.env`, so local secrets
  cannot enter a built image even on a machine with a populated `.env` —
  runtime secrets reach the container exclusively through compose's
  `env_file`/`environment` delivery, never baked into layers.
- **Licensed-material rule.** Nothing enters this tree unless first-party or
  under a verifiably permissive license, vendored deliberately with
  provenance recorded (§7). This repo is source-visible with no license
  grant (`README.md` § License); material copied in from elsewhere must not
  carry terms this repo cannot honor. Review discipline, not an automated
  gate.

## 4. Deliberate keeps (with rationale)

- **Production images are not provenance-attested.** Deployable images are
  built outside public Actions; attestation would require either building
  them in public CI or granting this public repository deploy credentials —
  both judged worse than the status quo. The SBOM (layer 4) gives dependency
  transparency without image attestation; SBOM publication + SLSA
  attestation is tracked publicly as issue #91.
- **CodeQL stays advisory.** A prior project's `code_scanning`
  required-check ruleset wedged permanently on a path-filtered workflow.
  CodeQL here runs via GitHub's default setup and posts to the Security tab;
  nothing in branch protection depends on it.

## 5. "Am I affected?" runbook

1. **Security tab** —
   `github.com/yasirhamza/idraa/security/dependabot` lists every open
   Dependabot alert against the full lockfile (runtime + dev — see §6).
2. **Dependency graph** — `github.com/yasirhamza/idraa/network/dependencies`
   shows the resolved tree GitHub ingested from `uv.lock`; useful for
   direct-vs-transitive.
3. **SBOM for a specific commit** — every `main` push uploads
   `idraa-sbom-<sha>` (CycloneDX) from the `sbom` job. Download it and grep:
   `jq '.components[] | select(.name=="pillow")' idraa-sbom-<sha>.cdx.json`.
   This is the authoritative "what was actually in the image at commit X"
   answer; the dependency graph reflects the lockfile in general, the SBOM
   is pinned to one build.
4. No match in either → the advisory doesn't currently apply. Re-check after
   the next `uv lock --upgrade-package` bump.
5. **Match found and the release was malicious** (backdoored/typosquatted,
   not merely vulnerable): treat every credential the build or runtime
   environment could read as compromised. Enumerate the credential classes
   *first* — deploy tokens (Fly), database, session-signing secret, mail,
   any registry publishing tokens — from `.env.example` and `fly secrets
   list`, rotate **all** of them, then verify the old values are actually
   revoked (attempt a call with the old credential; expect failure).
   Rotation is complete when the enumerated list is checked off, not when
   memory runs out: the March 2026 Trivy incident persisted after
   remediation precisely because the vendor's credential rotation was
   incomplete and the attacker retained access through what was missed.

## 6. Coverage notes

- **Dependabot alerts cover the full lockfile, dev deps included.** Local
  `pip-audit` only scans the runtime export (`uv export --frozen --no-dev
  --no-hashes`), so a vulnerability confined to a dev-only tool won't fail
  the local gate but will still surface as a Dependabot alert. A clean local
  `pip-audit` run is not "no vulnerable dev dependencies" — check the
  Security tab for that.
- **`setup-uv` cache poisoning is mitigated twice, independently.** GitHub
  Actions cache scoping isolates a fork-opened PR's cache namespace from
  `main`'s. Independently, every CI `uv sync` runs `--frozen`, verifying
  `uv.lock`'s sha256 hashes against whatever bytes were installed — a
  poisoned cache entry that doesn't match fails the sync rather than
  silently installing. Losing one control still leaves the other.

## 7. Build-asset transparency

- **Tailwind CLI binary** (`src/idraa/tasks/build_css.py`): downloaded from a
  pinned GitHub release, checked against a sha256 hardcoded in the script and
  cross-checked at authoring time against the release's `sha256sums.txt`.
  No upstream signature exists to verify beyond that file — re-hashing
  against the recorded value is the strongest check available. Mismatch
  fails the build closed.
- **Vendored front-end assets** (`static/vendor/` — htmx, Alpine.js,
  DaisyUI): sha384 SRI recorded in `static/vendor/integrity.json`. Trust
  model is explicit **trust-on-first-use**: `vendor_sync.py` fetches the
  declared version over HTTPS from the official CDN at vendor time and
  records the hash of whatever bytes came back — that fetch is the one
  moment integrity isn't independently cross-checked. From then on, the
  recorded sha384 is the tamper/drift guard, read by byte-pin tests on every
  run. Re-vendoring repeats trust-on-first-use and produces a new pin, with
  the diff as the human review checkpoint. The vendored versions are also
  declared in a build-inert `package.json` solely so Dependabot's alert
  coverage extends to the front-end assets — it drives no build step.
  `test_vendored_version_manifest.py` also fails when any file under
  `static/vendor/`, of any extension, has no pin or has bytes that do not match
  its pin, when anything under it is a symlink, or when a template references
  an unpinned vendored file, so a dropped-in extra file cannot ship unverified;
  and a change to the asset-pipeline tasks, `integrity.json`, `package.json` or
  the byte-pin tests routes to the security reviewer (gate-integrity review
  path, #255).

Neither mechanism substitutes for upstream-signed provenance (not offered by
Tailwind's release process or the vendored CDNs today); both are the best
verification achievable against what's actually published, and both fail
closed on a mismatch.

## 8. Recorded exceptions

- **2026-09-29, `curation` extra inside the 7-day release-age cooldown.** The extra pulls in `typesafe-sdk`,
  `httpx2`, `httpcore2`, `truststore` and (emscripten-only) `httpx2-jsfetch`. Of those, `typesafe-sdk` 0.7.2
  (uploaded 2026-09-26) and `httpx2`/`httpcore2` 2.13.1 (uploaded 2026-09-23) were locked by hand, before the
  cooldown that Dependabot enforces had passed; `truststore` and `httpx2-jsfetch` were already outside the
  window. They are dev-only and optional: CI and the runtime export never install them. No live run with the
  key may happen before 2026-10-03; on that date re-check PyPI (not yanked, same sha256 digests as `uv.lock`)
  and GitHub advisories for all three (typesafe-sdk, httpx2, httpcore2) before the first run.
- **2026-09-29, owner override of the remaining cooldown.** The owner waived the rest of the window (to
  2026-10-03) for the curation pilot. The re-check the exception requires was run the same day: none of
  typesafe-sdk 0.7.2, httpx2 2.13.1 or httpcore2 2.13.1 is yanked; every sha256 digest in `uv.lock` for them
  matches PyPI; and no GitHub advisory affects the locked versions (httpx2's five advisories cover versions below
  2.12.0, and httpcore2's one covers versions below 2.10.0).
- **2026-10-23, `pillow` 13.0.0 as a security update inside the cooldown.** 13.0.0 (uploaded 2026-10-16
  22:15 UTC) is the first patched version for every open Dependabot alert on 12.3.0, one of them critical, and
  for CVE-2026-112396, which failed the dependency audit unsuppressed. Security updates bypass the cooldown (§2);
  this repo's Dependabot security updates are off, so the bump was locked by hand about 17 hours before the
  window closed. Checked the same day: 13.0.0 is not yanked, all 83 sha256 digests in `uv.lock` match PyPI, and no
  GitHub advisory covers 13.0.0. Only pillow moved in the lock, and the 8 dated pillow suppressions were removed.
- **2026-10-31, `pyasn1` 0.6.5 as a security update inside the cooldown.** 0.6.5 (uploaded 2026-10-27
  06:32 UTC) is the first patched version for CVE-2026-119194, CVE-2026-119195, CVE-2026-119196 and
  CVE-2026-119197, which failed the dependency audit unsuppressed on 0.6.4 (pulled in by `webauthn`, both
  directly and through `pyasn1-modules`). Security updates bypass the cooldown (§2); this repo's Dependabot security updates are off,
  so the bump was locked by hand about 3 days before the window closed. Checked the same day: 0.6.5 is not
  yanked, both sha256 digests in `uv.lock` (sdist and wheel) match PyPI, and no GitHub or OSV advisory covers
  0.6.5. Only pyasn1 moved in the lock, and no suppression was added.
