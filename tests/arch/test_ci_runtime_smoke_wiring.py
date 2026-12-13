"""Guard: the CI wiring of the ``--no-dev`` runtime smoke and the merge aggregator (#260, #158, #277).

``scripts/runtime_smoke.py`` only protects anything if the ``runtime-smoke`` job
(a) really installs without dev extras and runs the script without letting ``uv``
sync them back, (b) is one of ``ci-success``'s ``needs`` (the only required check
that aggregates the deterministic core), and (c) never turns off the script's
own dev-environment refusal with ``--allow-dev-env``. None of these fails any
other test if a later edit loosens it, so this pins them against the parsed
``ci.yml``. ``dast`` and the other core jobs are pinned in ``ci-success.needs`` too:
dropping one silently un-gates merges.

``ci-success`` only gates a needed job if that job really ran and really enforced its
check (#277), so this also pins that (each rule has a mutation test below):

1. ``ci-success`` fails on a ``skipped`` need (not just ``failure`` / ``cancelled``), runs
   under ``if: always()``, and its fail step is exactly one bare ``exit 1``;
2. no needed job can be skipped or soft-fail: no job-level ``if`` / ``continue-on-error``,
   no step-level ``continue-on-error`` or ``if`` (``_STEP_IF_ALLOWLIST``);
3. no switch that turns the check off while the job still passes: no ``IDRAA_GATE_SKIP_*``
   (the local gate's skip flags) and no ``PYTEST_ADDOPTS`` (can deselect the pin tests) in
   the workflow's or a needed job's ``env`` or ``run`` text, plus a raw-text backstop over
   every workflow file;
4. no ``shell:`` override on a step and no ``defaults.run.shell`` (a custom shell such as
   ``bash {0}`` drops ``-e``) in a needed job, ``ci-success`` or the workflow;
5. no indirection that hides the steps: a needed job has its own ``steps`` (no job-level
   ``uses:``) and every ``uses:`` in them is a remote action, never a local composite action
   or a container image (SHA-pinning of those actions is zizmor's, in the ``sast`` job);
6. no ``||`` and no ``set +e`` / ``set +eu`` / ``set +o errexit`` in a needed job's ``run``
   (``_RUN_PATTERN_ALLOWLIST``);
7. exactly one job across ``.github/workflows/`` is called ``ci-success``, and it is in
   ``ci.yml`` (a same-named job elsewhere could post a green check under the required name).

If you are changing ``ci.yml`` on purpose, change this test in the same PR and
get it reviewed as a gate-integrity change.
"""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

_ROOT = Path(__file__).resolve().parents[2]
_WORKFLOWS = _ROOT / ".github" / "workflows"
_CI = _WORKFLOWS / "ci.yml"

_REQUIRED_NEEDS = frozenset({"gate", "secrets", "sast", "dast", "runtime-smoke"})
_SYNC = "uv sync --frozen --no-dev"
_SMOKE_SCRIPT = "scripts/runtime_smoke.py"
_BYPASS_FLAG = "--allow-dev-env"
_CI_SUCCESS = "ci-success"

# Environment names that make the `gate` job pass without running its whole check: the local
# gate's `IDRAA_GATE_SKIP_*` switches (scripts/run_local_gate.py) skip its pytest, css and
# clerk steps, and `PYTEST_ADDOPTS` can deselect the numeric pin tests inside that pytest.
_FORBIDDEN_ENV_TOKENS = ("IDRAA_GATE_SKIP_", "PYTEST_ADDOPTS")

# A step's `uses:` must be `owner/repo[/path]@ref`. A local composite action (`./...`) or a
# container image (`docker://...`) holds steps these rules cannot see.
_REMOTE_ACTION = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+(?:/[^@\s]+)?@\S+")

# ci-success must fail on every non-success result a needed job can report. `skipped`
# is the one the original condition missed: a needed job whose `if:` is false passes the
# aggregator without having run its check.
_FAIL_RESULTS = ("failure", "cancelled", "skipped")
_FAIL_TERM = re.compile(r"contains\(needs\.\*\.result,'(?P<result>[a-z_]+)'\)")

# Step-level `if:` on a needed job can skip the step that enforces the check. Existing
# (job, step name) pairs that legitimately need one go here; there are none today. An entry
# needs a one-line reason beside it and a gate-integrity review. A step without a `name`
# is keyed by its position: f"#{index}".
_STEP_IF_ALLOWLIST: frozenset[tuple[str, str]] = frozenset()

# (job, step name) pairs whose `run:` may contain a pattern below (a legitimate `||` or
# `set +e` followed by explicit status handling). Empty today. An entry needs a one-line
# reason beside it and a gate-integrity review; it exempts that one step from every
# run-pattern rule, so keep the script it runs small. Same step keys as above.
_RUN_PATTERN_ALLOWLIST: frozenset[tuple[str, str]] = frozenset()

# What a `run:` must not contain: any `||` (`|| true`, `|| :`, `|| exit 0`, `|| echo x`,
# `|| { true; }` ... all make a failing command report success) and `set +e` in any combined
# form (`set +eu`, `set +o errexit`). Matched against the run text with whole-line comments
# removed; a trailing `# ...` is NOT stripped, so `echo "#" || true` cannot hide behind a
# quoted `#` (a false positive on a trailing comment fails closed, which is the safe
# direction for a gate-integrity guard).
_OR_LIST = re.compile(r"\|\|(?P<rest>[^\n;&|)]*)")
_SET_PLUS_E = re.compile(r"\bset\s+\+[A-Za-z]*e[A-Za-z]*")
_SET_PLUS_O_ERREXIT = re.compile(r"\bset\s+\+o\s+errexit\b")


def _needs(job: dict[str, Any]) -> set[str]:
    needs = job.get("needs", [])
    return {needs} if isinstance(needs, str) else set(needs)


def _runs(job: dict[str, Any]) -> list[str]:
    return [str(step["run"]) for step in job.get("steps", []) if "run" in step]


def _squash(expression: object) -> str:
    """An ``if:`` / condition as one whitespace-free string without its ``${{ }}`` wrapper."""
    text = re.sub(r"\s+", "", str(expression))
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    return text


def _step_key(index: int, step: dict[str, Any]) -> str:
    return str(step.get("name") or f"#{index}")


def _gated_jobs(workflow: dict[str, Any]) -> set[str]:
    """The jobs ``ci-success`` relies on: its declared needs plus the required set, if defined."""
    jobs = workflow.get("jobs", {})
    names = (_REQUIRED_NEEDS | _needs(jobs.get("ci-success", {}))) - {"ci-success"}
    return {n for n in names if isinstance(jobs.get(n), dict)}


def _strip_comments(text: str) -> str:
    """``text`` without whole-line ``#`` comments (YAML comments, and shell comments in a run)."""
    return re.sub(r"(?m)^\s*#.*$", "", text)


def _exit_steps(ci_success: dict[str, Any]) -> list[dict[str, Any]]:
    """Steps of ``ci-success`` whose ``run`` is exactly ``exit 1`` (not merely mentioning it)."""
    return [
        step for step in ci_success.get("steps", []) if str(step.get("run", "")).strip() == "exit 1"
    ]


def _fail_steps(ci_success: dict[str, Any]) -> list[dict[str, Any]]:
    """Steps of ``ci-success`` that are an ``if:``-guarded ``exit 1`` (the aggregator's check)."""
    return [step for step in _exit_steps(ci_success) if "if" in step]


def _fail_results(step: dict[str, Any]) -> set[str]:
    """Results a fail step's ``if:`` reacts to, or empty unless it is purely an OR of
    ``contains(needs.*.result, '<result>')`` terms (an ``&&``, ``!``, narrower context or
    anything else makes the whole condition untrusted)."""
    terms = _squash(step["if"]).split("||")
    matches = [_FAIL_TERM.fullmatch(t) for t in terms]
    if not all(matches):
        return set()
    return {m.group("result") for m in matches if m}


def _ci_success_problems(ci_success: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    if "continue-on-error" in ci_success:
        problems.append(
            "ci-success carries job-level continue-on-error: it could never fail a merge"
        )
    if _squash(ci_success.get("if", "")) != "always()":
        problems.append(
            "ci-success must run under `if: always()`: without it a failed need skips the "
            "aggregator, and a skipped required check does not block a merge"
        )
    problems.extend(_shell_problems(_CI_SUCCESS, ci_success))
    fail_steps = _fail_steps(ci_success)
    if not fail_steps:
        problems.append("ci-success has no step that fails the job (an `if:`-guarded `exit 1`)")
    exit_steps = _exit_steps(ci_success)
    if len(exit_steps) > 1:
        problems.append(
            f"ci-success has {len(exit_steps)} `exit 1` steps; exactly one is allowed, the "
            "one carrying the pinned fail condition"
        )
    tested = set().union(*(_fail_results(step) for step in fail_steps))
    problems.extend(
        f"ci-success fail condition does not test {result!r} over needs.*.result"
        for result in _FAIL_RESULTS
        if result not in tested
    )
    problems.extend(
        "ci-success fail step carries continue-on-error: the exit 1 would be swallowed"
        for step in fail_steps
        if "continue-on-error" in step
    )
    return problems


def _forbidden_tokens(value: object) -> list[str]:
    """The ``_FORBIDDEN_ENV_TOKENS`` found in any key or value of a parsed YAML ``value``."""
    text = str(value)
    return [token for token in _FORBIDDEN_ENV_TOKENS if token in text]


_SKIPS_THE_CHECK = "it lets the job report success without running its whole check"


def _sets_default_shell(defaults: object) -> bool:
    run = defaults.get("run") if isinstance(defaults, dict) else None
    return isinstance(run, dict) and "shell" in run


def _shell_problems(name: str, job: dict[str, Any]) -> list[str]:
    """A custom shell (``bash {0}``) drops ``-e``: only the last command's status then counts."""
    problems: list[str] = []
    if _sets_default_shell(job.get("defaults")):
        problems.append(
            f"{name} sets defaults.run.shell: a custom shell drops `-e`, so a failing command "
            "no longer fails the step"
        )
    problems.extend(
        f"{name}: step {_step_key(index, step)!r} sets a `shell`: a custom shell drops `-e`, "
        "so a failing command no longer fails the step"
        for index, step in enumerate(job.get("steps", []))
        if "shell" in step
    )
    return problems


def _indirection_problems(name: str, job: dict[str, Any]) -> list[str]:
    """A needed job must show its own steps, every one of them a remote action or a ``run``."""
    problems: list[str] = []
    if "uses" in job:
        problems.append(
            f"{name} (needed by ci-success) has a job-level `uses` (a reusable workflow): "
            "its steps are not visible to these rules"
        )
    if not job.get("steps"):
        problems.append(f"{name} (needed by ci-success) has no `steps` of its own to check")
    for index, step in enumerate(job.get("steps", [])):
        uses = step.get("uses")
        if uses is not None and not _REMOTE_ACTION.fullmatch(str(uses)):
            problems.append(
                f"{name}: step {_step_key(index, step)!r} uses `{uses}`, which is not a remote "
                "action reference (a local composite action or a container image hides its "
                "steps from these rules)"
            )
    return problems


def _run_pattern_hits(run: str) -> list[str]:
    """Labels of the soft-fail shapes in a ``run`` text (whole-line comments already removed)."""
    hits = [
        f"|| {' '.join(match.group('rest').split()[:4])}".rstrip()
        for match in _OR_LIST.finditer(run)
    ]
    hits.extend(
        " ".join(match.group(0).split())
        for pattern in (_SET_PLUS_E, _SET_PLUS_O_ERREXIT)
        for match in pattern.finditer(run)
    )
    return hits


def _soft_fail_problems(name: str, job: dict[str, Any]) -> list[str]:
    """Ways a job ``ci-success`` needs could report ``skipped`` / ``success`` without enforcing."""
    problems: list[str] = []
    if "if" in job:
        problems.append(
            f"{name} (needed by ci-success) has a job-level `if`: skipped counts as passing"
        )
    if "continue-on-error" in job:
        problems.append(f"{name} (needed by ci-success) carries job-level continue-on-error")
    problems.extend(
        f"{name} (needed by ci-success) has a job-level `env` mentioning `{token}`: "
        + _SKIPS_THE_CHECK
        for token in _forbidden_tokens(job.get("env", {}))
    )
    problems.extend(_shell_problems(name, job))
    problems.extend(_indirection_problems(name, job))
    for index, step in enumerate(job.get("steps", [])):
        key = _step_key(index, step)
        if "continue-on-error" in step:
            problems.append(f"{name}: step {key!r} carries continue-on-error")
        if "if" in step and (name, key) not in _STEP_IF_ALLOWLIST:
            problems.append(
                f"{name}: step {key!r} has a step-level `if` that can skip it; if that is "
                "intended, add (job, step name) to _STEP_IF_ALLOWLIST with a one-line reason "
                "(it needs a gate-integrity review)"
            )
        run = _strip_comments(str(step.get("run", "")))
        problems.extend(
            f"{name}: step {key!r} {where} mentions `{token}`: " + _SKIPS_THE_CHECK
            for where, text in (("`env`", step.get("env", {})), ("run", run))
            for token in _forbidden_tokens(text)
        )
        if (name, key) not in _RUN_PATTERN_ALLOWLIST:
            problems.extend(
                f"{name}: step {key!r} run contains `{label}`, which hides a failing command; "
                "if that is intended, add (job, step name) to _RUN_PATTERN_ALLOWLIST with a "
                "one-line reason (it needs a gate-integrity review)"
                for label in _run_pattern_hits(run)
            )
    return problems


def _workflow_level_problems(workflow: dict[str, Any]) -> list[str]:
    problems = [
        f"workflow-level `env` mentions `{token}`: " + _SKIPS_THE_CHECK
        for token in _forbidden_tokens(workflow.get("env", {}))
    ]
    if _sets_default_shell(workflow.get("defaults")):
        problems.append(
            "workflow-level defaults.run.shell is set: a custom shell drops `-e`, so a "
            "failing command no longer fails the step"
        )
    return problems


def wiring_problems(workflow: dict[str, Any]) -> list[str]:
    """Human-readable wiring problems in a parsed ci.yml (empty list = wired correctly)."""
    problems: list[str] = _workflow_level_problems(workflow)
    jobs = workflow.get("jobs", {})

    missing = _REQUIRED_NEEDS - _needs(jobs.get("ci-success", {}))
    if missing:
        problems.append(f"ci-success.needs is missing {sorted(missing)}")
    if "ci-success" in jobs:
        problems.extend(_ci_success_problems(jobs["ci-success"]))
    for name in sorted(_gated_jobs(workflow)):
        problems.extend(_soft_fail_problems(name, jobs[name]))

    smoke = jobs.get("runtime-smoke")
    if smoke is None:
        problems.append("job runtime-smoke is missing")
        return problems

    runs = _runs(smoke)
    sync_at = [i for i, r in enumerate(runs) if _SYNC in r]
    # The invocation: a run that names the script AND passes uv's --no-sync, so `uv run`
    # cannot re-sync (and re-add) the dev extras before running it.
    invoke_at = [i for i, r in enumerate(runs) if _SMOKE_SCRIPT in r and "--no-sync" in r]
    if not sync_at:
        problems.append(f"runtime-smoke has no step running `{_SYNC}`")
    if not invoke_at:
        problems.append(f"runtime-smoke does not run {_SMOKE_SCRIPT} with `uv run --no-sync`")
    if sync_at and invoke_at and min(sync_at) > min(invoke_at):
        problems.append("runtime-smoke runs the smoke script before the --no-dev sync")
    problems.extend(f"runtime-smoke step re-adds dev extras: {r!r}" for r in runs if "--extra" in r)
    return problems


def uses_bypass_flag(workflow: Path) -> bool:
    """True if the workflow text contains the smoke script's dev-env bypass flag anywhere."""
    return _BYPASS_FLAG in workflow.read_text(encoding="utf-8")


def uses_forbidden_env_token(workflow: Path) -> bool:
    """True if the workflow text (whole-line comments removed) names a ``_FORBIDDEN_ENV_TOKENS``
    entry anywhere: the raw-text backstop to the parsed ``env`` / ``run`` checks."""
    text = _strip_comments(workflow.read_text(encoding="utf-8"))
    return any(token in text for token in _FORBIDDEN_ENV_TOKENS)


def ci_success_jobs(workflows: list[Path]) -> list[tuple[str, str]]:
    """``(file name, job id)`` of every job whose id or ``name`` is ``ci-success``."""
    found: list[tuple[str, str]] = []
    for workflow in workflows:
        loaded = yaml.safe_load(workflow.read_text(encoding="utf-8"))
        jobs = loaded.get("jobs") if isinstance(loaded, dict) else None
        for job_id, job in (jobs if isinstance(jobs, dict) else {}).items():
            label = job.get("name") if isinstance(job, dict) else None
            if job_id == _CI_SUCCESS or str(label).strip() == _CI_SUCCESS:
                found.append((workflow.name, str(job_id)))
    return found


def _ci() -> dict[str, Any]:
    loaded = yaml.safe_load(_CI.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _workflow_files() -> list[Path]:
    return sorted([*_WORKFLOWS.glob("*.yml"), *_WORKFLOWS.glob("*.yaml")])


# --- the real workflows -------------------------------------------------------


def test_ci_yml_wiring_is_intact() -> None:
    assert wiring_problems(_ci()) == []


@pytest.mark.parametrize("workflow", _workflow_files(), ids=lambda p: p.name)
def test_no_workflow_bypasses_the_dev_environment_refusal(workflow: Path) -> None:
    assert not uses_bypass_flag(workflow), f"{workflow.name} passes {_BYPASS_FLAG}"


def test_the_merge_gate_checks_see_every_required_job_in_the_real_ci_yml() -> None:
    # Vacuity guard (#277): the soft-fail checks iterate the jobs they find, so they must
    # find all five, and find the fail step, or they would pass over nothing.
    ci = _ci()
    assert _gated_jobs(ci) == _REQUIRED_NEEDS
    assert _fail_steps(ci["jobs"]["ci-success"])


def test_the_guard_actually_sees_the_workflows() -> None:
    # Vacuity guard: an empty glob must not make the per-workflow check pass silently.
    assert "ci.yml" in {p.name for p in _workflow_files()}


# --- negative self-tests on a synthetic workflow -------------------------------


_FAIL_IF = (
    "${{ contains(needs.*.result, 'failure') || contains(needs.*.result, 'cancelled') "
    "|| contains(needs.*.result, 'skipped') }}"
)


def _plain_job() -> dict[str, Any]:
    return {"steps": [{"uses": "actions/checkout@x"}, {"name": "Check", "run": "make check"}]}


def _good() -> dict[str, Any]:
    return {
        "jobs": {
            "gate": _plain_job(),
            "secrets": _plain_job(),
            "sast": _plain_job(),
            "dast": _plain_job(),
            "runtime-smoke": {
                "steps": [
                    {"uses": "actions/checkout@x"},
                    {"run": "uv sync --frozen --no-dev"},
                    {"run": "uv run --no-sync python scripts/runtime_smoke.py"},
                ]
            },
            "ci-success": {
                "if": "always()",
                "needs": ["gate", "secrets", "sast", "dast", "runtime-smoke"],
                "steps": [
                    {
                        "name": "Fail if any needed job did not succeed",
                        "if": _FAIL_IF,
                        "run": "exit 1",
                    },
                    {"run": "echo green"},
                ],
            },
            # Not a need of ci-success: it may be conditional (the real `sbom` job is).
            "sbom": {"if": "github.event_name == 'push'", "steps": [{"run": "make sbom || true"}]},
        }
    }


def test_synthetic_good_workflow_is_clean() -> None:
    assert wiring_problems(_good()) == []


@pytest.mark.parametrize("dropped", sorted(_REQUIRED_NEEDS))
def test_dropping_a_needs_entry_is_flagged(dropped: str) -> None:
    wf = _good()
    wf["jobs"]["ci-success"]["needs"].remove(dropped)
    assert any(dropped in p and "ci-success.needs" in p for p in wiring_problems(wf))


def test_needs_given_as_a_bare_string_is_not_a_loophole() -> None:
    wf = _good()
    wf["jobs"]["ci-success"]["needs"] = "gate"
    assert any("ci-success.needs" in p for p in wiring_problems(wf))


def test_a_missing_runtime_smoke_job_is_flagged() -> None:
    wf = _good()
    del wf["jobs"]["runtime-smoke"]
    assert "job runtime-smoke is missing" in wiring_problems(wf)


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        (
            lambda steps: steps.__setitem__(1, {"run": "uv sync --frozen"}),
            "no step running `uv sync --frozen --no-dev`",
        ),
        (
            lambda steps: steps.__setitem__(2, {"run": "uv run python scripts/runtime_smoke.py"}),
            "`uv run --no-sync`",
        ),
        (
            lambda steps: steps.__setitem__(1, {"run": "uv sync --frozen --no-dev --extra dev"}),
            "re-adds dev extras",
        ),
        (
            lambda steps: steps.reverse(),
            "before the --no-dev sync",
        ),
    ],
    ids=["sync-without-no-dev", "run-without-no-sync", "extra-dev", "wrong-order"],
)
def test_loosening_the_runtime_smoke_job_is_flagged(mutate: Any, expected: str) -> None:
    wf = copy.deepcopy(_good())
    mutate(wf["jobs"]["runtime-smoke"]["steps"])
    assert any(expected in p for p in wiring_problems(wf)), wiring_problems(wf)


def test_bypass_flag_detector_flags_a_synthetic_workflow(tmp_path: Path) -> None:
    flagged = tmp_path / "bad.yml"
    flagged.write_text(
        "run: uv run --no-sync python scripts/runtime_smoke.py --allow-dev-env\n", encoding="utf-8"
    )
    clean = tmp_path / "ok.yml"
    clean.write_text("run: uv run --no-sync python scripts/runtime_smoke.py\n", encoding="utf-8")
    assert uses_bypass_flag(flagged)
    assert not uses_bypass_flag(clean)


# --- ci-success must fail on anything but `success` (#277) ----------------------


def test_the_fail_condition_is_accepted_with_or_without_the_expression_wrapper() -> None:
    wf = _good()
    wf["jobs"]["ci-success"]["steps"][0]["if"] = (
        "contains(needs.*.result, 'failure') || contains(needs.*.result, 'cancelled')"
        " || contains(needs.*.result, 'skipped')"
    )
    wf["jobs"]["ci-success"]["if"] = "${{ always() }}"
    assert wiring_problems(wf) == []


@pytest.mark.parametrize("result", _FAIL_RESULTS)
def test_ci_success_not_testing_a_result_is_flagged(result: str) -> None:
    wf = _good()
    step = wf["jobs"]["ci-success"]["steps"][0]
    step["if"] = step["if"].replace(f" || contains(needs.*.result, '{result}')", "")
    step["if"] = step["if"].replace(f"contains(needs.*.result, '{result}') || ", "")
    assert f"contains(needs.*.result, '{result}')" not in step["if"]
    assert any(f"'{result}'" in p and "ci-success" in p for p in wiring_problems(wf)), (
        wiring_problems(wf)
    )


@pytest.mark.parametrize(
    "condition",
    [
        # AND instead of OR: only fails when every need failed, was cancelled and skipped.
        "${{ contains(needs.*.result, 'failure') && contains(needs.*.result, 'cancelled') "
        "&& contains(needs.*.result, 'skipped') }}",
        # Negated term.
        "${{ contains(needs.*.result, 'failure') || contains(needs.*.result, 'cancelled') "
        "|| !contains(needs.*.result, 'skipped') }}",
        # Narrowed to one need instead of all of them.
        "${{ contains(needs.*.result, 'failure') || contains(needs.*.result, 'cancelled') "
        "|| contains(needs.gate.result, 'skipped') }}",
        # Always-false tail.
        "${{ (contains(needs.*.result, 'failure') || contains(needs.*.result, 'cancelled') "
        "|| contains(needs.*.result, 'skipped')) && false }}",
        "${{ true }}",
        "success()",
    ],
    ids=["and-not-or", "negated-term", "one-need-only", "and-false", "bare-true", "success-fn"],
)
def test_a_weakened_fail_condition_is_flagged(condition: str) -> None:
    wf = _good()
    wf["jobs"]["ci-success"]["steps"][0]["if"] = condition
    assert any("ci-success" in p and "fail" in p for p in wiring_problems(wf)), wiring_problems(wf)


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        (lambda job: job["steps"].pop(0), "no step that fails"),
        (lambda job: job["steps"][0].pop("if"), "no step that fails"),
        (lambda job: job["steps"][0].__setitem__("run", "exit 0"), "no step that fails"),
        (
            lambda job: job["steps"][0].__setitem__("continue-on-error", True),
            "fail step carries continue-on-error",
        ),
        (lambda job: job.pop("if"), "must run under `if: always()`"),
        (lambda job: job.__setitem__("if", "success()"), "must run under `if: always()`"),
        (lambda job: job.__setitem__("if", False), "must run under `if: always()`"),
        (
            lambda job: job.__setitem__("continue-on-error", True),
            "ci-success carries job-level continue-on-error",
        ),
        (
            lambda job: job.__setitem__("continue-on-error", "${{ always() }}"),
            "ci-success carries job-level continue-on-error",
        ),
    ],
    ids=[
        "no-fail-step",
        "fail-step-unconditional",
        "fail-step-exit-0",
        "fail-step-continue-on-error",
        "no-if-always",
        "if-success",
        "if-false",
        "job-continue-on-error",
        "job-continue-on-error-expression",
    ],
)
def test_loosening_the_ci_success_job_is_flagged(mutate: Any, expected: str) -> None:
    wf = copy.deepcopy(_good())
    mutate(wf["jobs"]["ci-success"])
    assert any(expected in p for p in wiring_problems(wf)), wiring_problems(wf)


# --- no needed job may be able to soft-fail (#277) ------------------------------


def _call_reusable_workflow(job: dict[str, Any]) -> None:
    """Turn a job into a reusable-workflow call: no steps of its own for these rules to see."""
    job.pop("steps", None)
    job["uses"] = "./.github/workflows/check.yml"


_JOB_MUTATIONS: dict[str, tuple[Any, str]] = {
    "job-if": (lambda job: job.__setitem__("if", "github.event_name == 'push'"), "job-level `if`"),
    "job-if-false": (lambda job: job.__setitem__("if", False), "job-level `if`"),
    "job-continue-on-error": (
        lambda job: job.__setitem__("continue-on-error", True),
        "job-level continue-on-error",
    ),
    "job-continue-on-error-expression": (
        lambda job: job.__setitem__("continue-on-error", "${{ github.event_name == 'push' }}"),
        "job-level continue-on-error",
    ),
    "step-continue-on-error": (
        lambda job: job["steps"][1].__setitem__("continue-on-error", True),
        "continue-on-error",
    ),
    "step-continue-on-error-expression": (
        lambda job: job["steps"][1].__setitem__("continue-on-error", "${{ always() }}"),
        "continue-on-error",
    ),
    "step-if": (
        lambda job: job["steps"][1].__setitem__("if", "github.event_name == 'push'"),
        "step-level `if`",
    ),
    "step-if-false": (lambda job: job["steps"][1].__setitem__("if", False), "step-level `if`"),
    "or-true": (lambda job: job["steps"].append({"run": "make check || true"}), "|| true"),
    "or-true-no-space": (lambda job: job["steps"].append({"run": "make check||true"}), "|| true"),
    "or-true-semicolon": (
        lambda job: job["steps"].append({"run": "make check || true; echo done"}),
        "|| true",
    ),
    "or-colon": (lambda job: job["steps"].append({"run": "make check || :"}), "|| :"),
    "or-exit-0": (lambda job: job["steps"].append({"run": "make check || exit 0"}), "|| exit 0"),
    "set-plus-e": (lambda job: job["steps"].append({"run": "set +e\nmake check"}), "set +e"),
    "or-true-after-quoted-hash": (
        lambda job: job["steps"].append({"run": 'echo "#" || true'}),
        "|| true",
    ),
    "or-true-multiline": (
        lambda job: job["steps"].append({"run": "make check \\\n  --flag || true"}),
        "|| true",
    ),
    "or-echo": (lambda job: job["steps"].append({"run": "make check || echo x"}), "|| echo x"),
    "or-brace-group": (
        lambda job: job["steps"].append({"run": "make check || { true; }"}),
        "||",
    ),
    "set-plus-eu": (lambda job: job["steps"].append({"run": "set +eu\nmake check"}), "set +eu"),
    "set-plus-o-errexit": (
        lambda job: job["steps"].append({"run": "set +o errexit\nmake check"}),
        "set +o errexit",
    ),
    "gate-skip-job-env": (
        lambda job: job.__setitem__("env", {"IDRAA_GATE_SKIP_TESTS": "1"}),
        "IDRAA_GATE_SKIP_",
    ),
    "gate-skip-step-env": (
        lambda job: job["steps"][1].__setitem__("env", {"IDRAA_GATE_SKIP_CSS": "1"}),
        "IDRAA_GATE_SKIP_",
    ),
    "gate-skip-inline-run": (
        lambda job: job["steps"].append(
            {"run": "IDRAA_GATE_SKIP_AUDIT=1 uv run python scripts/run_local_gate.py"}
        ),
        "IDRAA_GATE_SKIP_",
    ),
    "gate-skip-exported-run": (
        lambda job: job["steps"].append({"run": "export IDRAA_GATE_SKIP_TESTS=1\nmake check"}),
        "IDRAA_GATE_SKIP_",
    ),
    "pytest-addopts-job-env": (
        lambda job: job.__setitem__("env", {"PYTEST_ADDOPTS": "--deselect tests/arch"}),
        "PYTEST_ADDOPTS",
    ),
    "pytest-addopts-step-env": (
        lambda job: job["steps"][1].__setitem__("env", {"PYTEST_ADDOPTS": "-k nothing"}),
        "PYTEST_ADDOPTS",
    ),
    "pytest-addopts-inline-run": (
        lambda job: job["steps"].append({"run": "PYTEST_ADDOPTS='-k nothing' make check"}),
        "PYTEST_ADDOPTS",
    ),
    "step-shell-override": (
        lambda job: job["steps"][1].__setitem__("shell", "bash {0}"),
        "`shell`",
    ),
    "job-defaults-run-shell": (
        lambda job: job.__setitem__("defaults", {"run": {"shell": "bash {0}"}}),
        "defaults.run.shell",
    ),
    "job-reusable-workflow": (
        lambda job: _call_reusable_workflow(job),
        "job-level `uses`",
    ),
    "job-without-steps": (lambda job: job.pop("steps"), "no `steps`"),
    "step-local-action": (
        lambda job: job["steps"].append({"uses": "./.github/actions/check"}),
        "not a remote action",
    ),
    "step-local-action-with-ref": (
        lambda job: job["steps"].append({"uses": "./.github/actions/check@v1"}),
        "not a remote action",
    ),
    "step-docker-image": (
        lambda job: job["steps"].append({"uses": "docker://alpine:3"}),
        "not a remote action",
    ),
}


@pytest.mark.parametrize("job_name", sorted(_REQUIRED_NEEDS))
@pytest.mark.parametrize("mutation", sorted(_JOB_MUTATIONS))
def test_a_needed_job_that_can_soft_fail_is_flagged(job_name: str, mutation: str) -> None:
    mutate, expected = _JOB_MUTATIONS[mutation]
    wf = copy.deepcopy(_good())
    mutate(wf["jobs"][job_name])
    problems = wiring_problems(wf)
    assert any(job_name in p and expected in p for p in problems), problems


def test_a_job_added_to_ci_success_needs_is_checked_too() -> None:
    wf = _good()
    wf["jobs"]["docker-build"] = {"if": "always()", "steps": [{"run": "make build || true"}]}
    wf["jobs"]["ci-success"]["needs"].append("docker-build")
    problems = wiring_problems(wf)
    assert any("docker-build" in p and "job-level `if`" in p for p in problems), problems
    assert any("docker-build" in p and "|| true" in p for p in problems), problems


def test_a_job_that_is_not_needed_may_be_conditional_and_soft() -> None:
    # `sbom` in _good() mirrors the real job: conditional, not in ci-success.needs.
    wf = _good()
    wf["jobs"]["sbom"]["continue-on-error"] = True
    assert wiring_problems(wf) == []


def test_whole_line_comments_do_not_trip_the_soft_fail_scan() -> None:
    wf = _good()
    wf["jobs"]["gate"]["steps"].append(
        {"run": "# never write `make check || true` here (set +e too)\nmake check"}
    )
    assert wiring_problems(wf) == []


def test_a_step_if_is_accepted_only_through_the_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    wf = _good()
    wf["jobs"]["gate"]["steps"][1]["if"] = "github.event_name == 'push'"
    assert any("step-level `if`" in p for p in wiring_problems(wf))
    monkeypatch.setitem(globals(), "_STEP_IF_ALLOWLIST", frozenset({("gate", "Check")}))
    assert wiring_problems(wf) == []
    # The allowlist is exact: another step of the same job, or the same name in another job.
    wf["jobs"]["gate"]["steps"][0]["if"] = "github.event_name == 'push'"
    wf["jobs"]["sast"]["steps"][1]["if"] = "github.event_name == 'push'"
    problems = wiring_problems(wf)
    assert any("gate" in p and "#0" in p for p in problems), problems
    assert any("sast" in p and "Check" in p for p in problems), problems


# --- a needed job must really run its check: switches, shell, indirection (#277) -----


def test_a_gate_skip_switch_in_the_workflow_env_is_flagged() -> None:
    wf = _good()
    wf["env"] = {"UV_VERSION": "0.11.11", "IDRAA_GATE_SKIP_TESTS": "1"}
    problems = wiring_problems(wf)
    assert any("workflow-level `env`" in p and "IDRAA_GATE_SKIP_" in p for p in problems), problems


def test_pytest_addopts_in_the_workflow_env_is_flagged() -> None:
    wf = _good()
    wf["env"] = {"PYTEST_ADDOPTS": "--deselect tests/arch"}
    problems = wiring_problems(wf)
    assert any("workflow-level `env`" in p and "PYTEST_ADDOPTS" in p for p in problems), problems


def test_a_workflow_env_without_a_skip_switch_is_clean() -> None:
    wf = _good()
    wf["env"] = {"UV_VERSION": "0.11.11"}
    assert wiring_problems(wf) == []


def test_a_workflow_level_shell_default_is_flagged() -> None:
    wf = _good()
    wf["defaults"] = {"run": {"shell": "bash {0}"}}
    problems = wiring_problems(wf)
    assert any("workflow-level" in p and "defaults.run.shell" in p for p in problems), problems


def test_a_workflow_default_that_is_not_a_shell_is_clean() -> None:
    wf = _good()
    wf["defaults"] = {"run": {"working-directory": "src"}}
    assert wiring_problems(wf) == []


def test_a_shell_override_on_the_ci_success_fail_step_is_flagged() -> None:
    # `shell: echo {0}` would make the aggregator's `exit 1` report success.
    wf = _good()
    wf["jobs"]["ci-success"]["steps"][0]["shell"] = "echo {0}"
    problems = wiring_problems(wf)
    assert any("ci-success" in p and "`shell`" in p for p in problems), problems
    wf = _good()
    wf["jobs"]["ci-success"]["defaults"] = {"run": {"shell": "echo {0}"}}
    problems = wiring_problems(wf)
    assert any("ci-success" in p and "defaults.run.shell" in p for p in problems), problems


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "text",
    [
        'env:\n  IDRAA_GATE_SKIP_TESTS: "1"\n',
        "jobs:\n  gate:\n    env:\n      IDRAA_GATE_SKIP_CSS: 1\n",
        "      - run: IDRAA_GATE_SKIP_AUDIT=1 uv run python scripts/run_local_gate.py\n",
        "      - run: echo x # IDRAA_GATE_SKIP_TESTS=1\n",  # a trailing comment fails closed
        'env:\n  PYTEST_ADDOPTS: "--deselect tests/arch"\n',
        "      - run: PYTEST_ADDOPTS=-k\\ nothing make check\n",
    ],
    ids=[
        "workflow-env",
        "job-env",
        "inline-run",
        "trailing-comment",
        "pytest-addopts-env",
        "pytest-addopts-run",
    ],
)
def test_the_raw_text_backstop_flags_a_gate_skip_or_pytest_options(
    tmp_path: Path, text: str
) -> None:
    assert uses_forbidden_env_token(_write(tmp_path / "bad.yml", text))


def test_the_raw_text_backstop_ignores_whole_line_comments(tmp_path: Path) -> None:
    text = "# never set IDRAA_GATE_SKIP_TESTS or PYTEST_ADDOPTS here\n  # IDRAA_GATE_SKIP_CSS\njobs: {}\n"
    assert not uses_forbidden_env_token(_write(tmp_path / "ok.yml", text))


@pytest.mark.parametrize("workflow", _workflow_files(), ids=lambda p: p.name)
def test_no_workflow_sets_a_gate_skip_switch_or_pytest_options(workflow: Path) -> None:
    assert not uses_forbidden_env_token(workflow), (
        f"{workflow.name} mentions one of {list(_FORBIDDEN_ENV_TOKENS)}: either makes the "
        "`gate` job report success without running its check"
    )


def test_a_run_pattern_is_accepted_only_through_the_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wf = _good()
    wf["jobs"]["gate"]["steps"][1]["run"] = "make check || echo skipped"
    problems = wiring_problems(wf)
    assert any("_RUN_PATTERN_ALLOWLIST" in p and "gate-integrity review" in p for p in problems)
    monkeypatch.setitem(globals(), "_RUN_PATTERN_ALLOWLIST", frozenset({("gate", "Check")}))
    assert wiring_problems(wf) == []
    # The allowlist is exact: the same text in another step or another job is still flagged.
    wf["jobs"]["gate"]["steps"].append({"name": "Other", "run": "make check || true"})
    wf["jobs"]["sast"]["steps"][1]["run"] = "make check || echo skipped"
    problems = wiring_problems(wf)
    assert any("gate" in p and "Other" in p for p in problems), problems
    assert any("sast" in p and "Check" in p for p in problems), problems


def test_the_step_if_failure_names_its_allowlist() -> None:
    wf = _good()
    wf["jobs"]["gate"]["steps"][1]["if"] = "github.event_name == 'push'"
    problems = wiring_problems(wf)
    assert any(
        "_STEP_IF_ALLOWLIST" in p and "reason" in p and "gate-integrity review" in p
        for p in problems
    ), problems


def test_the_allowlists_are_empty_today() -> None:
    # An entry is a reviewed exception to the merge gate: it needs a reason and a
    # gate-integrity review, and this test is the reminder to update the threat model.
    assert not _STEP_IF_ALLOWLIST
    assert not _RUN_PATTERN_ALLOWLIST


# --- the aggregator's fail step is exactly one bare `exit 1` ---------------------------


@pytest.mark.parametrize(
    "run",
    ["echo exit 1", "exit 1 || true", "exit 10", "true # exit 1", "echo 'exit 1'"],
)
def test_a_decoy_that_only_mentions_exit_1_is_not_the_fail_step(run: str) -> None:
    wf = _good()
    wf["jobs"]["ci-success"]["steps"][0]["run"] = run
    problems = wiring_problems(wf)
    assert any("no step that fails" in p for p in problems), problems


def test_a_decoy_next_to_a_weakened_real_fail_step_is_flagged() -> None:
    wf = _good()
    steps = wf["jobs"]["ci-success"]["steps"]
    steps.insert(0, {"name": "decoy", "if": _FAIL_IF, "run": "echo exit 1"})
    steps[1]["if"] = "contains(needs.*.result, 'failure')"
    problems = wiring_problems(wf)
    assert any("'cancelled'" in p for p in problems), problems
    assert any("'skipped'" in p for p in problems), problems


def test_a_second_exit_1_step_is_flagged() -> None:
    wf = _good()
    wf["jobs"]["ci-success"]["steps"].append(
        {"name": "weak", "if": "contains(needs.*.result, 'failure')", "run": "exit 1"}
    )
    problems = wiring_problems(wf)
    assert any("exactly one" in p and "exit 1" in p for p in problems), problems


def test_a_block_scalar_exit_1_is_still_the_fail_step() -> None:
    wf = _good()
    wf["jobs"]["ci-success"]["steps"][0]["run"] = "exit 1\n"
    assert wiring_problems(wf) == []


# --- exactly one job called ci-success, and it is in ci.yml -------------------------


def test_exactly_one_job_across_the_workflows_is_called_ci_success_and_it_is_in_ci_yml() -> None:
    assert ci_success_jobs(_workflow_files()) == [("ci.yml", "ci-success")]


def _workflow_with_job(path: Path, job_id: str, name: str | None = None) -> Path:
    job = f"    name: {name}\n" if name else ""
    return _write(path, f"name: X\non: push\njobs:\n  {job_id}:\n{job}    steps: []\n")


def test_a_same_named_job_in_another_workflow_is_found(tmp_path: Path) -> None:
    ci = _workflow_with_job(tmp_path / "ci.yml", "ci-success")
    other = _workflow_with_job(tmp_path / "other.yml", "ci-success")
    assert ci_success_jobs([ci, other]) == [("ci.yml", "ci-success"), ("other.yml", "ci-success")]


def test_a_job_with_another_id_but_the_ci_success_name_is_found(tmp_path: Path) -> None:
    ci = _workflow_with_job(tmp_path / "ci.yml", "ci-success")
    other = _workflow_with_job(tmp_path / "other.yml", "report", name="ci-success")
    assert ci_success_jobs([ci, other]) == [("ci.yml", "ci-success"), ("other.yml", "report")]


def test_a_second_job_in_ci_yml_with_the_ci_success_name_is_found(tmp_path: Path) -> None:
    ci = _write(
        tmp_path / "ci.yml",
        "name: X\non: push\njobs:\n  ci-success:\n    steps: []\n"
        "  docker-build:\n    name: ci-success\n    steps: []\n",
    )
    assert ci_success_jobs([ci]) == [("ci.yml", "ci-success"), ("ci.yml", "docker-build")]


def test_a_workflow_without_jobs_does_not_break_the_search(tmp_path: Path) -> None:
    empty = _write(tmp_path / "empty.yml", "name: X\non: push\n")
    assert ci_success_jobs([empty]) == []
