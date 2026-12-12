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
check (#277), so this also pins that ``ci-success`` fails on a ``skipped`` need (not just
``failure`` / ``cancelled``), runs under ``if: always()``, and that no needed job can
soft-fail: no job-level ``if`` / ``continue-on-error``, no step-level ``continue-on-error``
or ``if``, no ``|| true`` / ``|| :`` / ``|| exit 0`` / ``set +e`` in a ``run``.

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

# ci-success must fail on every non-success result a needed job can report. `skipped`
# is the one the original condition missed: a needed job whose `if:` is false passes the
# aggregator without having run its check.
_FAIL_RESULTS = ("failure", "cancelled", "skipped")
_FAIL_TERM = re.compile(r"contains\(needs\.\*\.result,'(?P<result>[a-z_]+)'\)")

# Step-level `if:` on a needed job can skip the step that enforces the check. Existing
# (job, step name) pairs that legitimately need one go here with a one-line reason; there
# are none today. A step without a `name` is keyed by its position: f"#{index}".
_STEP_IF_ALLOWLIST: frozenset[tuple[str, str]] = frozenset()

# A `run:` fragment that makes a failing command report success. Kept small and explicit.
# Matched against the run text with whole-line comments removed; a trailing `# ...` is NOT
# stripped, so `echo "#" || true` cannot hide behind a quoted `#` (a false positive on a
# trailing comment fails closed, which is the safe direction for a gate-integrity guard).
_SOFT_FAIL_PATTERNS = (
    (re.compile(r"\|\|\s*true\b"), "|| true"),
    (re.compile(r"\|\|\s*:(?=\s|;|$)"), "|| :"),
    (re.compile(r"\|\|\s*exit\s+0\b"), "|| exit 0"),
    (re.compile(r"\bset\s+\+e\b"), "set +e"),
)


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


def _fail_steps(ci_success: dict[str, Any]) -> list[dict[str, Any]]:
    """Steps of ``ci-success`` that are an ``if:``-guarded ``exit 1`` (the aggregator's check)."""
    return [
        step
        for step in ci_success.get("steps", [])
        if "if" in step and "exit 1" in str(step.get("run", ""))
    ]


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
    fail_steps = _fail_steps(ci_success)
    if not fail_steps:
        problems.append("ci-success has no step that fails the job (an `if:`-guarded `exit 1`)")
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


def _soft_fail_problems(name: str, job: dict[str, Any]) -> list[str]:
    """Ways a job ``ci-success`` needs could report ``skipped`` / ``success`` without enforcing."""
    problems: list[str] = []
    if "if" in job:
        problems.append(
            f"{name} (needed by ci-success) has a job-level `if`: skipped counts as passing"
        )
    if "continue-on-error" in job:
        problems.append(f"{name} (needed by ci-success) carries job-level continue-on-error")
    for index, step in enumerate(job.get("steps", [])):
        key = _step_key(index, step)
        if "continue-on-error" in step:
            problems.append(f"{name}: step {key!r} carries continue-on-error")
        if "if" in step and (name, key) not in _STEP_IF_ALLOWLIST:
            problems.append(f"{name}: step {key!r} has a step-level `if` that can skip it")
        run = re.sub(r"(?m)^\s*#.*$", "", str(step.get("run", "")))
        problems.extend(
            f"{name}: step {key!r} run contains `{label}`, which hides a failing command"
            for pattern, label in _SOFT_FAIL_PATTERNS
            if pattern.search(run)
        )
    return problems


def wiring_problems(workflow: dict[str, Any]) -> list[str]:
    """Human-readable wiring problems in a parsed ci.yml (empty list = wired correctly)."""
    problems: list[str] = []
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
