# tests/contracts/test_lint_org_scoped_lookups.py
"""Tests for scripts/lint_org_scoped_lookups.py — the bare-PK org-scoping lint rule."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from textwrap import dedent

_LINT = Path("scripts/lint_org_scoped_lookups.py")


def _write_temp_file(tmp_path: Path, name: str, content: str) -> Path:
    file = tmp_path / name
    file.write_text(dedent(content), encoding="utf-8")
    return file


def _run_lint(*args: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(_LINT), *(str(a) for a in args)],
        capture_output=True,
        text=True,
        check=False,
    )


def _flagged_lines(result: subprocess.CompletedProcess[str]) -> list[int]:
    """Line numbers of every ``<file>:<line>: ...`` violation the lint printed."""
    return [int(m.group(1)) for m in re.finditer(r"\.py:(\d+): ", result.stdout)]


def _line_of(file: Path, snippet: str) -> int:
    """1-indexed line of the single source line containing ``snippet``."""
    hits = [i for i, ln in enumerate(file.read_text().splitlines(), 1) if snippet in ln]
    assert len(hits) == 1, f"{snippet!r} must match exactly one line, matched {hits}"
    return hits[0]


def test_flags_bare_get_on_org_scoped_model(tmp_path: Path) -> None:
    """db.get(Control, control_id) with no org check anywhere in the function is flagged."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def get_control(db, control_id):
            return await db.get(Control, control_id)
        """,
    )
    result = _run_lint(file)
    assert result.returncode != 0
    assert "Control" in (result.stdout + result.stderr)


def test_passes_with_inline_organization_id_check_after_the_call(tmp_path: Path) -> None:
    """An organization_id Compare ANYWHERE in the function (even after the .get) clears it."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id, org):
            control = await db.get(Control, control_id)
            if control is None or control.organization_id != org.id:
                raise NotFound()
            return control
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_passes_with_inline_organization_id_check_before_the_call(tmp_path: Path) -> None:
    """Order independence: a check BEFORE the .get() call also clears it."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id, org, existing):
            if existing.organization_id != org.id:
                raise NotFound()
            return await db.get(Control, control_id)
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_passes_when_function_delegates_to_a_for_org_helper(tmp_path: Path) -> None:
    """Delegated safety: a *_for_org* call anywhere in the function counts as verification.

    Mirrors the real services/runs.py pattern: RunRepo(db).get_for_org_or_raise(...)
    resolves ownership, THEN a bare db.get(RunSamples, run_id) is safe (1:1 with the
    already-verified run). No inline organization_id Compare exists at all here.
    """
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def purge_samples(self, run_id, *, org_id):
            await RunRepo(self._db).get_for_org_or_raise(org_id, run_id)
            row = await self._db.get(RunSamples, run_id)
            return row
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_accepts_opt_out_comment_on_formatter_wrapped_call(tmp_path: Path) -> None:
    """A long call ruff wraps across lines puts the comment on the LAST line
    (its actual reflow behavior, real example: routes/step_up.py) — the
    opt-out search must cover the call's full line span, not just its
    AST-reported lineno (the first line), or a formatter pass silently
    breaks a previously-valid suppression."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id):
            control = (
                await db.get(Control, control_id) or control_id
            )  # org-scope: ok — reflowed by ruff, comment trails the close-paren
            return control
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_opt_out_does_not_cross_contaminate_sibling_statements(tmp_path: Path) -> None:
    """Two org-scoped calls in the SAME outer block (an if-body): suppressing
    one must NOT silently suppress the other. Guards against widening the
    opt-out search to an over-broad enclosing statement (e.g. the whole `if`)
    instead of the innermost one (just that one assignment)."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id, run_id):
            if True:
                a = await db.get(Control, control_id)  # org-scope: ok — suppressed on purpose
                b = await db.get(RiskAnalysisRun, run_id)
            return a, b
        """,
    )
    result = _run_lint(file)
    assert result.returncode != 0
    output = result.stdout + result.stderr
    assert "RiskAnalysisRun" in output
    assert "Control" not in output


def test_accepts_opt_out_comment(tmp_path: Path) -> None:
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id):
            return await db.get(Control, control_id)  # org-scope: ok — caller checks at all 8 sites
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_rejects_opt_out_without_reason(tmp_path: Path) -> None:
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id):
            return await db.get(Control, control_id)  # org-scope: ok
        """,
    )
    result = _run_lint(file)
    assert result.returncode != 0
    assert "reason" in (result.stdout + result.stderr).lower()


def test_does_not_flag_excluded_organization_model(tmp_path: Path) -> None:
    """Organization itself isn't FK-scoped to an org (it IS the org) — never flagged."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, user):
            return await db.get(Organization, user.organization_id)
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_does_not_flag_excluded_auth_session_model(tmp_path: Path) -> None:
    """AuthSession is deliberately user-scoped, not org-scoped — never flagged."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, session_id):
            return await db.get(AuthSession, session_id)
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_does_not_flag_plain_dict_get(tmp_path: Path) -> None:
    """data.get("key") — a string literal arg, not a model name — is never flagged."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        def load(data):
            return data.get("key")
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_does_not_flag_get_with_unrelated_name_arg(tmp_path: Path) -> None:
    """mapping.get(some_var) where some_var isn't a known org-scoped model class name."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        def load(mapping, some_var):
            return mapping.get(some_var)
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_does_not_crash_on_get_with_no_args(tmp_path: Path) -> None:
    """dict-style .get() with zero args must not raise an IndexError in the scanner."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        def load(data):
            return data.get()
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected crash/violation:\n{result.stdout}{result.stderr}"


def test_only_scans_passed_files(tmp_path: Path) -> None:
    bad = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id):
            return await db.get(Control, control_id)
        """,
    )
    good = _write_temp_file(
        tmp_path,
        "other.py",
        """
        async def load(db, control_id, org):
            control = await db.get(Control, control_id)
            if control.organization_id != org.id:
                raise NotFound()
            return control
        """,
    )
    result = _run_lint(good)
    assert result.returncode == 0

    result_bad = _run_lint(bad)
    assert result_bad.returncode != 0


def test_all_flag_sweeps_the_real_tree_without_crashing() -> None:
    """--all must parse every routes/services/repositories file without a SyntaxError."""
    result = _run_lint("--all")
    assert result.returncode in (0, 1), (
        f"scanner crashed (exit {result.returncode}):\n{result.stdout}{result.stderr}"
    )


# ---- #151: the organization_id Compare is bound to the looked-up row ----


def test_issue_151_second_lookup_is_flagged_first_is_not(tmp_path: Path) -> None:
    """The issue's `get_two` bypass: the check on `control` must not clear `run`."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def get_two(db, control_id, run_id, org):
            control = await db.get(Control, control_id)
            if control is None or control.organization_id != org.id:
                raise NotFound()
            run = await db.get(RiskAnalysisRun, run_id)  # different id, NEVER checked
            return control, run
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 1
    assert _flagged_lines(result) == [_line_of(file, "db.get(RiskAnalysisRun")]
    assert "`run.organization_id`" in result.stdout, "the message names the unchecked binding"


def test_bound_lookup_passes_with_not_equal_check_on_the_bound_name(tmp_path: Path) -> None:
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id, org):
            control = await db.get(Control, control_id)
            if control is None or control.organization_id != org.id:
                raise NotFound()
            return control
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_bound_lookup_passes_with_equality_check_in_an_if(tmp_path: Path) -> None:
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id, org):
            control = await db.get(Control, control_id)
            if control is not None and control.organization_id == org.id:
                return control
            raise NotFound()
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_bound_lookup_passes_with_the_bound_attribute_on_the_right_side(tmp_path: Path) -> None:
    """`org.id != x.organization_id` (bound attribute as a comparator) also counts."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id, org):
            control = await db.get(Control, control_id)
            if org.id != control.organization_id:
                raise NotFound()
            return control
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_bound_lookup_passes_with_the_walrus_form(tmp_path: Path) -> None:
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id, org):
            if (control := await db.get(Control, control_id)) is None:
                raise NotFound()
            if control.organization_id != org.id:
                raise NotFound()
            return control
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_walrus_lookup_checked_only_on_another_variable_is_flagged(tmp_path: Path) -> None:
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, parent, run_id, org):
            if parent.organization_id != org.id:
                raise NotFound()
            if (run := await db.get(RiskAnalysisRun, run_id)) is None:
                raise NotFound()
            return run
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 1
    assert _flagged_lines(result) == [_line_of(file, "db.get(RiskAnalysisRun")]


def test_bound_lookup_passes_with_the_annotated_assignment_form(tmp_path: Path) -> None:
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id, org):
            control: Control | None = await db.get(Control, control_id)
            if control is None or control.organization_id != org.id:
                raise NotFound()
            return control
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_synchronous_unawaited_bound_lookup_is_bound_too(tmp_path: Path) -> None:
    """`x = session.get(Model, id)` (no await) binds the same way."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        def load(session, parent, control_id, org):
            if parent.organization_id != org.id:
                raise NotFound()
            control = session.get(Control, control_id)
            return control
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 1
    assert _flagged_lines(result) == [_line_of(file, "session.get(Control")]


def test_bound_lookup_checked_only_on_a_different_variable_is_flagged(tmp_path: Path) -> None:
    """A Compare on `other.organization_id` no longer clears a lookup bound to `x`."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, other, control_id, org):
            control = await db.get(Control, control_id)
            if other.organization_id != org.id:
                raise NotFound()
            return control
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 1
    assert _flagged_lines(result) == [_line_of(file, "db.get(Control")]


def test_attribute_chain_on_the_bound_name_is_not_the_bound_rows_check(tmp_path: Path) -> None:
    """`control.owner.organization_id` is the OWNER's org, not the looked-up row's."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id, org):
            control = await db.get(Control, control_id)
            if control.owner.organization_id != org.id:
                raise NotFound()
            return control
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 1
    assert _flagged_lines(result) == [_line_of(file, "db.get(Control")]


def test_unbound_inline_lookup_keeps_the_whole_function_fallback(tmp_path: Path) -> None:
    """No simple binding (inline return) -> any org Compare in the function still passes."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id, org, existing):
            if existing.organization_id != org.id:
                raise NotFound()
            return await db.get(Control, control_id)
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_chained_and_unpacked_lookups_keep_the_whole_function_fallback(tmp_path: Path) -> None:
    """Chained use, tuple unpacking and a `... or default` value have no simple binding."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id, run_id, org, existing, default):
            if existing.organization_id != org.id:
                raise NotFound()
            name = (await db.get(Control, control_id)).name
            control, run = await asyncio.gather(
                db.get(Control, control_id), db.get(RiskAnalysisRun, run_id)
            )
            fallback = await db.get(Scenario, control_id) or default
            return name, control, run, fallback
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_unbound_inline_lookup_with_no_compare_is_still_flagged(tmp_path: Path) -> None:
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control_id):
            control, run = await asyncio.gather(db.get(Control, control_id), fetch_run())
            return control, run
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 1
    assert _flagged_lines(result) == [_line_of(file, "db.get(Control")]


def test_bound_lookup_with_a_for_org_helper_in_the_function_still_passes(tmp_path: Path) -> None:
    """The delegated-safety heuristic stays function-wide and unchanged (#151 defers it)."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def purge_samples(self, run_id, *, org_id):
            await RunRepo(self._db).get_for_org_or_raise(org_id, run_id)
            row = await self._db.get(RunSamples, run_id)
            return row
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_for_org_helper_clears_a_bound_lookup_despite_a_decoy_compare(tmp_path: Path) -> None:
    """A *_for_org* call clears the lookup even when the only Compare is on another name."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, other, control_id, org_id):
            if other.organization_id != org_id:
                raise NotFound()
            await repo.get_for_org(org_id, control_id)
            return await db.get(Control, control_id)
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_opt_out_comment_suppresses_a_bound_lookup(tmp_path: Path) -> None:
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, parent, assignment_id, org):
            if parent.organization_id != org.id:
                raise NotFound()
            row = await db.get(ControlFunctionAssignment, assignment_id)  # org-scope: ok — parent checked above
            return row
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"


def test_rebinding_an_unchecked_lookup_after_a_checked_one_is_flagged(tmp_path: Path) -> None:
    """`x = get(A)` is checked; `x = get(B)` afterwards never is.

    The check on the first `x` sits BEFORE the second assignment, and a bound
    lookup is only cleared by a Compare positioned after its own assignment, so
    the second lookup is flagged and the first is not.
    """
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, a_id, b_id, org):
            row = await db.get(Control, a_id)
            if row is None or row.organization_id != org.id:
                raise NotFound()
            row = await db.get(RiskAnalysisRun, b_id)
            return row
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 1
    assert _flagged_lines(result) == [_line_of(file, "db.get(RiskAnalysisRun")]


def test_a_check_before_the_binding_does_not_clear_it(tmp_path: Path) -> None:
    """A Compare on `x.organization_id` positioned before `x = get(...)` is about an older `x`."""
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, control, control_id, org):
            if control.organization_id != org.id:
                raise NotFound()
            control = await db.get(Control, control_id)
            return control
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 1
    assert _flagged_lines(result) == [_line_of(file, "db.get(Control")]


def test_known_limit_a_later_check_after_rebinding_clears_the_earlier_lookup(
    tmp_path: Path,
) -> None:
    """Documented limit (module docstring): there is no flow analysis.

    `x = get(A)` then `x = get(B)` then ONE check on `x`: the check is after both
    assignments, so both lookups count as checked even though the first row was
    overwritten unchecked. Pinned so a future tightening is a deliberate change.
    """
    file = _write_temp_file(
        tmp_path,
        "scoped.py",
        """
        async def load(db, a_id, b_id, org):
            row = await db.get(Control, a_id)
            row = await db.get(RiskAnalysisRun, b_id)
            if row is None or row.organization_id != org.id:
                raise NotFound()
            return row
        """,
    )
    result = _run_lint(file)
    assert result.returncode == 0, f"unexpected violation:\n{result.stdout}{result.stderr}"
