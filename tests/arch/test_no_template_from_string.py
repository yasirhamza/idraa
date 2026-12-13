"""Permanent guard: no application code builds a Jinja template from a string.

Template injection (SSTI) needs attacker text to become a template's *source*.
Jinja2 offers that through ``Environment.from_string(...)`` and ``jinja2.Template(...)``
(Flask's ``render_template_string`` is the same thing one layer up). A sweep found zero
call sites in ``src/idraa`` and the non-test ``fair_cam`` tree, so this guard keeps it so:
it parses every ``*.py`` there and fails on

* a call to, or a bare reference to, an attribute or name called ``from_string``
  (``env.from_string(x)``, ``jinja2.sandbox.SandboxedEnvironment().from_string(x)``,
  ``f = env.from_string``), or to a name called ``render_template_string``;
* a call to ``Template`` imported from ``jinja2`` (``from jinja2 import Template``,
  ``from jinja2 import Template as T``, ``import jinja2; jinja2.Template(x)``,
  ``from jinja2 import environment; environment.Template(x)``). ``string.Template``
  and any other ``Template`` is not Jinja2 and is not flagged.

The allowlist is empty and pinned empty: a legitimate use would have to be justified in
review and named here with a reason. Comments and strings that merely mention these names
(``app.py`` explains a context-var patch that also covers ``from_string``) are not code
and are not flagged, because the walk is over the AST.

Residual (stated in ``docs/security/threat-model.md`` boundary B8): a dynamic lookup such as
``getattr(env, "from_string")`` or ``env.template_class(source)`` is not seen; this is a
tripwire for the plain shapes, not a proof.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent

_FROM_STRING = "from_string"
_RENDER_TEMPLATE_STRING = "render_template_string"
_TEMPLATE = "Template"

# ``(relative path, line)`` -> reason. Empty on purpose; ``test_allowlist_is_empty`` pins it.
_ALLOWLIST: dict[tuple[str, int], str] = {}


def _is_jinja2_module(name: str) -> bool:
    return name == "jinja2" or name.startswith("jinja2.")


class _Finder(ast.NodeVisitor):
    """Collect ``(line, description)`` for every SSTI-shaped use in one module."""

    def __init__(self, tree: ast.Module) -> None:
        self.findings: list[tuple[int, str]] = []
        # Local names bound to a jinja2 module (``import jinja2``, ``import jinja2 as j``,
        # ``from jinja2 import environment``): ``<name>.[...].Template(...)`` is jinja2's.
        self._jinja_modules: set[str] = set()
        # Local names bound to jinja2's ``Template`` class (``from jinja2 import Template [as T]``).
        self._jinja_template_names: set[str] = set()
        # Bindings first, over the whole tree, so an import placed after (or inside a function
        # that is read before) its use still counts.
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self._bind_import(node)
            elif isinstance(node, ast.ImportFrom):
                self._bind_import_from(node)

    # --- bindings -------------------------------------------------------------------------
    def _bind_import(self, node: ast.Import) -> None:
        for alias in node.names:
            if _is_jinja2_module(alias.name):
                # ``import jinja2.sandbox`` binds ``jinja2``; ``import jinja2 as j`` binds ``j``.
                self._jinja_modules.add(alias.asname or alias.name.split(".")[0])

    def _bind_import_from(self, node: ast.ImportFrom) -> None:
        if node.module is None or node.level != 0:
            return
        if _is_jinja2_module(node.module):
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == _TEMPLATE:
                    self._jinja_template_names.add(bound)
                else:
                    # ``from jinja2 import environment`` / ``sandbox``: a submodule handle.
                    self._jinja_modules.add(bound)
        for alias in node.names:
            if alias.name == _RENDER_TEMPLATE_STRING:
                self.findings.append((node.lineno, f"import of {_RENDER_TEMPLATE_STRING}"))

    # --- uses -----------------------------------------------------------------------------
    @staticmethod
    def _root_name(node: ast.expr) -> str | None:
        while isinstance(node, ast.Attribute):
            node = node.value
        return node.id if isinstance(node, ast.Name) else None

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr == _FROM_STRING:
            self.findings.append((node.lineno, f".{_FROM_STRING}"))
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load) and node.id in (_FROM_STRING, _RENDER_TEMPLATE_STRING):
            self.findings.append((node.lineno, node.id))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Name) and func.id in self._jinja_template_names:
            self.findings.append((node.lineno, f"jinja2 {_TEMPLATE}(...) via {func.id}"))
        elif isinstance(func, ast.Attribute) and func.attr == _TEMPLATE:
            root = self._root_name(func)
            if root in self._jinja_modules:
                self.findings.append((node.lineno, f"jinja2 {_TEMPLATE}(...) via {root}"))
        self.generic_visit(node)


def find_ssti_shapes(source: str) -> list[tuple[int, str]]:
    """Every SSTI-shaped use in ``source``, as ``(line, description)`` (sorted by line)."""
    tree = ast.parse(source)
    finder = _Finder(tree)
    finder.visit(tree)
    return sorted(set(finder.findings))


def _scanned_files() -> list[pathlib.Path]:
    files = [p for p in (_ROOT / "src" / "idraa").rglob("*.py") if "__pycache__" not in p.parts]
    files += [
        p
        for p in (_ROOT / "fair_cam").rglob("*.py")
        if "tests" not in p.relative_to(_ROOT / "fair_cam").parts and "__pycache__" not in p.parts
    ]
    return sorted(files)


def test_no_template_built_from_a_string() -> None:
    offenders: list[str] = []
    for path in _scanned_files():
        rel = path.relative_to(_ROOT).as_posix()
        for line, what in find_ssti_shapes(path.read_text(encoding="utf-8")):
            if (rel, line) not in _ALLOWLIST:
                offenders.append(f"{rel}:{line} ({what})")
    assert offenders == [], (
        "a Jinja template is built from a string (SSTI shape); template source must be "
        f"a file on disk, never request-derived text: {offenders}"
    )


def test_allowlist_is_empty() -> None:
    assert _ALLOWLIST == {}, (
        "a from_string/Template(...) use needs a security review and a reason; "
        "the allowlist is pinned empty"
    )


def test_scan_covers_both_trees() -> None:
    """The walk must see real files in both trees (a silently empty scan is a green no-op)."""
    rels = [p.relative_to(_ROOT).as_posix() for p in _scanned_files()]
    assert sum(r.startswith("src/idraa/") for r in rels) >= 100
    assert sum(r.startswith("fair_cam/") for r in rels) >= 20
    assert not any(r.startswith("fair_cam/tests/") for r in rels)
    assert "src/idraa/app.py" in rels


# --- mutation tests over synthetic sources: each flagged shape, each non-shape ------------
@pytest.mark.parametrize(
    "source",
    [
        "env.from_string(x)",
        "templates.env.from_string(user_text).render()",
        "jinja2.sandbox.SandboxedEnvironment().from_string(x)",
        "from jinja2 import Environment\nEnvironment().from_string(x)",
        "f = env.from_string\nf(x)",
        "from_string(x)",
        "render_template_string(x)",
        "from flask import render_template_string\nrender_template_string(x)",
        "from jinja2 import Template\nTemplate(x)",
        "from jinja2 import Template as T\nT(x)",
        "from jinja2.environment import Template\nTemplate(x)",
        "import jinja2\njinja2.Template(x)",
        "import jinja2 as j\nj.Template(x)",
        "from jinja2 import environment\nenvironment.Template(x)",
        "import jinja2.environment\njinja2.environment.Template(x)",
        "def handler(request):\n    return jinja2.Template(request.query_params['t']).render()"
        "\nimport jinja2",
    ],
)
def test_each_shape_is_flagged(source: str) -> None:
    assert find_ssti_shapes(source), f"not flagged: {source!r}"


@pytest.mark.parametrize(
    "source",
    [
        "# env.from_string(x) is mentioned here",
        '"""docstring: render_template_string and jinja2.Template(x) are banned"""',
        "msg = 'call env.from_string(x) or render_template_string(x)'",
        "from string import Template\nTemplate('$x').substitute(x=1)",
        "import string\nstring.Template('$x').substitute(x=1)",
        "Template(x)",  # a local class named Template that is not jinja2's
        "class Template:\n    pass\nTemplate()",
        "templates.get_template('a.html')",
        "env.get_template(name).render()",
        "from jinja2 import Undefined\nUndefined()",
        "import jinja2\njinja2.pass_context",
        "from_strings(x)",
    ],
)
def test_non_shapes_are_not_flagged(source: str) -> None:
    assert find_ssti_shapes(source) == [], f"flagged by mistake: {source!r}"
