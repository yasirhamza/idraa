"""Permanent guard: no application code builds a Jinja template from a string.

Template injection (SSTI) needs attacker text to become a template's *source*.
Jinja2 offers that through ``Environment.from_string(...)`` and ``jinja2.Template(...)``
(Flask's ``render_template_string`` is the same thing one layer up). A sweep found zero
call sites in ``src/idraa`` and the non-test ``fair_cam`` tree, so this guard keeps it so:
it parses every ``*.py`` there and fails on

* a call to, or a bare reference to, an attribute called ``from_string``, ``from_code`` or
  ``compile_expression`` (``env.from_string(x)``,
  ``jinja2.sandbox.SandboxedEnvironment().from_string(x)``, ``f = env.from_string``,
  ``env.compile_expression(x)``), or a name called ``from_string`` or
  ``render_template_string``;
* any reference, called or not, to ``Template`` or ``NativeTemplate`` imported from jinja2
  (``from jinja2 import Template``, ``from jinja2 import Template as T``,
  ``from jinja2.nativetypes import NativeTemplate``, ``import jinja2; jinja2.Template(x)``,
  ``from jinja2 import environment; environment.Template(x)``, and so an alias by assignment
  such as ``T = jinja2.Template`` or ``T = Template``). A reference in an annotation only
  (``def f(t: Template)``) is not flagged. ``string.Template`` and any other ``Template`` is
  not Jinja2 and is not flagged. A local name bound to a jinja2 module by assignment
  (``j = jinja2``) is followed;
* a star import from a jinja2 module (``from jinja2 import *``), which would bring
  ``Template`` into scope with no name to follow.

The allowlist is empty and pinned empty: a legitimate use would have to be justified in
review and named here with a reason. Comments and strings that merely mention these names
(``app.py`` explains a context-var patch that also covers ``from_string``) are not code
and are not flagged, because the walk is over the AST.

Residual (stated in ``docs/security/threat-model.md`` boundary B8): a dynamic lookup such as
``getattr(env, "from_string")``; ``env.template_class(source)`` (``app.py`` reads
``templates.env.template_class`` to patch ``render``, so that attribute is not flagged); and
template source reaching a loader (a ``DictLoader`` or ``FunctionLoader`` fed with
request-derived text, then ``get_template``). This is a tripwire for the static shapes, not
a proof.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent

_RENDER_TEMPLATE_STRING = "render_template_string"
# Names whose bare use is a finding: ``from_string`` is the Environment method, and
# ``render_template_string`` is Flask's helper.
_BANNED_NAMES = frozenset({"from_string", _RENDER_TEMPLATE_STRING})
# Attributes whose use is a finding, called or not: each turns template (or expression)
# source text, or code compiled from it, into something that renders or evaluates.
_BANNED_ATTRS = frozenset({"from_string", "from_code", "compile_expression"})
# jinja2's classes whose constructor takes template source.
_TEMPLATE_CLASSES = frozenset({"Template", "NativeTemplate"})

# ``(relative path, line)`` -> reason. Empty on purpose; ``test_allowlist_is_empty`` pins it.
_ALLOWLIST: dict[tuple[str, int], str] = {}


def _is_jinja2_module(name: str) -> bool:
    return name == "jinja2" or name.startswith("jinja2.")


class _Finder(ast.NodeVisitor):
    """Collect ``(line, description)`` for every SSTI-shaped use in one module."""

    def __init__(self, tree: ast.Module) -> None:
        self.findings: list[tuple[int, str]] = []
        # Local names bound to a jinja2 module (``import jinja2``, ``import jinja2 as j``,
        # ``from jinja2 import environment``, ``j = jinja2``): ``<name>.[...].Template`` is jinja2's.
        self._jinja_modules: set[str] = set()
        # Local names bound to a jinja2 template class (``from jinja2 import Template [as T]``).
        self._jinja_template_names: set[str] = set()
        # Bindings first, over the whole tree, so an import placed after (or inside a function
        # that is read before) its use still counts.
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self._bind_import(node)
            elif isinstance(node, ast.ImportFrom):
                self._bind_import_from(node)
        self._bind_module_aliases(tree)
        # Nodes inside an annotation: a type hint names the class but cannot build a template.
        self._annotation_nodes: set[int] = set()
        for node in ast.walk(tree):
            annotation: ast.expr | None = None
            if isinstance(node, (ast.AnnAssign, ast.arg)):
                annotation = node.annotation
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                annotation = node.returns
            if annotation is not None:
                self._annotation_nodes.update(id(n) for n in ast.walk(annotation))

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
                if alias.name == "*":
                    # Nothing to follow: the star brings ``Template`` into scope unnamed.
                    self.findings.append((node.lineno, f"star import from {node.module}"))
                elif alias.name in _TEMPLATE_CLASSES:
                    self._jinja_template_names.add(bound)
                else:
                    # ``from jinja2 import environment`` / ``sandbox``: a submodule handle.
                    self._jinja_modules.add(bound)
        for alias in node.names:
            if alias.name == _RENDER_TEMPLATE_STRING:
                self.findings.append((node.lineno, f"import of {_RENDER_TEMPLATE_STRING}"))

    def _bind_module_aliases(self, tree: ast.Module) -> None:
        """Follow ``j = jinja2`` / ``k = j`` / ``e = jinja2.environment`` until nothing new binds."""
        changed = True
        while changed:
            changed = False
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign):
                    targets, value = node.targets, node.value
                elif isinstance(node, ast.AnnAssign) and node.value is not None:
                    targets, value = [node.target], node.value
                else:
                    continue
                if not self._is_jinja_module_expr(value):
                    continue
                for target in targets:
                    if isinstance(target, ast.Name) and target.id not in self._jinja_modules:
                        self._jinja_modules.add(target.id)
                        changed = True

    def _is_jinja_module_expr(self, node: ast.expr) -> bool:
        """A bare module handle: a bound name, or an attribute chain off one that is not a class."""
        if isinstance(node, ast.Name):
            return node.id in self._jinja_modules
        if isinstance(node, ast.Attribute) and node.attr not in _TEMPLATE_CLASSES:
            return self._root_name(node) in self._jinja_modules
        return False

    # --- uses -----------------------------------------------------------------------------
    @staticmethod
    def _root_name(node: ast.expr) -> str | None:
        while isinstance(node, ast.Attribute):
            node = node.value
        return node.id if isinstance(node, ast.Name) else None

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in _BANNED_ATTRS:
            self.findings.append((node.lineno, f".{node.attr}"))
        elif (
            node.attr in _TEMPLATE_CLASSES
            and isinstance(node.ctx, ast.Load)
            and id(node) not in self._annotation_nodes
        ):
            root = self._root_name(node)
            if root in self._jinja_modules:
                self.findings.append((node.lineno, f"jinja2 {node.attr} via {root}"))
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            if node.id in _BANNED_NAMES:
                self.findings.append((node.lineno, node.id))
            elif node.id in self._jinja_template_names and id(node) not in self._annotation_nodes:
                self.findings.append((node.lineno, f"jinja2 template class via {node.id}"))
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
        # NativeTemplate is a Template subclass with the same source-taking constructor.
        "from jinja2.nativetypes import NativeTemplate\nNativeTemplate(x)",
        "from jinja2.nativetypes import NativeTemplate as N\nN(x)",
        "import jinja2.nativetypes\njinja2.nativetypes.NativeTemplate(x)",
        "from jinja2 import nativetypes\nnativetypes.NativeTemplate(x)",
        # An alias by assignment, and any other non-call reference to the class.
        "import jinja2\nT = jinja2.Template\nT(x)",
        "import jinja2\nT: type = jinja2.Template\nT(x)",
        "from jinja2 import Template\nT = Template\nT(x)",
        "from jinja2 import Template\nmakers = [Template]",
        "from jinja2 import Template\nmake = lambda src: Template(src)",
        "from jinja2.nativetypes import NativeTemplate\nT = NativeTemplate",
        "import jinja2\ndef f(cls=jinja2.Template):\n    return cls",
        # A module handle bound by assignment, directly or through a chain.
        "import jinja2\nj = jinja2\nj.Template(x)",
        "import jinja2\nj = jinja2\nk = j\nk.Template(x)",
        "import jinja2\ne = jinja2.environment\ne.Template(x)",
        "import jinja2\nj: object = jinja2\nj.Template(x)",
        # A star import cannot be followed to the names it binds.
        "from jinja2 import *",
        "from jinja2.nativetypes import *",
        "from jinja2.environment import *\nTemplate(x)",
        # Other ways to turn source text into something that renders or evaluates.
        "env.compile_expression(x)",
        "jinja2.Environment().compile_expression(x)()",
        "f = env.compile_expression",
        "Template.from_code(env, code, {})",
        "env.template_class.from_code(env, code, {})",
        "from jinja2 import Template\nTemplate.from_code(env, code, {})",
        "g = tmpl.from_code",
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
        # A type hint names the class but cannot build a template from a string.
        "from jinja2 import Template\ndef f(t: Template) -> Template:\n    return t",
        "from jinja2 import Template\nx: Template | None = None",
        "import jinja2\ndef f(t: jinja2.Template):\n    return t",
        "import jinja2\ndef f() -> jinja2.nativetypes.NativeTemplate:\n    ...",
        # Star imports and aliases that are not jinja2's.
        "from string import *\nTemplate('$x')",
        "from os.path import *",
        "import string\nS = string\nS.Template('$x').substitute(x=1)",
        "import jinja2\nj = other\nj.Template(x)",
        "import jinja2\nx = jinja2.pass_context",
        # Names that merely look like the attributes.
        "re.compile(x)",
        "env.compile(x)",
        "env.compile_expressions(x)",
        "Model.from_codes(x)",
        "def from_code_page(x):\n    return x\nfrom_code_page(1)",
    ],
)
def test_non_shapes_are_not_flagged(source: str) -> None:
    assert find_ssti_shapes(source) == [], f"flagged by mistake: {source!r}"
