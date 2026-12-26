"""Advisory C4 guard: audit ``changes=`` payloads never carry a raw email.

``services/audit.redact_email`` states the invariant; two user-create sites
(routes/users.py, routes/setup.py) broke it. Any ``changes=`` payload with an
email-named key must route the value through ``redact_email``.

The payload is seen in two forms:

* a literal at the call, ``changes={"email": ...}`` or ``changes=dict(email=...)``;
* a bare name, ``changes=payload``, resolved within the same function (the innermost
  enclosing function that assigns the name; module level for a call outside any function).
  The shapes that fill the name are ``payload = {...}`` / ``payload: T = {...}`` /
  ``payload = dict(...)``, ``payload["email"] = ...``, ``payload |= {...}``,
  ``payload.update({...})`` / ``payload.update(email=...)`` and
  ``payload.setdefault("email", ...)``. A bare name in place of the literal
  (``payload = base``, ``payload.update(base)``, ``payload |= base``) is followed to the dict
  it names when that dict is built in the same scope.

A value passes when ``redact_email`` (or any name containing "redact") appears anywhere inside
it, so a value that mixes a redacted and a raw address is accepted.

Residual (``docs/security/threat-model.md`` section 11): a dict built in another function,
received as a parameter, or passed through a helper (``changes=build(user)``) is not seen;
neither is a value that mixes a redacted and a raw address, a key that is not a string
literal, nor a ``**`` unpack.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src" / "idraa"

_FunctionDef = ast.FunctionDef | ast.AsyncFunctionDef
_Entries = list[tuple[str, ast.expr]]


def _calls_redact(node: ast.AST) -> bool:
    """Value is a ``redact_email(...)`` call, or a name bound from one
    (``email_redacted = redact_email(user.email)`` in services/users.py)."""
    return any(
        (
            isinstance(n, ast.Call)
            and (getattr(n.func, "id", None) or getattr(n.func, "attr", None)) == "redact_email"
        )
        or (isinstance(n, ast.Name) and "redact" in n.id)
        for n in ast.walk(node)
    )


def _is_email_key(key: str) -> bool:
    return "email" in key.lower()


def _str_const(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _literal_entries(node: ast.expr) -> _Entries:
    """``(key, value)`` pairs of a dict literal or a ``dict(k=v, ...)`` call.

    ``**`` unpacks and non-string keys have no readable name and yield nothing.
    """
    out: _Entries = []
    if isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values, strict=True):
            name = _str_const(key) if key is not None else None
            if name is not None:
                out.append((name, value))
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict":
        out.extend((kw.arg, kw.value) for kw in node.keywords if kw.arg is not None)
    return out


def _is_name(node: ast.AST, name: str) -> bool:
    return isinstance(node, ast.Name) and node.id == name


def _value_entries(scope: ast.AST, node: ast.expr, seen: frozenset[str]) -> _Entries:
    """Entries a value contributes: a literal's own, or those of a name built in ``scope``.

    A bare name stands for another dict built in the same scope (``payload = base``,
    ``payload.update(base)``, ``payload |= base``); ``seen`` stops a cycle (``a = b; b = a``).
    """
    if isinstance(node, ast.Name):
        if node.id in seen:
            return []
        return _built_entries(scope, node.id, seen)[1]
    return _literal_entries(node)


def _built_entries(
    scope: ast.AST, name: str, seen: frozenset[str] = frozenset()
) -> tuple[bool, _Entries]:
    """Entries put into ``name`` anywhere in ``scope``; first item says whether it is assigned."""
    seen = seen | {name}
    bound = False
    out: _Entries = []
    for node in ast.walk(scope):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if _is_name(target, name):
                    bound = True
                    out.extend(_value_entries(scope, node.value, seen))
                elif isinstance(target, ast.Subscript) and _is_name(target.value, name):
                    key = _str_const(target.slice)
                    if key is not None:
                        out.append((key, node.value))
        elif isinstance(node, ast.AnnAssign) and _is_name(node.target, name):
            bound = True
            if node.value is not None:
                out.extend(_value_entries(scope, node.value, seen))
        elif isinstance(node, ast.AugAssign) and _is_name(node.target, name):
            if isinstance(node.op, ast.BitOr):
                out.extend(_value_entries(scope, node.value, seen))
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and _is_name(node.func.value, name)
        ):
            if node.func.attr == "update":
                for arg in node.args:
                    out.extend(_value_entries(scope, arg, seen))
                out.extend((kw.arg, kw.value) for kw in node.keywords if kw.arg is not None)
            elif node.func.attr == "setdefault" and len(node.args) == 2:
                setdefault_key = _str_const(node.args[0])
                if setdefault_key is not None:
                    out.append((setdefault_key, node.args[1]))
    return bound, out


class _Scan(ast.NodeVisitor):
    def __init__(self, tree: ast.Module) -> None:
        self.checked = 0
        self.offenders: list[int] = []
        self._functions: list[_FunctionDef] = []
        self._module = tree

    def _enter(self, node: _FunctionDef) -> None:
        self._functions.append(node)
        self.generic_visit(node)
        self._functions.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._enter(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._enter(node)

    def _payload_entries(self, value: ast.expr) -> _Entries:
        if isinstance(value, ast.Name):
            scopes: list[ast.AST] = [*reversed(self._functions), self._module]
            for scope in scopes:
                bound, entries = _built_entries(scope, value.id)
                if bound:
                    return entries
            return []
        return _literal_entries(value)

    def visit_Call(self, node: ast.Call) -> None:
        for kw in node.keywords:
            if kw.arg != "changes":
                continue
            for key, value in self._payload_entries(kw.value):
                if _is_email_key(key):
                    self.checked += 1
                    if not _calls_redact(value):
                        self.offenders.append(node.lineno)
        self.generic_visit(node)


def find_raw_email_payloads(source: str) -> tuple[int, list[int]]:
    """``(email-keyed entries checked, call lines whose payload carries one unredacted)``."""
    tree = ast.parse(source)
    scan = _Scan(tree)
    scan.visit(tree)
    return scan.checked, sorted(set(scan.offenders))


def test_no_raw_email_in_audit_changes() -> None:
    offenders: list[str] = []
    checked = 0
    for path in SRC.rglob("*.py"):
        n, lines = find_raw_email_payloads(path.read_text(encoding="utf-8"))
        checked += n
        offenders.extend(f"{path.relative_to(SRC)}:{line}" for line in lines)
    assert checked >= 3, "guard found too few email-keyed payloads; it may be vacuous"
    assert not offenders, f"raw email in audit changes= payload: {offenders}"


# --- mutation tests over synthetic sources ------------------------------------------------
_CALL = """
async def handler(audit, user):
{body}
    await audit.log(organization_id=1, entity_type="user", entity_id=2, action="a",
                    changes={arg}, user_id=None)
"""


def _src(body: str, arg: str) -> str:
    indented = "\n".join("    " + line for line in body.strip().splitlines())
    return _CALL.format(body=indented, arg=arg)


@pytest.mark.parametrize(
    ("body", "arg"),
    [
        # the literal shapes the guard always saw
        ("pass", '{"email": user.email}'),
        ("pass", '{"invited_Email": [None, user.email]}'),
        ("pass", "dict(email=user.email)"),
        # variable-built shapes
        ('payload = {"email": user.email}', "payload"),
        ('payload: dict[str, object] = {"user_email": user.email}', "payload"),
        ("payload = dict(email=user.email)", "payload"),
        ('payload = {}\npayload["email"] = user.email', "payload"),
        ('payload = {"role": "x"}\npayload["Email_before"] = user.email', "payload"),
        ('payload = {}\npayload.update({"email": user.email})', "payload"),
        ("payload = {}\npayload.update(email=user.email)", "payload"),
        ('payload = {}\npayload.setdefault("email", user.email)', "payload"),
        ('payload = {}\npayload |= {"email": user.email}', "payload"),
        # a redact in one place does not excuse a raw value in another
        (
            'payload = {"email": redact_email(user.email)}\npayload["email2"] = user.email',
            "payload",
        ),
        # a bare name in place of the literal is followed to the dict it names
        ('base = {"email": user.email}\npayload = base', "payload"),
        ('base = {"email": user.email}\npayload: dict[str, object] = base', "payload"),
        ('base = {"email": user.email}\nmid = base\npayload = mid', "payload"),
        ('base = {"email": user.email}\npayload = {}\npayload.update(base)', "payload"),
        ('base = {"email": user.email}\npayload = {"role": "x"}\npayload |= base', "payload"),
        ('base = {}\nbase["email"] = user.email\npayload = base', "payload"),
        ("base = {}\nbase.update(email=user.email)\npayload = {}\npayload.update(base)", "payload"),
    ],
)
def test_raw_email_shapes_are_flagged(body: str, arg: str) -> None:
    checked, offenders = find_raw_email_payloads(_src(body, arg))
    assert checked >= 1 and offenders, f"not flagged: {body!r} / {arg!r}"


@pytest.mark.parametrize(
    ("body", "arg"),
    [
        ("pass", '{"email": redact_email(user.email)}'),
        ("pass", "dict(email=redact_email(user.email))"),
        ('payload = {"email": redact_email(user.email)}', "payload"),
        ('payload = {"email_redacted": redact_email(user.email)}', "payload"),
        ('payload = {}\npayload["email"] = redact_email(user.email)', "payload"),
        ("payload = {}\npayload.update(email=redact_email(user.email))", "payload"),
        ('payload = {}\npayload.update({"email": redact_email(user.email)})', "payload"),
        ('payload = {}\npayload.setdefault("email", redact_email(user.email))', "payload"),
        ('payload = {}\npayload |= {"email": redact_email(user.email)}', "payload"),
        # the name-bound-from-redact_email form the production code uses
        (
            "email_redacted = redact_email(user.email)\n"
            'payload = {"email_redacted": email_redacted}',
            "payload",
        ),
        # no email key at all
        ('payload = {"role": user.role}\npayload["name"] = user.name', "payload"),
        ('payload = {"role": user.role}', "payload"),
        # a name never assigned in this function (a parameter) is out of reach, not flagged
        ("pass", "unknown_payload"),
        ("payload = base", "payload"),
        ("payload = {}\npayload.update(base)", "payload"),
        # followed aliases that carry a redacted or email-free dict
        ('base = {"email": redact_email(user.email)}\npayload = base', "payload"),
        ('base = {"role": user.role}\npayload = {}\npayload.update(base)', "payload"),
        ('base = {"role": user.role}\npayload = {}\npayload |= base', "payload"),
        # a name cycle ends instead of recursing without bound
        ("a = b\nb = a\npayload = a", "payload"),
    ],
)
def test_redacted_or_email_free_payloads_pass(body: str, arg: str) -> None:
    _, offenders = find_raw_email_payloads(_src(body, arg))
    assert offenders == [], f"flagged by mistake: {body!r} / {arg!r}"


def test_a_name_is_resolved_in_its_own_function_only() -> None:
    """A raw ``email`` in another function's ``payload`` is not this call's payload."""
    source = """
async def builds_raw(user):
    payload = {"email": user.email}
    return payload


async def logs_clean(audit, user):
    payload = {"role": user.role}
    await audit.log(changes=payload)
"""
    assert find_raw_email_payloads(source)[1] == []


def test_a_nested_function_resolves_a_name_from_its_enclosing_function() -> None:
    source = """
async def outer(audit, user):
    payload = {"email": user.email}

    async def inner():
        await audit.log(changes=payload)

    await inner()
"""
    assert find_raw_email_payloads(source)[1] == [6]


def test_every_item_of_a_multi_key_payload_is_checked() -> None:
    """N >= 3 email-keyed entries built three different ways: all three are counted."""
    source = """
async def handler(audit, user):
    payload = {"email": redact_email(user.email)}
    payload["email_two"] = redact_email(user.email)
    payload.update(email_three=user.email)
    await audit.log(changes=payload)
"""
    checked, offenders = find_raw_email_payloads(source)
    assert checked == 3
    assert offenders == [6]


def test_module_level_payload_is_resolved() -> None:
    source = """
payload = {"email": "a@b.c"}
audit.log(changes=payload)
"""
    assert find_raw_email_payloads(source)[1] == [3]
