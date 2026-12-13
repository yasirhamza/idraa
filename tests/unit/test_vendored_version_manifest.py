"""Keep package.json (the Dependabot-visible declaration) honest against the
bytes we actually ship.

``package.json`` exists so GitHub's dependency graph / Dependabot track the
self-hosted front-end libs for CVEs. But Dependabot's bump PR only edits
package.json — it cannot re-download the vendored ``.min.js`` / ``.min.css`` or
touch base.html. This gate makes that drift fail loudly: the declared version
must equal the version in the actual vendored filename, its base.html reference,
and its integrity pin (and, for the build tool, ``build_css.TAILWIND_VERSION``).

So a Dependabot bump turns the next local ``git push`` red until reconciled with
``vendor-sync``. NOTE this is a LOCAL pre-push guard only — there is no branch
protection / CI status check, so a manifest-only bump merged via the GitHub UI
would NOT be blocked here. It also means closing a Dependabot alert (which the
manifest bump does) is not the same as removing the vulnerable code: the app
serves the committed vendored bytes, so real remediation is ``vendor-sync`` +
redeploy, not the bump alone.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path

import pytest

from idraa.tasks.build_css import TAILWIND_VERSION
from idraa.tasks.vendored_assets import (
    BASE_HTML,
    FILE_ASSETS,
    INTEGRITY,
    MANIFEST,
    TOOL_ASSET_DEP_GROUP,
    TOOL_ASSET_NPM_NAME,
    VENDOR_DIR,
    VendoredAsset,
)

_MANIFEST = json.loads(MANIFEST.read_text(encoding="utf-8"))
_BASE_HTML = BASE_HTML.read_text(encoding="utf-8")
_INTEGRITY = json.loads(INTEGRITY.read_text(encoding="utf-8"))


def _declared(npm_name: str, group: str) -> str | None:
    version: str | None = _MANIFEST.get(group, {}).get(npm_name)
    return version


@pytest.mark.parametrize("asset", FILE_ASSETS, ids=lambda a: a.npm_name)
def test_declared_version_matches_shipped_bytes(asset: VendoredAsset) -> None:
    version = _declared(asset.npm_name, asset.dep_group)
    assert version is not None, f"package.json[{asset.dep_group}] is missing {asset.npm_name!r}"

    # Exactly one vendored file for this asset, and it is the declared version.
    present = sorted(VENDOR_DIR.glob(f"{asset.prefix}*{asset.suffix}"))
    assert len(present) == 1, (
        f"expected exactly one {asset.prefix}*{asset.suffix} in {VENDOR_DIR}, found "
        f"{[p.name for p in present]} — run `python -m idraa.tasks vendor-sync`"
    )
    assert present[0].name == asset.filename(version), (
        f"{asset.npm_name}: package.json says {version} but the vendored file is "
        f"{present[0].name} — reconcile with `python -m idraa.tasks vendor-sync`"
    )

    # base.html references this asset exactly once, at the declared version —
    # a leftover stale-version ref must fail here, not just 404 at runtime.
    refs = re.findall(
        r"/static/vendor/" + re.escape(asset.prefix) + r"[^\"'?]*?" + re.escape(asset.suffix),
        _BASE_HTML,
    )
    assert refs == [asset.static_ref(version)], (
        f"base.html should reference {asset.static_ref(version)} exactly once and no other "
        f"version of {asset.npm_name}; found {refs} — run `python -m idraa.tasks vendor-sync`"
    )

    # The declared file is pinned in integrity.json.
    assert asset.filename(version) in _INTEGRITY, (
        f"{asset.filename(version)} has no integrity.json pin"
    )


def test_tailwind_declaration_matches_build_tool() -> None:
    declared = _declared(TOOL_ASSET_NPM_NAME, TOOL_ASSET_DEP_GROUP)
    assert declared == TAILWIND_VERSION, (
        f"package.json {TOOL_ASSET_NPM_NAME}=={declared} but build_css.TAILWIND_VERSION"
        f"=={TAILWIND_VERSION} — keep the declaration and the build binary in lockstep"
    )


def test_manifest_declares_no_untracked_packages() -> None:
    """Every package.json dependency is a known vendored asset — no stray decl."""
    declared = set(_MANIFEST.get("dependencies", {})) | set(_MANIFEST.get("devDependencies", {}))
    known = {a.npm_name for a in FILE_ASSETS} | {TOOL_ASSET_NPM_NAME}
    assert declared == known, (
        f"package.json declares {declared} but the registry knows {known}; "
        "add the asset to vendored_assets.py or remove it from package.json"
    )


def test_integrity_pins_have_no_orphans() -> None:
    """Every integrity.json pin corresponds to a present vendored file."""
    for filename in _INTEGRITY:
        assert (VENDOR_DIR / filename).exists(), (
            f"integrity.json pins {filename} but it is not in {VENDOR_DIR}"
        )


def _pin_of(data: bytes) -> str:
    return f"sha384-{base64.b64encode(hashlib.sha384(data).digest()).decode()}"


def _unverified_vendor_files(vendor_dir: Path, pins: Mapping[str, str]) -> list[str]:
    """Problems with the files under ``vendor_dir``; an empty list means every one is verified.

    Pure (no module state) so the unit tests below can drive it against a scratch
    directory. Reports, for every path under ``vendor_dir`` other than
    ``integrity.json``: a symlink (file or directory), a file with no pin, and a
    file whose ``sha384`` does not equal its pin. The JS and CSS byte-pin tests
    only hash pins ending ``.js`` / ``.css``, so this is what covers every other
    extension (a font, a ``.map``, an ``.mjs``) and every subdirectory.
    """
    problems: list[str] = []
    for path in sorted(vendor_dir.rglob("*")):
        name = path.relative_to(vendor_dir).as_posix()
        if path.is_symlink():
            # rglob does not descend into a symlinked directory, and a symlink
            # target can be re-pointed without changing this tree's bytes.
            problems.append(f"{name}: is a symlink; vendored files must be regular files")
        elif path.is_file() and name != "integrity.json":
            pin = pins.get(name)
            if pin is None:
                problems.append(f"{name}: no integrity.json pin")
            elif _pin_of(path.read_bytes()) != pin:
                problems.append(f"{name}: bytes do not match the integrity.json pin")
    return problems


def test_unverified_vendor_files_reports_unpinned_wrong_pin_and_ignores_good(
    tmp_path: Path,
) -> None:
    (tmp_path / "unpinned.js").write_bytes(b"console.log(1)")
    (tmp_path / "font.woff2").write_bytes(b"not really a font")
    (tmp_path / "good.min.css").write_bytes(b"a{b:c}")
    (tmp_path / "integrity.json").write_text("{}", encoding="utf-8")
    pins = {
        "font.woff2": "sha384-bogus",
        "good.min.css": _pin_of(b"a{b:c}"),
    }

    problems = _unverified_vendor_files(tmp_path, pins)

    assert len(problems) == 2, problems
    assert any("unpinned.js" in p and "no integrity.json pin" in p for p in problems), problems
    assert any("font.woff2" in p and "do not match" in p for p in problems), problems
    assert not any("good.min.css" in p for p in problems), problems
    assert not any(p.startswith("integrity.json:") for p in problems), problems


def test_unverified_vendor_files_checks_files_in_subdirectories(tmp_path: Path) -> None:
    (tmp_path / "fonts").mkdir()
    (tmp_path / "fonts" / "a.woff2").write_bytes(b"AAAA")
    (tmp_path / "fonts" / "b.woff2").write_bytes(b"BBBB")
    pins = {"fonts/a.woff2": _pin_of(b"AAAA"), "fonts/b.woff2": _pin_of(b"not BBBB")}

    problems = _unverified_vendor_files(tmp_path, pins)

    assert len(problems) == 1, problems
    assert "fonts/b.woff2" in problems[0], problems


def test_unverified_vendor_files_is_empty_when_every_file_matches(tmp_path: Path) -> None:
    (tmp_path / "x.min.js").write_bytes(b"x")
    (tmp_path / "y.min.js.map").write_bytes(b"y")
    (tmp_path / "integrity.json").write_text("{}", encoding="utf-8")
    pins = {"x.min.js": _pin_of(b"x"), "y.min.js.map": _pin_of(b"y")}

    assert _unverified_vendor_files(tmp_path, pins) == []


def test_unverified_vendor_files_reports_symlinks(tmp_path: Path) -> None:
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "payload.js").write_bytes(b"evil()")
    (vendor / "real.min.js").write_bytes(b"ok")
    try:
        (vendor / "linked_file.js").symlink_to(outside / "payload.js")
        (vendor / "linked_dir").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("this platform cannot create symlinks")
    pins = {
        "real.min.js": _pin_of(b"ok"),
        # Even a correct pin must not excuse a symlink: it can be re-pointed.
        "linked_file.js": _pin_of(b"evil()"),
    }

    problems = _unverified_vendor_files(vendor, pins)

    assert len([p for p in problems if "symlink" in p]) == 2, problems
    assert any("linked_file.js" in p and "symlink" in p for p in problems), problems
    assert any("linked_dir" in p and "symlink" in p for p in problems), problems
    assert not any("real.min.js" in p for p in problems), problems


def test_every_vendored_file_is_pinned_and_matches_its_pin() -> None:
    """Every file shipped under ``static/vendor/`` has a pin AND its bytes equal it.

    The JS and CSS byte-pin tests iterate ``integrity.json`` filtered by extension,
    so a file of any other kind (a second script as ``.mjs``, a font, a stray
    ``.map``) dropped into the directory with a made-up pin would be served from
    same-origin ``/static/`` unverified. ``vendor-sync`` rewrites ``integrity.json``
    wholesale from ``FILE_ASSETS``, so there is no legitimate unpinned or
    mismatched file: anything else here must be registered as an asset.
    """
    problems = _unverified_vendor_files(VENDOR_DIR, _INTEGRITY)
    assert problems == [], (
        f"unverified files under {VENDOR_DIR}: {problems} — register the asset in "
        "vendored_assets.FILE_ASSETS and run `python -m idraa.tasks vendor-sync`, or remove it"
    )


def test_every_template_vendor_reference_is_pinned() -> None:
    """Any template (not just base.html's three known assets) that points into
    ``/static/vendor/`` must name a file pinned in integrity.json."""
    templates = BASE_HTML.parent
    ref = re.compile(r"/static/vendor/([^\"'?#\s>)]+)")
    unpinned: list[str] = []
    seen = 0
    for template in sorted(templates.rglob("*.html")):
        for name in ref.findall(template.read_text(encoding="utf-8")):
            seen += 1
            if name not in _INTEGRITY:
                unpinned.append(f"{template.relative_to(templates).as_posix()}: {name}")
    assert seen, "no /static/vendor/ references found in templates; the pattern is stale"
    assert unpinned == [], f"templates reference vendored files with no integrity pin: {unpinned}"
