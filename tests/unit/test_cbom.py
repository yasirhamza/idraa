"""Drift guard for the cryptography bill of materials (docs/security/cbom.cdx.json).

The CBOM is a hand-maintained CycloneDX document. These tests keep it true:

* it parses and declares the CycloneDX version it was validated against;
* its internal references resolve;
* every library version it names is the version pinned in ``uv.lock``;
* every file it cites as evidence exists;
* every file under ``src/idraa`` that imports a cryptographic module is cited.

The last check is the one that fails when a new cryptographic call site lands:
add the use to the CBOM (see docs/security/threat-model.md, "Cryptography
inventory") and the test goes green again.

No CycloneDX library is used here on purpose (no new dependency). Full schema
validation is a documented manual step with the official validator.
"""

from __future__ import annotations

import ast
import json
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
CBOM_PATH = REPO_ROOT / "docs" / "security" / "cbom.cdx.json"
SCAN_ROOT = REPO_ROOT / "src" / "idraa"

# The scan rule, in full: a Python file under src/idraa is a cryptographic call
# site if it imports (``import x`` or ``from x import ...``) a module whose
# top-level name is in this set. Nothing cleverer than that.
CRYPTO_MODULES = frozenset(
    {
        # standard library
        "hashlib",
        "hmac",
        "secrets",
        "ssl",
        # third-party libraries the application uses today
        "cryptography",
        "passlib",
        "itsdangerous",
        "pyotp",
        "webauthn",
        # third-party libraries it does not use; listed so a first use is caught
        "argon2",
        "bcrypt",
        "nacl",
        "jwt",
        "jose",
        "OpenSSL",
        "Crypto",
        "Cryptodome",
        # outbound HTTP(S) clients (TLS client use)
        "httpx",
        "requests",
        "aiohttp",
        "urllib3",
    }
)
# ``urllib`` is matched by its submodule so that ``urllib.parse`` (URL string
# handling, no network) does not count.
CRYPTO_DOTTED_MODULES = frozenset({"urllib.request"})

# Library components that are not uv.lock packages, with the reason.
NOT_IN_UV_LOCK = {
    "lib:cpython-stdlib": "the interpreter, not a package",
    "lib:openssl": "bundled inside the cryptography wheel",
}


def _bom() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(CBOM_PATH.read_text(encoding="utf-8"))
    return data


def _components(bom: dict[str, Any]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = bom["components"]
    return components


def _evidence_locations(bom: dict[str, Any]) -> set[str]:
    locations: set[str] = set()
    for component in _components(bom):
        for occurrence in component.get("evidence", {}).get("occurrences", []):
            locations.add(occurrence["location"])
    return locations


def _imports_crypto(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names = [node.module]
            # ``from urllib import request``
            names += [f"{node.module}.{alias.name}" for alias in node.names]
        for name in names:
            if name.split(".")[0] in CRYPTO_MODULES:
                return True
            if any(name == d or name.startswith(d + ".") for d in CRYPTO_DOTTED_MODULES):
                return True
    return False


def test_cbom_is_cyclonedx_1_7() -> None:
    bom = _bom()
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.7"
    assert bom["serialNumber"].startswith("urn:uuid:")
    assert bom["metadata"]["component"]["bom-ref"] == "app:idraa"


def test_bom_refs_are_unique() -> None:
    bom = _bom()
    refs = [c["bom-ref"] for c in _components(bom)] + [bom["metadata"]["component"]["bom-ref"]]
    duplicates = sorted({r for r in refs if refs.count(r) > 1})
    assert duplicates == []


def test_every_reference_resolves() -> None:
    bom = _bom()
    known = {c["bom-ref"] for c in _components(bom)} | {bom["metadata"]["component"]["bom-ref"]}
    used: set[str] = set()
    for dependency in bom["dependencies"]:
        used.add(dependency["ref"])
        used.update(dependency.get("dependsOn", []))
        used.update(dependency.get("provides", []))
    for component in _components(bom):
        crypto = component.get("cryptoProperties", {})
        for key in ("relatedCryptoMaterialProperties", "protocolProperties"):
            props = crypto.get(key, {})
            used.update(r["ref"] for r in props.get("relatedCryptographicAssets", []))
            secured_by = props.get("securedBy", {})
            if "algorithmRef" in secured_by:
                used.add(secured_by["algorithmRef"])
    assert sorted(used - known) == []


def test_every_algorithm_has_a_provider_and_evidence() -> None:
    bom = _bom()
    provided: set[str] = set()
    for dependency in bom["dependencies"]:
        provided.update(dependency.get("provides", []))
    for component in _components(bom):
        if component["type"] != "cryptographic-asset":
            continue
        assert component.get("evidence", {}).get("occurrences"), component["bom-ref"]
        if component["cryptoProperties"]["assetType"] in ("algorithm", "protocol"):
            assert component["bom-ref"] in provided, component["bom-ref"]


def test_library_versions_match_uv_lock() -> None:
    lock = tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked = {package["name"]: package["version"] for package in lock["package"]}
    libraries = [c for c in _components(_bom()) if c["type"] == "library"]
    assert libraries
    checked = 0
    for library in libraries:
        if library["bom-ref"] in NOT_IN_UV_LOCK:
            continue
        name = library["name"].lower()
        assert name in locked, f"{name} is not a uv.lock package"
        assert library["version"] == locked[name], (
            f"{name}: CBOM says {library['version']}, uv.lock pins {locked[name]}. "
            "Re-check the CBOM entries this library provides, then update the version."
        )
        assert library["purl"] == f"pkg:pypi/{name}@{locked[name]}"
        checked += 1
    assert checked >= 6


def test_evidence_paths_exist() -> None:
    missing = sorted(p for p in _evidence_locations(_bom()) if not (REPO_ROOT / p).is_file())
    assert missing == []


def test_every_crypto_importing_source_file_is_in_the_cbom() -> None:
    cited = _evidence_locations(_bom())
    found = sorted(
        path.relative_to(REPO_ROOT).as_posix()
        for path in SCAN_ROOT.rglob("*.py")
        if _imports_crypto(path)
    )
    # The scan must be finding the known call sites, or it is not scanning.
    assert "src/idraa/middleware/csrf.py" in found
    assert "src/idraa/services/mfa_crypto.py" in found
    uncited = [p for p in found if p not in cited]
    assert uncited == [], (
        "These files import a cryptographic module but docs/security/cbom.cdx.json does not "
        f"cite them as evidence: {uncited}. Add the use to the CBOM."
    )


def test_quantum_vulnerable_assets_are_the_passkey_signature_algorithms() -> None:
    """Pins the summary table in the threat model to the CBOM."""
    vulnerable = sorted(
        c["bom-ref"]
        for c in _components(_bom())
        if c.get("cryptoProperties", {})
        .get("algorithmProperties", {})
        .get("nistQuantumSecurityLevel")
        == 0
    )
    assert vulnerable == ["alg:ecdsa-p256-sha256", "alg:ed25519", "alg:rsassa-pkcs1-sha256"]
