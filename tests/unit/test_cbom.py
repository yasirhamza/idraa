"""Drift guard for the cryptography bill of materials (docs/security/cbom.cdx.json).

The CBOM is a hand-maintained CycloneDX document. These tests keep it true:

* it parses and declares the CycloneDX version it was validated against;
* its internal references resolve;
* every library version it names is the version pinned in ``uv.lock``;
* every file it cites as evidence exists;
* every file under ``src/idraa`` that imports a cryptographic module, or names
  one of a few cryptographic standard-library functions, is cited.

What the last check catches: a NEW FILE that starts using cryptography. Add the
use to the CBOM (see docs/security/threat-model.md, "Cryptography inventory")
and the test goes green again. What it does not catch: a new cryptographic call
inside a file the CBOM already cites, cryptography reached through a library
that is not on the list below, and a dynamic import. Those rest on review.

Schema validation uses cyclonedx-python-lib when the development environment
has it (it is there today as a dependency of another tool, not declared by this
project); without it that one test is skipped and the manual validation step in
the threat model applies.
"""

from __future__ import annotations

import ast
import json
import tomllib
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CBOM_PATH = REPO_ROOT / "docs" / "security" / "cbom.cdx.json"
SCAN_ROOT = REPO_ROOT / "src" / "idraa"

# The scan rule, in full: a Python file under src/idraa is a cryptographic call
# site if it imports (``import x`` or ``from x import ...``) a module whose
# top-level name is in CRYPTO_MODULES, or a dotted module in
# CRYPTO_DOTTED_MODULES, or if it mentions one of CRYPTO_NAMES as a bare name or
# an attribute (``os.urandom``, ``uuid.uuid5``). Nothing cleverer than that.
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
        # database drivers imported directly (today the driver is chosen by the DSN)
        "asyncpg",
        "psycopg",
        "psycopg2",
    }
)
# ``urllib`` is matched by its submodule so that ``urllib.parse`` (URL string
# handling, no network) does not count.
# The other two are library features with cryptography inside that the
# application does not use today.
CRYPTO_DOTTED_MODULES = frozenset(
    {"urllib.request", "reportlab.lib.pdfencrypt", "starlette.middleware.sessions"}
)
# Standard-library functions that are cryptographic but live in modules too
# general to list above (``os``, ``random``, ``uuid``).
CRYPTO_NAMES = frozenset({"urandom", "SystemRandom", "uuid5", "uuid3"})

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
        if isinstance(node, ast.Attribute) and node.attr in CRYPTO_NAMES:
            return True
        if isinstance(node, ast.Name) and node.id in CRYPTO_NAMES:
            return True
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


def test_cbom_validates_against_the_cyclonedx_schema() -> None:
    pytest.importorskip("cyclonedx", reason="cyclonedx-python-lib is not installed")
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    error = JsonStrictValidator(SchemaVersion.V1_7).validate_str(
        CBOM_PATH.read_text(encoding="utf-8")
    )
    assert error is None, str(error)[:2000]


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
    assert checked >= 8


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
    assert "src/idraa/services/wizard_finalize.py" in found  # found by name (uuid5)
    uncited = [p for p in found if p not in cited]
    assert uncited == [], (
        "These files import a cryptographic module but docs/security/cbom.cdx.json does not "
        f"cite them as evidence: {uncited}. Add the use to the CBOM."
    )


def test_passkey_algorithms_match_the_registration_list() -> None:
    from idraa.services.webauthn_service import REGISTRATION_ALGORITHMS

    position = ["first", "second", "third", "fourth", "fifth"]
    contexts: dict[str, str] = {
        c["bom-ref"]: c["evidence"]["occurrences"][0]["additionalContext"]
        for c in _components(_bom())
        if c.get("cryptoProperties", {}).get("algorithmProperties", {}).get("primitive")
        == "signature"
    }
    for index, algorithm in enumerate(REGISTRATION_ALGORITHMS):
        matches = [t for t in contexts.values() if t.startswith(f"COSE alg {int(algorithm)}")]
        assert len(matches) == 1, algorithm
        assert f"{position[index]} entry of pubKeyCredParams" in matches[0]
    assert len(contexts) == len(REGISTRATION_ALGORITHMS) + 1
    assert "refused at registration" in contexts["alg:ecdsa-p256-sha256"]


def test_level_zero_assets_match_the_threat_model_summary() -> None:
    """Pins the summary in the threat model (section 11a) to the CBOM.

    Level 0 public-key algorithms are the quantum-vulnerable ones. The two
    level 0 digests are classically weak; the application's own code puts them
    to non-security use, and each entry must say so (MD5 also names the one
    conditional security use that the database server controls).
    """
    public_key: list[str] = []
    digests: list[str] = []
    for component in _components(_bom()):
        algorithm = component.get("cryptoProperties", {}).get("algorithmProperties", {})
        if algorithm.get("nistQuantumSecurityLevel") != 0:
            continue
        if algorithm["primitive"] in ("signature", "pke", "kem", "key-agree"):
            public_key.append(component["bom-ref"])
        else:
            digests.append(component["bom-ref"])
            assert algorithm["primitive"] == "hash", component["bom-ref"]
            usage = {p["name"]: p["value"] for p in component["properties"]}["idraa:cbom:usage"]
            assert usage.startswith("non-security"), component["bom-ref"]
            if component["bom-ref"] == "alg:md5":
                assert "only if a PostgreSQL server requests" in usage
    assert sorted(public_key) == [
        "alg:ecdsa-p256-sha256",
        "alg:ed25519",
        "alg:rsassa-pkcs1-sha256",
    ]
    assert sorted(digests) == ["alg:md5", "alg:sha1"]
