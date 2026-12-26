"""A software WebAuthn authenticator for tests.

Builds real registration and assertion payloads (the JSON that
``static/js/webauthn.js`` posts), signed with real keys, so the ceremonies can be
tested without a browser and without monkeypatching verification. It is a test
double of the client side only: it always reports user presence and verification.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa
from cryptography.hazmat.primitives.hashes import SHA256
from webauthn.helpers import bytes_to_base64url as b64u
from webauthn.helpers.encode_cbor import encode_cbor

ES256, EDDSA, ML_DSA_44, ML_DSA_65, ML_DSA_87, RS256 = -7, -8, -48, -49, -50, -257

_UP, _UV, _AT = 0x01, 0x04, 0x40


def _new_private_key(alg: int) -> Any:
    if alg == ML_DSA_44:
        return mldsa.MLDSA44PrivateKey.generate()
    if alg == ML_DSA_65:
        return mldsa.MLDSA65PrivateKey.generate()
    if alg == ML_DSA_87:
        return mldsa.MLDSA87PrivateKey.generate()
    if alg == EDDSA:
        return ed25519.Ed25519PrivateKey.generate()
    if alg == ES256:
        return ec.generate_private_key(ec.SECP256R1())
    if alg == RS256:
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    raise ValueError(f"no key type for COSE alg {alg}")


def _cose_key(private_key: Any, alg: int) -> dict[int, Any]:
    public = private_key.public_key()
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        n = public.public_numbers()
        return {1: 2, 3: alg, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")}
    if isinstance(private_key, rsa.RSAPrivateKey):
        n = public.public_numbers()
        return {1: 3, 3: alg, -1: n.n.to_bytes(256, "big"), -2: n.e.to_bytes(3, "big")}
    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        return {1: 1, 3: alg, -1: 6, -2: public.public_bytes_raw()}
    return {1: 7, 3: alg, -1: public.public_bytes_raw()}


class SoftwareAuthenticator:
    """One credential. ``claimed_alg`` puts a different COSE label on the key."""

    def __init__(
        self,
        alg: int,
        *,
        claimed_alg: int | None = None,
        rp_id: str = "localhost",
        origin: str = "http://localhost:8000",
    ) -> None:
        self.alg = alg
        self.rp_id = rp_id
        self.origin = origin
        self.credential_id = os.urandom(32)
        self.sign_count = 0
        self._key = _new_private_key(alg)
        self._cose_alg = alg if claimed_alg is None else claimed_alg
        self.public_key = encode_cbor(_cose_key(self._key, self._cose_alg))

    def _sign(self, data: bytes) -> bytes:
        if self.alg == ES256:
            return bytes(self._key.sign(data, ec.ECDSA(SHA256())))
        if self.alg == RS256:
            return bytes(self._key.sign(data, padding.PKCS1v15(), SHA256()))
        return bytes(self._key.sign(data))

    def _client_data(self, ceremony: str, challenge: str) -> bytes:
        return json.dumps(
            {"type": ceremony, "challenge": challenge, "origin": self.origin, "crossOrigin": False}
        ).encode()

    def _auth_data(self, flags: int) -> bytes:
        rp_id_hash = hashlib.sha256(self.rp_id.encode()).digest()
        return rp_id_hash + struct.pack(">BI", flags, self.sign_count)

    def register(self, options: dict[str, Any], *, self_attest: bool = False) -> dict[str, Any]:
        """Answer creation options. Does not look at pubKeyCredParams, on purpose."""
        client_data = self._client_data("webauthn.create", options["challenge"])
        auth_data = (
            self._auth_data(_UP | _UV | _AT)
            + bytes(16)  # AAGUID: none
            + struct.pack(">H", len(self.credential_id))
            + self.credential_id
            + self.public_key
        )
        attestation: dict[str, Any] = {"fmt": "none", "attStmt": {}, "authData": auth_data}
        if self_attest:
            signature = self._sign(auth_data + hashlib.sha256(client_data).digest())
            attestation["fmt"] = "packed"
            attestation["attStmt"] = {"alg": self._cose_alg, "sig": signature}
        return {
            "id": b64u(self.credential_id),
            "rawId": b64u(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64u(client_data),
                "attestationObject": b64u(encode_cbor(attestation)),
                "transports": ["internal"],
            },
        }

    def authenticate(self, options: dict[str, Any], *, tamper: bool = False) -> dict[str, Any]:
        """Answer request options; ``tamper`` flips one bit of the signature."""
        self.sign_count += 1
        client_data = self._client_data("webauthn.get", options["challenge"])
        auth_data = self._auth_data(_UP | _UV)
        signature = bytearray(self._sign(auth_data + hashlib.sha256(client_data).digest()))
        if tamper:
            signature[len(signature) // 2] ^= 0x01
        return {
            "id": b64u(self.credential_id),
            "rawId": b64u(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64u(client_data),
                "authenticatorData": b64u(auth_data),
                "signature": b64u(bytes(signature)),
                "userHandle": None,
            },
        }
