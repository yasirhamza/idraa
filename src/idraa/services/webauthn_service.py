"""Thin wrapper over py_webauthn for the passkey ceremonies.

RP-ID / RP-name / origins come from Settings (config-driven, never hardcoded).
Challenges are returned base64url-encoded so callers can stash them in a
signed cookie; they are handed back to verify_* on completion.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PublicKey,
    MLDSA65PublicKey,
    MLDSA87PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import (
    base64url_to_bytes,
    bytes_to_base64url,
    decode_credential_public_key,
    decoded_public_key_to_cryptography,
    parse_attestation_object,
)
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.exceptions import InvalidRegistrationResponse
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from idraa.config import get_settings

# The algorithms accepted for a NEW passkey, most preferred first. This list is
# both the offer sent to the browser (pubKeyCredParams) and the server-side check
# on what comes back, so a client that ignores the offer is refused.
#
# ES256 (ECDSA P-256, COSE -7) is absent on purpose. Passkeys registered with it
# before this list existed keep working: verify_authentication takes the algorithm
# from the stored key and has no allow-list. Do not add one without a migration
# path for those credentials.
REGISTRATION_ALGORITHMS: tuple[COSEAlgorithmIdentifier, ...] = (
    COSEAlgorithmIdentifier.ML_DSA_65,
    COSEAlgorithmIdentifier.ML_DSA_87,
    COSEAlgorithmIdentifier.ML_DSA_44,
    COSEAlgorithmIdentifier.EDDSA,
    COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
)

# The key type each accepted algorithm identifier must come with.
_REGISTRATION_KEY_TYPES: dict[COSEAlgorithmIdentifier, type] = {
    COSEAlgorithmIdentifier.ML_DSA_65: MLDSA65PublicKey,
    COSEAlgorithmIdentifier.ML_DSA_87: MLDSA87PublicKey,
    COSEAlgorithmIdentifier.ML_DSA_44: MLDSA44PublicKey,
    COSEAlgorithmIdentifier.EDDSA: Ed25519PublicKey,
    COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256: RSAPublicKey,
}

_ALGORITHM_LABELS: dict[COSEAlgorithmIdentifier, str] = {
    COSEAlgorithmIdentifier.ML_DSA_65: "ML-DSA-65",
    COSEAlgorithmIdentifier.ML_DSA_87: "ML-DSA-87",
    COSEAlgorithmIdentifier.ML_DSA_44: "ML-DSA-44",
    COSEAlgorithmIdentifier.EDDSA: "Ed25519",
    COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256: "RSA (RS256)",
    COSEAlgorithmIdentifier.ECDSA_SHA_256: "ECDSA P-256 (ES256)",
}


class UnsupportedPasskeyAlgorithmError(Exception):
    """The new passkey uses an algorithm outside REGISTRATION_ALGORITHMS."""


@dataclass(frozen=True)
class RegisteredCredential:
    credential_id: bytes
    public_key: bytes
    sign_count: int
    aaguid: str
    transports: str | None


def passkey_algorithm(public_key: bytes) -> COSEAlgorithmIdentifier | None:
    """The algorithm named in a stored COSE public key; None if it cannot be read."""
    try:
        return COSEAlgorithmIdentifier(decode_credential_public_key(public_key).alg)
    except Exception:  # display helper: an unreadable row must not break the page
        return None


def passkey_algorithm_label(algorithm: COSEAlgorithmIdentifier | None) -> str:
    if algorithm is None:
        return "Unknown"
    return _ALGORITHM_LABELS.get(algorithm, algorithm.name)


def registration_options(
    user_id: uuid.UUID,
    user_email: str,
    user_display_name: str,
    existing_credential_ids: list[bytes],
) -> tuple[str, str]:
    s = get_settings()
    options = generate_registration_options(
        rp_id=s.webauthn_rp_id,
        rp_name=s.webauthn_rp_name,
        user_id=user_id.bytes,
        user_name=user_email,
        user_display_name=user_display_name,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=cid) for cid in existing_credential_ids
        ],
        supported_pub_key_algs=list(REGISTRATION_ALGORITHMS),
    )
    return options_to_json(options), bytes_to_base64url(options.challenge)


def _names_unaccepted_algorithm(credential: dict[str, Any]) -> bool:
    """True when a refused registration carries a readable key outside the accepted list."""
    try:
        attestation = parse_attestation_object(
            base64url_to_bytes(credential["response"]["attestationObject"])
        )
        data = attestation.auth_data.attested_credential_data
        algorithm = passkey_algorithm(data.credential_public_key) if data else None
    except Exception:  # malformed input: the original verification error stands
        return False
    return algorithm is not None and algorithm not in REGISTRATION_ALGORITHMS


def _require_key_matches_algorithm(public_key: bytes) -> None:
    """Refuse a key that does not load, or is not of the type its ``alg`` names.

    The library compares only the ``alg`` label with the accepted list. Without this
    check a mislabelled key would be stored, shown under the wrong algorithm and
    counted as an enrolled factor, yet never verify a login.
    """
    try:
        decoded = decode_credential_public_key(public_key)
        key = decoded_public_key_to_cryptography(decoded)
        expected = _REGISTRATION_KEY_TYPES[COSEAlgorithmIdentifier(decoded.alg)]
    except Exception as exc:
        raise InvalidRegistrationResponse("Credential public key could not be loaded") from exc
    if not isinstance(key, expected):
        raise InvalidRegistrationResponse("Credential public key does not match its algorithm")


def registration_error_message(exc: Exception) -> str:
    """The 400 body text for a refused registration (shown by static/js/webauthn.js)."""
    if isinstance(exc, UnsupportedPasskeyAlgorithmError):
        return (
            "This device or password manager created a passkey with an algorithm that is "
            "not accepted here, so it was not added. If the device saved the passkey it just "
            "created, delete that one there: it will not work. You can still sign in with "
            "your password and an authenticator app."
        )
    return f"verification failed: {type(exc).__name__}"


def verify_registration(
    credential: dict[str, Any] | str, challenge_b64url: str
) -> RegisteredCredential:
    s = get_settings()
    raw = credential if isinstance(credential, str) else json.dumps(credential)
    parsed = json.loads(credential) if isinstance(credential, str) else credential
    try:
        v = verify_registration_response(
            credential=raw,
            expected_challenge=base64url_to_bytes(challenge_b64url),
            expected_rp_id=s.webauthn_rp_id,
            expected_origin=s.webauthn_origin_list,
            require_user_verification=True,
            supported_pub_key_algs=list(REGISTRATION_ALGORITHMS),
        )
    except InvalidRegistrationResponse as exc:
        if _names_unaccepted_algorithm(parsed):
            raise UnsupportedPasskeyAlgorithmError from exc
        raise
    _require_key_matches_algorithm(v.credential_public_key)
    transports = None
    t = parsed.get("response", {}).get("transports")
    if isinstance(t, list) and t:
        transports = ",".join(str(x) for x in t)
    return RegisteredCredential(
        credential_id=v.credential_id,
        public_key=v.credential_public_key,
        sign_count=v.sign_count,
        aaguid=v.aaguid,
        transports=transports,
    )


def authentication_options(
    allow_credential_ids: list[bytes] | None = None,
) -> tuple[str, str]:
    """Login (usernameless, default) or step-up (scoped) assertion options.

    An empty allow-list means discoverable/usernameless (the login flow).
    Step-up passes the CURRENT user's credential ids so the browser only
    offers that user's passkeys.
    """
    s = get_settings()
    options = generate_authentication_options(
        rp_id=s.webauthn_rp_id,
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=cid) for cid in (allow_credential_ids or [])
        ],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return options_to_json(options), bytes_to_base64url(options.challenge)


def verify_authentication(
    credential: dict[str, Any] | str,
    challenge_b64url: str,
    public_key: bytes,
    current_sign_count: int,
) -> int:
    s = get_settings()
    raw = credential if isinstance(credential, str) else json.dumps(credential)
    v = verify_authentication_response(
        credential=raw,
        expected_challenge=base64url_to_bytes(challenge_b64url),
        expected_rp_id=s.webauthn_rp_id,
        expected_origin=s.webauthn_origin_list,
        credential_public_key=public_key,
        credential_current_sign_count=current_sign_count,
        require_user_verification=True,
    )
    return v.new_sign_count


def sign_count_ok(stored: int, new: int) -> bool:
    """Reject a non-increasing counter (cloned authenticator). The 0/0 case is
    an authenticator that never increments — allowed."""
    if stored == 0 and new == 0:
        return True
    return new > stored


def parse_raw_id(credential: dict[str, Any] | str) -> bytes:
    """Decode ``rawId``; raises ``ValueError`` when it is not a string or cannot be decoded.

    The decoder ignores ASCII characters outside the alphabet, so such a value is
    looked up and refused as an unknown credential.
    """
    parsed = json.loads(credential) if isinstance(credential, str) else credential
    raw_id = parsed["rawId"]
    if not isinstance(raw_id, str):
        raise ValueError("rawId must be a string")
    return base64url_to_bytes(raw_id)
