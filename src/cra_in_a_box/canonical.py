"""Canonical serialisation, digests, and Ed25519 signing.

Deliberately duplicated from the sibling project rather than shared through a
package dependency. The reasoning is in ADR 0002: under the CRA, every
transitive dependency is a component you must list in an SBOM, monitor for
vulnerabilities, and remediate for the whole support period. Trading 150 lines
of duplication for one fewer supply-chain obligation is the correct trade in a
repository whose entire subject is supply-chain obligation.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .errors import ConfigurationError, SignatureInvalid

DIGEST_ALGORITHM = "sha256"


def canonical_bytes(payload: Any) -> bytes:
    """UTF-8, sorted keys, no insignificant whitespace, no non-finite floats."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def digest(payload: Any) -> str:
    return digest_bytes(canonical_bytes(payload))


def digest_bytes(raw: bytes) -> str:
    return f"{DIGEST_ALGORITHM}:{hashlib.sha256(raw).hexdigest()}"


def digest_file(path: str, chunk_size: int = 1 << 20) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            hasher.update(chunk)
    return f"{DIGEST_ALGORITHM}:{hasher.hexdigest()}"


def bare_hex(value: str) -> str:
    """Strip the ``sha256:`` namespace — CycloneDX stores the hex alone."""
    return value.split(":", 1)[1] if ":" in value else value


def is_digest(value: object) -> bool:
    if not isinstance(value, str):
        return False
    prefix, _, hexpart = value.partition(":")
    if prefix != DIGEST_ALGORITHM or len(hexpart) != 64:
        return False
    return all(c in "0123456789abcdef" for c in hexpart)


def b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64decode(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ConfigurationError(f"invalid base64 value: {exc}") from exc


# ------------------------------------------------------------------- signing

@dataclass(frozen=True)
class SigningKey:
    key_id: str
    private_key: Ed25519PrivateKey

    @classmethod
    def generate(cls, key_id: str) -> "SigningKey":
        return cls(key_id=key_id, private_key=Ed25519PrivateKey.generate())

    @property
    def public_key_b64(self) -> str:
        return b64encode(self.private_key.public_key().public_bytes_raw())

    def to_document(self) -> dict[str, Any]:
        return {
            "schema": "cra-in-a-box/signing-key/v1",
            "key_id": self.key_id,
            "alg": "ed25519",
            "private_key": b64encode(self.private_key.private_bytes_raw()),
        }

    @classmethod
    def from_document(cls, document: dict[str, Any]) -> "SigningKey":
        if document.get("alg") != "ed25519":
            raise ConfigurationError("unsupported key algorithm")
        raw = b64decode(document["private_key"])
        if len(raw) != 32:
            raise ConfigurationError("ed25519 private key must be 32 raw bytes")
        return cls(document["key_id"], Ed25519PrivateKey.from_private_bytes(raw))


def sign_document(document: dict[str, Any], key: SigningKey) -> dict[str, Any]:
    """Attach a detached signature over the document's canonical bytes.

    The signature covers the document *without* its ``signature`` field, so a
    signed document can be re-verified after being read back, re-serialised, and
    passed through a system that reorders keys.
    """
    payload = {k: v for k, v in document.items() if k != "signature"}
    signature = key.private_key.sign(canonical_bytes(payload))
    return {
        **payload,
        "signature": {
            "alg": "ed25519",
            "key_id": key.key_id,
            "value": b64encode(signature),
            "covers_digest": digest(payload),
        },
    }


def verify_document(document: Any, public_keys: dict[str, str]) -> str:
    """Verify a signed document against a map of ``key_id -> base64 public key``.

    Returns the verifying key id. Raises :class:`SignatureInvalid` otherwise —
    including when the document is simply unsigned, because "no signature" and
    "bad signature" must not be distinguishable to a careless caller.
    """
    if not isinstance(document, dict):
        raise SignatureInvalid("document is not an object")
    signature = document.get("signature")
    if not isinstance(signature, dict):
        raise SignatureInvalid("document carries no signature")
    for field in ("alg", "key_id", "value"):
        if field not in signature:
            raise SignatureInvalid(f"signature missing {field!r}")
    if signature["alg"] != "ed25519":
        raise SignatureInvalid(f"unsupported algorithm {signature['alg']!r}")

    key_id = signature["key_id"]
    encoded = public_keys.get(key_id)
    if encoded is None:
        raise SignatureInvalid(f"unknown signing key {key_id!r}")
    raw = b64decode(encoded)
    if len(raw) != 32:
        raise SignatureInvalid(f"public key {key_id!r} is not a 32-byte ed25519 key")

    payload = {k: v for k, v in document.items() if k != "signature"}
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(
            b64decode(signature["value"]), canonical_bytes(payload)
        )
    except InvalidSignature as exc:
        raise SignatureInvalid(
            f"signature from {key_id!r} does not verify against the document"
        ) from exc
    return str(key_id)
