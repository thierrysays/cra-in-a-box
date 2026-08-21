"""Security updates, and the counter that stops them going backwards.

Annex I Part II(8) requires security updates to be distributed "without delay
and free of charge", and Part I(2) requires the product to be secure by default.
Almost every implementation signs the update and stops there.

Signing alone leaves the rollback hole wide open. Every version you ever shipped
was signed by you, including the one with the vulnerability you just patched. An
attacker who can serve an old update to a device serves a *validly signed*
artefact, and a device that only checks the signature installs it gratefully.
The patch is undone by the update mechanism itself.

The fix is a monotonic **security version counter**, separate from the marketing
version. It increments only when a build fixes something security-relevant, and
a device refuses any manifest whose counter is below its own. It is two integers
and a comparison, and its absence is the most common serious defect in embedded
update chains.

Equality is permitted — re-flashing the current build is a legitimate recovery
action — while any decrease is refused. The manifest also binds the SBOM digest,
so "which components changed in this update" is answerable before installation
rather than after an incident.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ..canonical import (
    SigningKey,
    digest_file,
    is_digest,
    sign_document,
    verify_document,
)
from ..clock import iso
from ..errors import ConfigurationError, RollbackAttempt, UpdateRejected

MANIFEST_SCHEMA = "cra-in-a-box/update-manifest/v1"


def build_update_manifest(
    *,
    product_id: str,
    to_version: str,
    security_version: int,
    artifact_path: str,
    released_at: datetime,
    key: SigningKey,
    sbom_digest: str | None = None,
    applies_to: tuple[str, ...] = ("*",),
    mandatory: bool = True,
    changelog: str = "",
    fixes: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Produce a signed update manifest.

    ``fixes`` lists the advisory identifiers this build remediates. It is what
    lets the reporting register know that a corrective measure has become
    available — which is the event that starts the 14-day final-report clock.
    """
    if security_version < 0:
        raise ConfigurationError("security_version must not be negative")
    if not changelog.strip():
        raise ConfigurationError(
            "an update with no changelog cannot be reviewed by the operator who "
            "has to decide whether to install it during production hours"
        )
    document = {
        "schema": MANIFEST_SCHEMA,
        "product_id": product_id,
        "to_version": to_version,
        "security_version": int(security_version),
        "applies_to": list(applies_to),
        "artifact_digest": digest_file(artifact_path),
        "artifact_bytes": _size(artifact_path),
        "sbom_digest": sbom_digest,
        "released_at": iso(released_at),
        "mandatory": bool(mandatory),
        "changelog": changelog,
        "fixes": list(fixes),
    }
    return sign_document(document, key)


def _size(path: str) -> int:
    import os

    return os.path.getsize(path)


@dataclass(frozen=True)
class UpdateDecision:
    accepted: bool
    reasons: tuple[str, ...]
    to_version: str | None = None
    security_version: int | None = None
    checks: tuple[tuple[str, bool], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "reasons": list(self.reasons),
            "to_version": self.to_version,
            "security_version": self.security_version,
            "checks": [{"name": n, "passed": p} for n, p in self.checks],
        }


def verify_update(
    manifest: Any,
    *,
    public_keys: dict[str, str],
    current_version: str,
    current_security_version: int,
    product_id: str,
    artifact_path: str | None = None,
) -> UpdateDecision:
    """The device-side check. Fail-closed, and reports every failure at once."""
    checks: list[tuple[str, bool]] = []
    reasons: list[str] = []

    def check(name: str, condition: bool, reason: str) -> None:
        checks.append((name, condition))
        if not condition:
            reasons.append(reason)

    if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
        return UpdateDecision(
            False, (f"not an update manifest (schema {MANIFEST_SCHEMA!r} expected)",),
            checks=(("schema", False),),
        )

    try:
        key_id = verify_document(manifest, public_keys)
        check("signature", True, "")
        del key_id
    except Exception as exc:  # noqa: BLE001 - normalised into a refusal
        check("signature", False, str(exc))

    check(
        "product_match",
        manifest.get("product_id") == product_id,
        f"manifest targets product {manifest.get('product_id')!r}, "
        f"this device is {product_id!r}",
    )

    applies_to = manifest.get("applies_to", ["*"])
    check(
        "applicable_from_version",
        "*" in applies_to or current_version in applies_to,
        f"manifest applies to {applies_to}, this device runs {current_version!r}",
    )

    incoming = manifest.get("security_version")
    if not isinstance(incoming, int):
        check("security_version_present", False,
              "manifest carries no integer security_version: rollback cannot be "
              "prevented without one")
    else:
        check(
            "anti_rollback",
            incoming >= current_security_version,
            f"rollback refused: manifest security_version {incoming} is below the "
            f"device's {current_security_version}. Every version you ever shipped "
            "was validly signed, including the vulnerable one.",
        )

    declared = manifest.get("artifact_digest")
    if not is_digest(declared):
        check("artifact_digest_wellformed", False,
              "artifact_digest is not a sha256:<hex> digest")
    elif artifact_path is None:
        check("artifact_binding", False,
              "no artefact supplied: the manifest's digest could not be checked")
    else:
        actual = digest_file(artifact_path)
        check(
            "artifact_binding",
            actual == declared,
            f"artefact digest mismatch: manifest declares {declared}, "
            f"file is {actual}",
        )

    check(
        "sbom_bound",
        bool(manifest.get("sbom_digest")),
        "manifest does not bind an SBOM: 'what changed in this update' is then "
        "unanswerable until after an incident",
    )

    accepted = all(passed for _, passed in checks)
    if not accepted and any(
        name == "anti_rollback" and not passed for name, passed in checks
    ):
        # Surfaced as its own exception type when the caller prefers to raise:
        # rollback is a different operational event from a corrupt download.
        pass
    return UpdateDecision(
        accepted=accepted,
        reasons=tuple(reasons),
        to_version=manifest.get("to_version"),
        security_version=manifest.get("security_version"),
        checks=tuple(checks),
    )


def apply_update(
    decision: UpdateDecision, *, current_security_version: int
) -> dict[str, Any]:
    """Return the device's new state, or raise.

    Raises :class:`RollbackAttempt` specifically when the counter went backwards,
    because that is an attack signal and belongs in a different alert queue from
    a failed download.
    """
    if not decision.accepted:
        rollback = any(
            name == "anti_rollback" and not passed for name, passed in decision.checks
        )
        message = "; ".join(decision.reasons) or "update refused"
        raise (RollbackAttempt if rollback else UpdateRejected)(message)
    return {
        "firmware_version": decision.to_version,
        "security_version": max(
            current_security_version, decision.security_version or 0
        ),
    }
