# ADR 0007 — A security version counter separate from the marketing version

**Status:** accepted · 2026-08-21

## Context

Update manifests are signed. Signature verification alone permits a rollback:
every version ever shipped carries a valid signature, including the one whose
vulnerability was just patched.

## Decision

Manifests carry an integer `security_version`, incremented only when a build
fixes something security-relevant. A device refuses any manifest whose counter
is below its own. Equality is permitted, so re-flashing the current build for
recovery still works. A refused downgrade raises `RollbackAttempt`, a distinct
exception type from a generic `UpdateRejected`.

## Rationale

Two integers and a comparison, and its absence is the most common serious defect
in embedded update chains. The separate exception type matters operationally:
a downgrade attempt is an attack signal and belongs in a different alert queue
from a corrupt download.

## Cost

The counter has to be maintained by a human deciding "is this security-relevant?"
and stored somewhere a downgrade cannot also rewrite. On a real device that means
a monotonic counter in fuses or in an anti-rollback partition — which is exactly
where ADR 0004 bites.
