# ADR 0002 — Duplicate 150 lines rather than take a dependency

**Status:** accepted · 2026-08-21

## Context

`canonical.py` and `clock.py` are near-copies of the equivalent modules in the
sibling governed-edge-ai project. The obvious move is to extract a shared
package.

## Decision

Duplicate them.

## Rationale

Under the CRA, every transitive dependency is a component that must appear in an
SBOM, be monitored against advisories, and be remediated for the whole support
period — at least five years. A shared internal package is not free: it is a
supply-chain obligation with a five-year tail, plus a version-skew failure mode
where a fix lands in one consumer and not the other.

In a repository whose entire subject is the cost of dependencies, taking one to
save 150 lines would be an argument against the thesis. The whole runtime
dependency list is `cryptography`, and that is deliberate.

## Cost

Real. A bug fixed in one copy is not fixed in the other, and nothing enforces
their agreement. Accepted at this size; revisit if a third project appears.
