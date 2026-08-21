# ADR 0009 — The sibling repository was renamed to `edge-ai-refusal-runtime`

**Status:** accepted · 2026-08-21 · concerns the reference in
[ADR 0002](0002-duplicate-rather-than-depend.md), which is not edited

## Context

ADR 0002 chose to duplicate `canonical.py` and `clock.py` rather than share them
with what it calls "the sibling governed-edge-ai project". That name no longer
resolves to the project ADR 0002 meant.

`governed-edge-ai` was already the name of a different repository by the same
author: a five-board Arduino rig, at `v3.0.0`, where log-before-act and human
override are enforced in circuitry. The sibling that shares this repository's
`canonical.py` is the software runtime, and it was published as
`edge-ai-refusal-runtime` to resolve the collision.

The consequence is worse than a stale name. A reader following ADR 0002's
reference lands on the rig, which duplicates nothing from here, and concludes
that ADR 0002 is describing a relationship that does not exist.

## Decision

Leave ADR 0002 exactly as written. Record the rename here.

The sibling ADR 0002 refers to is `edge-ai-refusal-runtime`. The decision it
records — duplicate rather than depend — is unchanged, and so is its reasoning:
every transitive dependency is a component to list in an SBOM, monitor, and
remediate for at least five years.

ADR 0002's closing line, "revisit if a third project appears", is not triggered
by this. There are three repositories, but only two duplicate `canonical.py`.
The rig shares no code with either.

## Alternatives rejected

- *Edit the name in ADR 0002.* One word, and it would make every other line in
  the file untrustworthy. The record says what was decided and what it was
  called at the time; a record that is quietly corrected is not a record.

## Cost

A reader of ADR 0002 has to reach this file to learn that the name moved, and
nothing in ADR 0002 tells them to. That is the standing cost of an immutable
log, paid here rather than avoided.
