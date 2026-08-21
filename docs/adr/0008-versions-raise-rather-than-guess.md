# ADR 0008 — Version comparison raises rather than guesses

**Status:** accepted · 2026-08-21

## Context

Embedded dependency versions do not follow one scheme. `1.2.final`, `2.0-r3`,
`3.0.11+deb12u2` and `v1.0` all appear in the same fleet.

## Decision

`compare_versions` implements the common cases and raises `VersionUnorderable`
on anything it cannot order. The scanner catches that, marks the finding
`needs_manual_review`, and **counts it as actionable**.

## Rationale

A silent wrong answer here is a missed vulnerability. The failure mode of
guessing is that an affected component is quietly excluded from the result, and
nothing in the output shows that a decision was made at all. Counting the
unresolvable as actionable errs toward work rather than toward exposure.

## Cost

Noise, on fleets with unusual version schemes. Preferable to the alternative,
and the noise is labelled with the exact comparison that failed.
