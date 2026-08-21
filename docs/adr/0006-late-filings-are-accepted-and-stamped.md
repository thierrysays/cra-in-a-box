# ADR 0006 — Late filings are accepted and stamped, never refused or absorbed

**Status:** accepted · 2026-08-21

## Context

Two obvious behaviours on a filing past its deadline: refuse it, or record it
like any other.

## Decision

Accept it, stamp it `late`, and record the overrun in minutes. `status()` counts
it as a breach and the dashboard surfaces it.

## Rationale

Refusing helps nobody: the obligation to file does not lapse because it was
missed, and a tool that blocks a late filing pushes the work into email where
nothing is recorded at all.

Recording it silently is worse in the other direction. A register that absorbs
late filings produces a compliance report saying everything was fine, which is
the specific artefact that turns an operational failure into a governance
failure.

## Cost

The register will contain uncomfortable rows. That is the intended output.
