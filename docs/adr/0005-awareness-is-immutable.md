# ADR 0005 — Awareness is immutable once anything is filed

**Status:** accepted · 2026-08-21

## Context

The 24-hour clock runs from the moment the organisation became aware. That
moment is an organisational fact — a ticket, a handover log, an email — not a
technical one, and it is frequently established after the deadline has passed.

## Decision

A case records who became aware and when. The timestamp may be corrected before
any filing exists, with a written reason of at least sixteen characters. Once
any stage is filed it is frozen, and `amend_awareness` raises.

## Rationale

Backdating awareness is the single most tempting move available during a late
disclosure, and it is undetectable in most tooling because the field is just a
column. Freezing it after the first filing is the narrowest rule that makes the
move visible: the deadlines printed in the filed documents were computed from
that timestamp, so changing it afterwards contradicts a document already sent to
a regulator.

## Cost

A genuine late discovery — "the SOC handover log shows we saw it six hours
earlier" — cannot be corrected after filing. The correct response is a
supplementary filing that states the corrected time, which leaves both records
in place. That is more work, and it is the right amount of work.
