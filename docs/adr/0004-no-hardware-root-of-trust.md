# ADR 0004 — No hardware root of trust (accepted gap)

**Status:** accepted · 2026-08-21

## Context

Release signing keys are Ed25519 private keys stored as base64 in a JSON file.
The integrity of every update manifest rests on that file.

## Decision

Ship it, and say so in the README and the control map.

Encrypting the key file with a passphrase kept beside it would change the threat
model not at all while creating the appearance that it had.

## What would close the gap

An HSM or a signing service for the release side; a secure element holding the
verification root on the device side. The signing interface is one dataclass and
two functions, kept narrow for exactly this substitution.

## Consequence

Read "signed" in this repository as "signed by whoever held the file". Under the
CRA that is materially weaker than it sounds, and for a Class II product it is
not a defensible production posture.
