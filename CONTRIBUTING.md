# Contributing

The bar for a change here is unusual, so it is worth stating up front.

## Every claim needs a test that fails without it

`docs/CONTROL_MAP.md` maps each obligation to an implementation and to the test
that proves it. A change that adds behaviour adds a row; a change that removes a
test removes the row above it. That is the whole discipline of the repository.

Prefer **negative** tests. A scanner that finds a real vulnerability proves very
little — the interesting assertion is that it refuses to dismiss one, or that it
counts an unorderable version as actionable rather than dropping it.

## Assert on outcomes, not on calls

Three real defects were found during the first day of construction, and all
three were invisible to code review: component identity that included the
version, `2.0` comparing unequal to `2.0.0`, and a leap-day crash in the
five-year support check. Each was caught by a test that asserted on a *result*
— a diff, an ordering, a validated product — rather than on the fact that a
function had been called.

## Dependencies

The runtime dependency list is `cryptography`, and it is meant to stay that way.
In a repository about supply-chain obligations, each dependency is a component
you must list in an SBOM, monitor, and remediate for at least five years. See
[ADR 0002](docs/adr/0002-duplicate-rather-than-depend.md), which chooses 150
lines of duplication over one such obligation.

A pull request that adds a dependency needs to say what it buys and why the
five-year tail is worth it.

## Decisions get recorded

A change that a competent engineer could reasonably have made differently gets
an ADR in `docs/adr/`, with its **cost** stated. ADRs are immutable; a reversal
is a new ADR that supersedes the old one.

## Regulatory claims

Anything asserting what a provision requires must cite the article or annex, and
the citation must be checkable. Where a date has moved — several have, in 2026 —
say which, when, and what it moved to. Vague regulatory prose is the failure mode
this project exists to argue against.

## Before opening a pull request

```
make test        # 110 tests
make demo        # the chain must still refuse what it is supposed to refuse
```

CI runs both, plus a check that the *unpatched* build still produces a
reportable finding. A demonstration that stops demonstrating is a failed build,
not a changed demo.
