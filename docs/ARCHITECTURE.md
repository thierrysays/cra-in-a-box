# Architecture

## The claim

Cyber Resilience Act compliance is usually described as a set of documents. This
repository treats it as a **pipeline with a clock at the end of it**: components
in, a defensible list of legal deadlines out, with every dismissal along the way
attributed to a named person.

The organising date is **11 September 2026**, when the Article 14 reporting
obligations begin to apply. Everything here exists to answer one question on
that date: *of everything our scanner found, which items carry a legal deadline,
and who decided about the rest?*

## The chain

```mermaid
flowchart LR
    C[Components] --> S[SBOM<br/>CycloneDX 1.6]
    S --> SC{Scan<br/>× advisories}
    SC --> RAW[raw matches]
    RAW --> VX[VEX<br/>justified dismissals]
    VX --> ACT[actionable]
    ACT --> REP[reportable]
    REP --> A14[Article 14 case<br/>24h · 72h · 14d]
    A14 --> UP[Signed update<br/>anti-rollback]
    UP --> TD[Annex VII pack<br/>gaps first]
    S -.digest.-> UP
```

Three reductions, and they are not the same reduction:

| Stage | Question | Who may shrink it |
|---|---|---|
| **raw** | Does an advisory range cover a component version? | Nobody — it is arithmetic |
| **actionable** | Does it apply to *our* build? | A named author, with a justification from a closed list |
| **reportable** | Does it start a legal clock? | Only a `not_affected` or `fixed` statement |

**The middle column is the product.** Going from many raw matches to a few
reportable ones is easy; doing it so that each removal has an owner and a reason
is the work.

## Why the reductions are separated

A single "triage" step that collapses all three lets a dismissal quietly delete
a deadline. Here it cannot: VEX reduces `actionable`, and `reportable` moves
only when a statement says `not_affected` or `fixed`. The test
`test_vex_reduces_the_work_queue_without_touching_the_deadline` pins exactly
that, and it is the most important test in the repository.

The practical failure it prevents: at hour six of an incident, under pressure,
someone marks a finding `under_investigation` and the 24-hour clock appears to
stop. It does not stop, and the tool will not pretend it did.

## The clock

Article 14 is a state machine with three cumulative, single-use stages.

| Stage | Due | From |
|---|---|---|
| `early_warning` | **24 h** | awareness |
| `notification` | **72 h** | awareness |
| `final_report` | **14 days** (vulnerability) | corrective measure available |
| `final_report` | **one calendar month** (incident) | the 72-hour notification being filed |

Recipients: ENISA and the coordinating CSIRT.

Three properties make it defensible rather than merely convenient:

**Awareness is immutable once anything is filed.** Backdating is the most
tempting move during a late disclosure, and the deadlines in the already-filed
documents were computed from it. `amend_awareness` works only before the first
filing, and requires a written reason. → ADR 0005

**Awareness must be attributed.** `""`, `"unknown"` and `"n/a"` are refused. The
24-hour clock starts at an organisational fact, and an unattributed one cannot
be defended.

**A month is a month.** Article 14(4)(c) says "one month", and
Regulation (EEC, Euratom) No 1182/71 Article 3(2)(c) defines that as running to
the corresponding day of the following month. Thirty days is not the same
figure: a notification filed on 31 January is due on 28 or 29 February, not on
2 March. `add_months` clamps to the last day of the target month, the same
conservative direction as `add_years`.

**Late filings are accepted and stamped.** `late_by_minutes` is recorded, never
zeroed. A tool that refuses a late filing produces no filing at all, which is
worse in every direction; one that quietly accepts it destroys the only record
that the breach happened. → ADR 0006

## Identity, and why `purl.py` exists

`Component.key` strips the version from the PURL. Without that, every upgrade
reads as one component removed and another added, and the SBOM diff — the
artefact you open at hour two of an incident — becomes unreadable.

That is a whole module for one function because the property is load-bearing and
easy to lose in a refactor.

Version ordering is its own trap: `2.0` equals `2.0.0`, trailing numeric zeros
are skipped, and pre-release markers sort *below* their release. A version that
cannot be ordered **raises** rather than guessing, and the finding counts as
actionable with `needs_manual_review`. Unresolvable is not safe. → ADR 0008

Components without a PURL are **never** matched. They are reported by
`coverage()` instead, because silently name-matching would invent findings.

## Updates

`security_version` is monotonic: equality is allowed, a decrease raises
`RollbackAttempt` — a distinct type from `UpdateRejected`, because rolling a
fleet back onto a known-vulnerable build is a different event from declining an
update.

`verify_update` is the device-side check and is fail-closed. It reports every
failure at once rather than the first: signature, product, applicable version,
anti-rollback, artefact binding, SBOM binding. An update that binds no SBOM is
refused — otherwise *what changed* is unanswerable until after an incident.

## The technical file

The Annex VII pack **prints its gaps first** and reports `complete` only when
every element has evidence. It never emits a heading with "TBD" underneath,
because a document that looks finished is worse than one that admits what is
missing.

Retention is ten years; minimum support is five. Both use `add_years`, which is
leap-safe — never `.replace(year=…)`.

## What an auditor does

1. `crab sbom coverage` — what fraction of components can be matched at all
2. `crab scan` — raw, actionable, reportable, with the VEX statements applied
3. Read `case-*.json` — the filings, their deadlines, and any `late_by_minutes`
4. `crab support` — the Article 13(8) position across the fleet
5. Read `annex-vii-pack.md` — starting at the gap list

Both `crab scan` and `crab sbom coverage` **exit 1 when they find something**.
That is deliberate: they belong in CI. Exit 2 means the invocation was broken,
which is a different thing and must not be confused with a clean run.

## Deliberately absent

- **Network access.** The feed is a local file. Writing an NVD/OSV parser that
  *emits* this format is welcome; making the scanner call out is not. → ADR 0003
- **A shared package with the sibling runtime**, despite `canonical.py` and
  `clock.py` being near-copies. Every dependency is an SBOM entry to monitor for
  five years. → ADR 0002
- **CSAF 2.0 output.** The payloads are structured for it; it is a v0.2 item.
