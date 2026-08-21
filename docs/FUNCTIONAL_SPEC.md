# Functional specification

What the system does, for whom, and what counts as it working. Written so that
someone who will never read the source can tell whether a claim made about this
tool is true.

The technical counterpart is [TECHNICAL_REFERENCE.md](TECHNICAL_REFERENCE.md).

---

## Purpose

Take a product's components and an advisory feed, and produce **a defensible
reduction**: the few items that carry a legal deadline under the Cyber
Resilience Act, with every dismissal along the way owned by a named author.

Organised around **11 September 2026**, when the Article 14 reporting
obligations begin to apply.

Explicitly **not** in scope: deciding whether you are compliant, filing on your
behalf, or discovering vulnerabilities.

## Actors

| Actor | Does | Cannot |
|---|---|---|
| **Product owner** | Declares products, classes, support periods | Set a support period under five years without a written justification |
| **Security analyst** | Writes VEX statements dismissing findings | Dismiss anything without a justification from the closed list, or anonymously |
| **Incident lead** | Opens a case, files each stage | Backdate awareness once anything is filed; skip or overwrite a stage |
| **Release engineer** | Signs update manifests | Ship without a changelog or a bound SBOM; lower `security_version` |
| **Device** | Verifies and applies updates | Accept an unsigned, mis-targeted, rolled-back or unbound update |
| **Auditor / regulator** | Reads the case file and the Annex VII pack | Be told the pack is complete when it is not |

## The three reductions

The core function, and the thing to understand before anything else.

| Stage | Question | Who may shrink it |
|---|---|---|
| **raw** | Does an advisory range cover a component version? | Nobody — arithmetic |
| **actionable** | Does it apply to *our* build? | A named author, with a closed-list justification |
| **reportable** | Does it start a legal clock? | Only `not_affected` or `fixed` |

---

## Functional requirements

### FR-1 — A dismissal cannot remove a deadline

A VEX statement reduces `actionable`. `reportable` moves only for
`not_affected` or `fixed`. Parking a finding in `under_investigation` does not
stop a clock.

*Verified by* `test_vex_reduces_the_work_queue_without_touching_the_deadline`.

### FR-2 — Awareness is immutable once anything is filed

`amend_awareness` raises after the first filing, and requires a written reason
before it. Awareness must be attributed to a named person or function; `""`,
`"unknown"` and `"n/a"` are refused. A future awareness timestamp is refused.

*Verified by* `test_article14.py -k awareness`, `test_adversarial.py::test_D1`–`D3`.

### FR-3 — Stages are cumulative and single-use

No notification without an early warning. No overwriting a filed stage.
Corrections go in the next stage, leaving the original in place.

*Verified by* `test_adversarial.py::test_D4`, `test_D5`.

### FR-4 — Late filings are accepted and stamped

`late_by_minutes` is computed and recorded, never zeroed. Refusing a late filing
would produce no filing at all; absorbing it silently would destroy the only
record that the breach happened.

*Verified by* `test_adversarial.py::test_D6`. → ADR 0006

### FR-5 — Unresolvable is not safe

A version that cannot be ordered raises, and the finding counts as
**actionable** with `needs_manual_review`. Components without a PURL are never
matched — they are reported by `coverage()` instead, because silently
name-matching would invent findings.

*Verified by* `test_sbom_vex_vuln.py`, `test_adversarial.py::test_F3`. → ADR 0008

### FR-6 — Identity excludes the version

An upgrade appears in an SBOM diff as one component **changed**, not one removed
and one added. This is what makes the diff readable at hour two of an incident.

*Verified by* `test_adversarial.py::test_G1`–`G3`.

### FR-7 — Updates cannot roll a fleet backwards

`security_version` is monotonic. Equal is allowed; lower raises
`RollbackAttempt`. Device-side verification is fail-closed and checks signature,
product, applicable version, anti-rollback, artefact binding and SBOM binding,
reporting every failure at once.

*Verified by* `test_adversarial.py::test_E1`–`E7`. → ADR 0007

### FR-8 — The technical file admits what is missing

The Annex VII pack prints its gaps first and reports `complete` only when every
element has evidence. It never emits a heading with "TBD" underneath.

### FR-9 — Support periods are checked, not assumed

Minimum five years, ten-year technical-file retention, leap-safe. A shorter
support period requires a written justification.

---

## Acceptance criteria

| # | Criterion | Check |
|---|---|---|
| A1 | The suite passes on Python 3.10, 3.11, 3.12 | `pytest` |
| A2 | The whole chain runs offline and produces its artefacts | `crab demo` |
| A3 | The **uncorrected** build still produces a reportable finding | CI `chain` job |
| A4 | The **patched** build is clean | CI `chain` job |
| A5 | `crab scan` and `crab sbom coverage` exit 1 on a finding | CI |
| A6 | A broken invocation exits 2, distinctly | CI |
| A7 | Lint, strict typing and SAST are clean | `make lint typecheck security` |
| A8 | Coverage does not fall below the gate | `make cover` |

**A3 is the one that matters.** It fails the build if the demonstration stops
refusing what it is supposed to refuse — which is how a demonstration hollows
out over time without anyone noticing.

---

## Regulatory mapping

Full detail, with the test that proves each row, in
[CONTROL_MAP.md](CONTROL_MAP.md).

| Obligation | Date | Implemented as |
|---|---|---|
| **Article 14** — reporting actively exploited vulnerabilities and severe incidents | **From 11 September 2026** | `reporting/article14.py` |
| Article 13(8) — support period | Full application 11 December 2027 | `fleet/inventory.py` |
| Annex I Part II — vulnerability handling, SBOM | Full application 11 December 2027 | `sbom/`, `vuln/`, `updates/` |
| Annex VII — technical documentation | Full application 11 December 2027 | `techdoc/annex_vii.py` |

Every CVE, product and manufacturer label in the demonstration is **fictional**.
Do not replace them with real identifiers.

---

## Limits

- **The feed is a local file with no freshness check.** Writing an NVD/OSV
  parser that emits this format is welcome; making the scanner call a network is
  not. → ADR 0003
- **Keys are stored in the clear.** → ADR 0004
- **No CSAF 2.0 output yet.** The Article 14 payloads are structured for it;
  it is a v0.2 item, not a gap to paper over.
- **No real SBOM has been run through this.** The prediction recorded in the
  build log is that an actual UNO Q Debian image lands well below 88 %
  matchable. That prediction is untested.
- **Not a compliance certificate.** Nothing here certifies anything.
