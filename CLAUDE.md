# cra-in-a-box — project instructions

The Cyber Resilience Act chain, offline: SBOM → VEX → scan → Article 14
reporting → signed update → Annex VII pack. Organised around a date —
**11 September 2026**, when the Article 14 reporting obligations begin to apply.

The product is a **defensible reduction**: many raw matches down to the few that
carry a legal deadline, with every dismissal owned by a named author.

## Commands

```bash
pip install -e ".[dev]"
make test          # 110 tests, ~0.3s
make demo          # whole chain -> ./run (13 artefacts + 2 firmware payloads)
make scan          # coverage + scan; both exit non-zero on a finding, by design
make qa            # lint, strict types, SAST, dependency advisories, coverage gate
crab deadlines --aware-at 2026-09-15T07:20:00Z    # the one-shot utility
python -m pytest tests/test_article14.py -k awareness
```

`crab scan` and `crab sbom coverage` **exit 1 when they find something**. That is
deliberate: both belong in CI. Do not "fix" the exit code.

## Where things are

| Path | Role |
|---|---|
| `canonical.py` | Canonical JSON, digests, Ed25519 detached signatures |
| `clock.py` | Injectable time — Article 14 *is* a clock, so it must be testable |
| `purl.py` | One function. Identity must exclude the version; see Traps. |
| `fleet/` | Products vs devices, support periods, conformity routes |
| `sbom/` | CycloneDX 1.6: build, validate, **score**, diff |
| `vex/` | OpenVEX statements with enforced justifications, staleness audit |
| `vuln/feed.py` | Offline advisories, version ordering |
| `vuln/scan.py` | raw → actionable → reportable |
| `reporting/article14.py` | The case state machine and its two final-report clocks |
| `updates/` | Signed manifests, anti-rollback, device-side verification |
| `techdoc/` | Annex VII pack **with its gap list** |
| `docs/CONTROL_MAP.md` | Obligation → implementation → the test that proves it |
| `docs/ARCHITECTURE.md` | The chain and the three reductions |
| `docs/TECHNICAL_REFERENCE.md` | Module by module; the exit codes are API |
| `docs/FUNCTIONAL_SPEC.md` | Actors, requirements, acceptance criteria |
| `docs/THREAT_MODEL.md` | What is defended; residual risk R-1 to R-6 |
| `tests/test_adversarial.py` | Attacks on the obligations, not exercises of them |

## Invariants — do not break these without an ADR

1. **Awareness is immutable once anything is filed.** `amend_awareness` raises
   after the first filing. Backdating is the most tempting move during a late
   disclosure; the tool declines to help. → ADR 0005.
2. **Late filings are accepted and stamped, never refused and never absorbed.**
   `late_by_minutes` and the breach count are the point. → ADR 0006.
3. **Stages are cumulative and single-use.** No filing a notification without an
   early warning; no overwriting a filed stage. Corrections go in the next stage.
4. **A dismissal cannot remove a legal deadline.** VEX reduces `actionable`;
   `reportable` only moves if a statement says `not_affected`/`fixed`. The test
   `test_vex_reduces_the_work_queue_without_touching_the_deadline` pins this.
5. **`not_affected` requires a justification from the closed list**, and every
   statement requires an author. Never widen the list to free text.
6. **An unorderable version counts as actionable**, flagged
   `needs_manual_review`. Unresolvable ≠ safe. → ADR 0008.
7. **Components without a PURL are never matched.** They are reported by
   `coverage()` instead — silently name-matching would invent findings.
8. **`security_version` is monotonic; equality is allowed, decrease is refused**
   and raises `RollbackAttempt`, a distinct type from `UpdateRejected`.
9. **The Annex VII pack prints its gaps first** and only reports `complete` when
   every element has evidence. Never let it emit a heading with "TBD" content.
10. **Five calendar years, leap-safe.** Use `add_years`, never
    `.replace(year=...)`.

## Conventions

**Tests assert on outcomes.** Three real defects were found this way during
construction, all invisible to code review — see `docs/BUILD_LOG.en.md`.

**Write the negative test first.** A scanner that finds a real vulnerability
proves little; a scanner that refuses to drop one proves the design.

**Module docstrings carry the argument.** They explain which failure mode in the
real world each mechanism exists to prevent. Keep that register.

**One runtime dependency (`cryptography`), on purpose.** In a repository about
supply-chain obligations, every dependency is a component you must list in an
SBOM, monitor, and remediate for at least five years. ADR 0002 chooses 150 lines
of duplication over one such obligation — do not "DRY it up" by extracting a
shared package with the sibling project.

**Regulatory claims cite the article or annex**, and the citation must be
checkable. Where a date moved, say which, when, and to what.

## Traps

- **`Component.key` strips the version from the PURL.** Without that, every
  upgrade reads as one component removed and another added, and the SBOM diff —
  the artefact you open at hour two of an incident — becomes unreadable. This is
  why `purl.py` exists as its own module.
- **`2.0` must equal `2.0.0`.** Trailing numeric zeros are skipped; pre-release
  markers sort *below* their release. Changing `compare_versions` without
  re-reading its tests will silently exclude matches.
- **Every CVE in the demo is fictional**, as are the products and the
  manufacturer label. Do not replace them with real identifiers.
- **The demo's `GEA-10` deliberately has a sub-five-year support period** with a
  written justification, to exercise that branch. It is not a bug.
- **`Advisory.known_exploited` is a first-class field**, not a tag in the
  references, because it is what starts a 24-hour clock.

## Out of scope by design — do not "fix" these

- **The feed is a local file with no freshness check.** → ADR 0003. Writing an
  NVD/OSV parser that *emits* this format is welcome; making the scanner call a
  network is not.
- **Keys are stored in the clear.** → ADR 0004.
- **No CSAF 2.0 output yet.** The Article 14 payloads are structured for it; it
  is a v0.2 item, not a gap to paper over.

## The next milestones

1. **An NVD/OSV → feed parser**, plus a fetch job and a staleness alarm on the
   file's own timestamp. That is the one thing standing between this and a
   usable monitoring loop.
2. **A real SBOM from an actual UNO Q Debian image** (`dpkg-query` + `pip
   freeze`) run through `crab sbom coverage`. The prediction recorded in the
   build log is that it lands well below 88 % matchable; record what it actually
   does, prediction and outcome both.
3. **CSAF 2.0 advisory output.**

When a milestone lands, update `docs/BUILD_LOG.en.md` **and**
`docs/BUILD_LOG.fr.md` — both are part of the deliverable — and add the row to
`docs/CONTROL_MAP.md` with the test that proves it.
