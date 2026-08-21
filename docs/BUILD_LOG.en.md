# Build log

---

## 2026-08-21 — Day 1

### Why this exists

The Digital Omnibus deferred the AI Act's high-risk regime to December 2027, and
a great many organisations read that as breathing room. The CRA did not move.
Reporting obligations begin on **11 September 2026** — three weeks from today —
and full application follows on 11 December 2027.

Twenty-four hours from awareness to an early warning is not a security problem.
It is an inventory problem, a triage problem, and a clock problem, in that
order. The repository is organised around that observation rather than around
the structure of the Regulation.

### Order of construction

Foundations first (`canonical`, `clock`, `errors`), then outward along the
chain: `fleet` → `sbom` → `vex` → `vuln` → `reporting` → `updates` → `techdoc`,
then the demonstration that runs all of it, then the CLI.

`reporting/article14.py` was written third from last but designed first. Every
earlier module exists to feed it: the fleet says which devices, the SBOM says
which components, VEX says which findings survive triage, and the scan says
which of those carries a legal deadline. Building it last would have produced a
reporting module shaped by whatever the other modules happened to emit.

### Three defects the tests found

Worth recording precisely, because each was invisible by inspection.

**Component identity included the version.** `Component.key` returned the PURL
unchanged, and PURLs carry `@version`. Every upgrade therefore read as one
component removed and a different one added, which makes the SBOM diff — the
artefact you reach for at hour two of an incident — useless. Caught by
`test_diff_reports_the_version_change`, which expected `openssl 3.0.11 → 3.0.15`
and got an add plus a remove. Fixed by extracting `purl.py`, whose entire
content is one function and a paragraph explaining why it matters.

**`2.0` did not equal `2.0.0`.** The segment comparison treated a shorter
version as lower whenever it ran out of segments, so `2.0` sorted below
`2.0.0` — which would place a component *below* a range's `introduced` bound and
silently exclude it from a match. Fixed by continuing past trailing numeric
zeros while still ordering pre-release markers below their release.

**A leap day crashed the support-period check.** `datetime(2024, 2, 29).replace(
year=2029)` raises `ValueError`, so a product placed on the market on 29
February would crash rather than be validated. Fixed with `add_years`, which
clamps to 28 February — the conservative direction, since the obligation then
ends a day earlier rather than a day later.

None of the three would have been found by reading the code. All three were
found by tests written to assert on outcomes rather than on calls.

### The design decision I argued with myself about

Whether to refuse a late Article 14 filing.

The case for refusing: a tool that accepts a late filing normalises it. The case
against, which won: the obligation does not lapse because it was missed, and a
tool that blocks the filing pushes the work into email, where nothing is
recorded at all. Accept it, stamp it `late` with the overrun in minutes, count
it as a breach in `status()`, and surface it on the dashboard. The register will
contain uncomfortable rows; that is the output, not a defect. → ADR 0006.

The related decision — freezing the awareness timestamp once anything is filed —
took longer. Backdating awareness is the most tempting move available during a
late disclosure and is undetectable in most tooling, because the field is just a
column. Freezing it after the first filing is the narrowest rule that makes the
move visible: the deadlines printed in the filed documents were computed from
that timestamp. → ADR 0005.

### What the demonstration actually demonstrates

Six raw matches become three actionable findings become one with a legal
deadline. That ratio is the product. Everything upstream — the coverage score,
the closed justification list, the staleness audit — exists to make the
reduction defensible rather than convenient.

The rollback refusal is the other piece worth showing to a non-specialist: a
device declines a **validly signed** older build, and the reason prints in one
sentence. Signature verification alone would have installed it.

### Two gaps left open

- **No hardware root of trust.** Release keys sit in the clear in a JSON file.
  → ADR 0004.
- **The feed is a local file.** Deliberately: a scanner that needs connectivity
  fails at the moment the question is asked. But nothing here tells you how
  stale the file is, and a production deployment needs a fetch job and an alarm
  on its timestamp. → ADR 0003.

### State at end of day

- 110 tests, all passing, 0.3 s
- `crab demo` produces thirteen artefacts, two firmware payloads, and a deterministic run
- `crab scan` and `crab sbom coverage` exit non-zero on findings, so both belong
  in CI rather than in an annual review
- No real advisory feed has been ingested; every CVE in the demonstration is
  fictional

### Next

1. Write the NVD/OSV parser that emits this feed format, and put the fetch on a
   schedule with a staleness alarm.
2. Generate a real SBOM from an actual UNO Q Debian image — `dpkg-query` plus
   `pip freeze` — and see what the coverage score says about a real board rather
   than a hand-written component list. The prediction is that it lands well
   below 88 %.
3. CSAF 2.0 output for the advisory side. The Article 14 payloads are already
   structured for it.
