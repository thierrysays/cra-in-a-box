# Changelog

Notable changes to this project. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This file, not a git tag, is the authoritative record of what each release
contains. A tag is a pointer; this is the statement.

## [0.1.0] — 2026-08-21

First public release. Commit `ca4b491`.

The Cyber Resilience Act chain, end to end and offline: SBOM → VEX → scan →
Article 14 reporting → signed update → Annex VII pack. Organised around
**11 September 2026**, when the Article 14 reporting obligations begin to apply.

### Added

- **Fleet inventory** (`fleet/`) — products, devices, CRA classes and their
  conformity routes, five-year minimum support, ten-year technical-file
  retention. Retention is `max(ten years, support period end)`, not a flat ten.
- **SBOM** (`sbom/`) — CycloneDX 1.6 build, validate, score and diff. Component
  identity excludes the version, so an upgrade reads as one component *changed*
  rather than one removed and one added.
- **VEX** (`vex/`) — OpenVEX statements with justifications from a closed list,
  a required author on every statement, and a staleness audit over
  `under_investigation`.
- **Scanner** (`vuln/`) — offline advisory feed, bespoke version ordering that
  **raises rather than guesses**, and the three reductions: raw → actionable →
  reportable.
- **Article 14 reporting** (`reporting/`) — the case state machine, its two
  final-report clocks, immutable awareness, and cumulative single-use stages.
- **Signed updates** (`updates/`) — manifests with anti-rollback and a
  fail-closed device-side check reporting every failure at once.
- **Annex VII pack** (`techdoc/`) — prints its gaps first; reports `complete`
  only when every element has evidence.
- **Adversarial suite** (`tests/test_adversarial.py`) — 24 attacks on the
  obligations. The adversary modelled is a team at hour six of a disclosure,
  not an outsider.
- **Quality gate** — `ruff`, `mypy --strict`, `bandit`, `pip-audit` and a
  coverage floor, all failing the build in CI.
- **Documentation** — getting started, architecture, functional specification,
  technical reference, threat model, control map, nine ADRs, bilingual build
  log, and the pre-release audit.

### Fixed

Found by the pre-release audit; both predate any published release.

- **`FINAL_INCIDENT_DAYS = 30` implemented "one month".** Article 14(4)(c) says
  one month, and Regulation (EEC, Euratom) No 1182/71 Article 3(2)(c) defines
  that as running to the corresponding day of the following month. A
  notification filed on 31 January is due on 28 February, not 2 March — up to
  three days given away on a deadline whose breach is itself reportable. Now
  `add_months`, with tests pinning the divergent cases. The CLI already *printed*
  "one month", so the prose was right and the arithmetic was not.
- **The CLI conflated two exit codes.** A crash exited non-zero, as does a real
  finding, so an operator could not tell "the scan found something" from "the
  scan never ran". Now `0` clean, `1` reportable finding, `2` broken invocation.

### Corrected

- `crab demo` writes **thirteen artefacts and two firmware payloads**, not
  twelve artefacts. Counted from a run.

### Known limitations

Accepted by decision, not oversight.

- **The feed is a local file with no freshness check.** This is the largest gap
  and it is a correctness gap: every control here reads the feed, so a stale one
  produces a confidently clean scan and nothing says so. → ADR 0003
- Case files, SBOMs and the feed are unsigned; their custody is the operator's.
- Signing keys sit in the clear. → ADR 0004
- No CSAF 2.0 output yet. The payloads are structured for it.
- **No real SBOM has been run through this.** The build log's 88 %-matchable
  prediction is untested.

### Notes

- Every CVE, product and manufacturer label in the demonstration is
  **fictional**. Do not replace them with real identifiers.
- `canonical.py` and `clock.py` duplicate the sibling
  `edge-ai-refusal-runtime` rather than sharing a package. Under the CRA a
  shared dependency is a component to list, monitor and remediate for five
  years. → ADR 0002, ADR 0009

[0.1.0]: https://github.com/thierrysays/cra-in-a-box/commits/main
