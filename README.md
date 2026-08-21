# cra-in-a-box

**The EU Cyber Resilience Act chain, end to end and offline: SBOM → VEX → scan
→ Article 14 reporting → signed update → Annex VII pack.**

The organising fact is a date. From **11 September 2026**, a manufacturer of a
product with digital elements has **24 hours** from becoming aware of an
actively exploited vulnerability to file an early warning with ENISA and its
coordinating CSIRT, 72 hours to file a substantive notification, and 14 days
from a fix becoming available to file a final report. Full application of the
Regulation follows on 11 December 2027.

Twenty-four hours is not a security problem. It is an **inventory** problem, a
**triage** problem, and a **clock** problem — and most organisations discover
which of the three they have failed at somewhere around hour nineteen.

```
pip install -e .
crab demo --out ./run           # the whole chain, deterministically
crab deadlines --aware-at 2026-09-15T07:20:00Z
```

```
  SBOM       9 components, 88.9% matchable
  scan       6 raw match(es) → 3 actionable → 1 with an Article 14 deadline
             ⚠ 1 exploited vulnerability — the 24-hour clock starts at awareness
  VEX audit  1 stale 'under_investigation' statement

  Article 14 case CASE-2026-004 — aware at 2026-09-15T07:20:00.000Z
    early_warning  due 2026-09-16T07:20:00.000Z  filed
    notification   due 2026-09-18T07:20:00.000Z  filed
    final_report   due 2026-10-03T06:40:00.000Z  filed

  update 2.3.1 accepted: True
  rollback to 2.2.1    : False ← security_version 6 is below the device's 8

  Annex VII pack: 4 gap(s), retain until 2036-03-01
```

---

## The four claims

**1 — An SBOM without identifiers is paperwork.**

Annex I Part II(1) asks for a machine-readable bill of materials covering "at
the very least the top-level dependencies". A 400-component SBOM where 30 % of
entries carry a PURL is worse than a 40-component one at 100 %: it produces the
appearance of diligence and none of the effect, because the entries without
identifiers cannot be matched against any advisory feed. `crab sbom coverage`
scores exactly that and **exits non-zero** when the SBOM cannot do its job, so
the check belongs in CI rather than in an annual review.

**2 — VEX is the half everyone skips, and it is the half that makes the
obligation survivable.**

Intersecting an SBOM with a feed produces a number that is wrong by an order of
magnitude in the unsafe direction. Annex I Part II requires vulnerabilities to
be addressed *without delay*; an organisation facing four hundred matches it
cannot triage will address none of them without delay. VEX converts the four
hundred into the six that matter — and puts a **named author, a date, and a
justification from a closed list** against each of the three hundred and
ninety-four dismissals. `not_affected` without a justification is refused here,
because "we looked at it and it's fine" is the absence of a justification, not
one.

**3 — Awareness is an organisational fact, and it is immutable.**

The 24-hour clock does not start when engineering confirms the finding. A case
records *who* became aware and *when*, refuses a future timestamp, and refuses
to have that timestamp amended once any filing exists. Backdating awareness is
the single most tempting move available during a late disclosure, so the tool
declines to help. Late filings are accepted — refusing them helps nobody — and
stamped `late` with the overrun in minutes.

**4 — Signing an update does not stop a rollback.**

Every version you ever shipped was signed by you, including the vulnerable one.
A device that checks only the signature will gratefully install an old build
served by an attacker, undoing the patch by way of the update mechanism itself.
The fix is a monotonic **security version counter**, separate from the marketing
version: two integers and a comparison. Its absence is the most common serious
defect in embedded update chains, and the demonstration shows a device refusing
a validly signed downgrade.

## The chain

```mermaid
flowchart LR
    B[Build] --> S[SBOM<br/>CycloneDX 1.6]
    S --> C{coverage<br/>matchable?}
    F[(Advisory feed<br/>offline)] --> M[scan]
    S --> M
    V[VEX statements<br/>author · justification] --> M
    M --> A[actionable]
    M --> R[reportable<br/>exploited in the wild]
    R --> CASE[Article 14 case<br/>24h · 72h · 14d]
    A --> FIX[Fix]
    FIX --> U[Signed manifest<br/>security_version ↑]
    U --> D{device:<br/>rollback?}
    D -- refuse --> X[RollbackAttempt]
    D -- accept --> INST[Install]
    CASE --> T[Annex VII pack<br/>+ gap list]
    S --> T
```

## Commands

| Command | What it does |
|---|---|
| `crab deadlines --aware-at …` | The three Article 14 deadlines from one timestamp. No project setup. Reach for this first. |
| `crab sbom build --manifest … --out …` | CycloneDX 1.6, deterministic serial number, reproducible byte for byte |
| `crab sbom coverage --sbom …` | Is this SBOM matchable? Exits 1 when it is not — put it in CI |
| `crab sbom diff --old … --new …` | What changed between two builds. The artefact you want at hour two |
| `crab scan --sbom … --feed … --vex … --fleet …` | raw → actionable → reportable, with device counts. Exits 1 on a reportable finding |
| `crab support --fleet …` | Article 13(8) position, with the device count behind each date |
| `crab update verify …` | Device-side verification including anti-rollback |
| `crab demo --out …` | The whole chain, deterministically |

## Regulatory anchoring

| Obligation | Provision | Implemented as |
|---|---|---|
| Software bill of materials | Annex I Part II(1) | `sbom/` — CycloneDX 1.6, with a coverage score |
| Address vulnerabilities without delay | Annex I Part II(2) | `vex/` + `vuln/` — triage with named dismissals, stale-statement audit |
| Secure distribution of updates | Annex I Part II(8) | `updates/` — signed manifests, monotonic security version |
| Coordinated vulnerability disclosure policy | Annex I Part II(5) | recorded in the Annex VII pack; a missing policy is a listed gap |
| **Reporting — 24h / 72h / 14d / 1 month** | **Article 14** | `reporting/` — immutable awareness, ordered stages, lateness recorded |
| Support period, at least five years | Article 13(8) | `fleet/` — validated, with leap years handled |
| Technical documentation | Annex VII | `techdoc/` — assembled, with an explicit gap list |
| Retention, ten years or the support period | Article 31 | computed per product |
| Conformity route by product class | Annex III / IV | `fleet/inventory.py` — default, important I/II, critical |

Dates: reporting obligations apply from **11 September 2026**; the Regulation
applies in full from **11 December 2027**.

## What this is not

- **Not a conformity assessment.** Nothing here certifies anything. The Annex
  VII pack is a statement of position at a date, which is the only thing an
  automated tool is entitled to produce — hence the gap list.
- **Not connected.** The advisory feed is a local file, by design. A toolchain
  that needs a live API to answer "are we affected?" fails at the moment the
  question is asked. Wiring a real feed in is a parser, not an architecture.
- **Not a package manager.** `compare_versions` handles the common embedded
  cases and **raises** on inputs it cannot order, so the finding is marked
  `needs_manual_review` and counted as actionable. Unresolvable is not the same
  as safe.
- **Not a hardware root of trust.** Signing keys sit in the clear.
  → [ADR 0004](docs/adr/0004-no-hardware-root-of-trust.md)

## Layout

```
src/cra_in_a_box/
  canonical.py   canonical JSON, digests, Ed25519 detached signatures
  clock.py       injectable time — Article 14 is a clock, so it must be testable
  purl.py        one function, because identity must exclude the version
  fleet/         products, devices, support periods, conformity routes
  sbom/          CycloneDX 1.6: build, validate, score, diff
  vex/           OpenVEX statements with enforced justifications and a staleness audit
  vuln/          offline advisory feed, version ordering, the scanner
  reporting/     Article 14 case, deadlines, register dashboard
  updates/       signed manifests, anti-rollback, device-side verification
  techdoc/       Annex VII pack with its gaps
  demo.py        the whole chain, deterministic
```

## Tests

```
python -m pytest        # the suite
make qa                 # lint, strict types, SAST, dependency advisories, coverage gate
```

`make qa` is what CI runs, and everything in it fails the build. A convention
that is not machine-checked is a preference, and preferences drift.

Three real defects were found by these tests during construction and are
recorded in the [build log](docs/BUILD_LOG.en.md): component identity that
included the version (making every diff unreadable), `2.0` comparing unequal to
`2.0.0`, and a leap-day crash in the five-year support check.

## Documentation

- [**Changelog**](CHANGELOG.md) — what each release contains, and what it does not
- [**Getting started**](docs/GETTING_STARTED.md) — from a machine with nothing installed to a defensible reporting position, assuming no Python and no terminal experience
- [Architecture](docs/ARCHITECTURE.md) — the chain, the three reductions, and why they are separated
- [Control map](docs/CONTROL_MAP.md) — obligation → implementation → the test that proves it
- [Functional specification](docs/FUNCTIONAL_SPEC.md) — actors, requirements, and what counts as the build being good
- [Technical reference](docs/TECHNICAL_REFERENCE.md) — module by module, and the exit codes, which are API
- [Threat model](docs/THREAT_MODEL.md) — what is defended, and the residual risk that is accepted rather than overlooked
- [Audit, 21 August 2026](docs/AUDIT-2026-08-21.md) — an external review at v0.1.0, with what it found
- [Build log](docs/BUILD_LOG.en.md) ([français](docs/BUILD_LOG.fr.md))
- [Architecture decisions](docs/adr/)
- [Security policy](SECURITY.md) — the repository's own coordinated disclosure policy, which Annex I Part II(5) requires of a manufacturer
- [Contributing](CONTRIBUTING.md)

## Licence

Apache-2.0. See [LICENSE](LICENSE).

---

Built by Thierry Sayegh-Sauvage as part of a public governance-engineering
track. *Glossolalie Advisory* appears in the demonstration data as a showcase
label, not as a trading entity; the products, devices, and CVE identifiers in
the demonstration are fictional.
