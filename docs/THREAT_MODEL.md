# Threat model

Who this defends against, who it does not, and where the line is. Written after
an adversarial review on 21 August 2026 whose tests live in
`tests/test_adversarial.py`.

The adversary here is unusual: most of the pressure is **internal and
time-bound**. The dangerous moment is hour six of a disclosure, when a deadline
is about to be missed and somebody would prefer the tool to be flexible.

---

## Assets

| Asset | Why it is worth attacking |
|---|---|
| The **awareness timestamp** | Every Article 14 deadline is computed from it |
| The **filing record** | It is the evidence of what was reported and when |
| The **VEX statements** | They decide what work disappears |
| The **release signing key** | It admits firmware to the fleet |
| `security_version` | It is the only thing preventing a downgrade |
| The **Annex VII pack** | It is what a regulator reads |

## Adversaries

| # | Adversary | Capability |
|---|---|---|
| **A1** | A team under deadline pressure | Full access to the tool; wants the clock to read differently |
| **A2** | An analyst clearing a queue | Can write VEX statements |
| **A3** | An attacker who can serve firmware | Can present manifests and artefacts to a device |
| **A4** | An attacker with file write | Can edit the feed, the SBOM or a case file |
| **A5** | A key holder | Holds the release signing key |

---

## What is defended, and by what

### A1 — making the clock read differently

| Attack | Control | Pinned by |
|---|---|---|
| Backdate awareness after filing | `amend_awareness` raises once any filing exists | `test_D1` |
| Set awareness in the future to buy time | Refused at construction | `test_D2` |
| Leave awareness unattributed, so nobody owns the start | `""`, `"unknown"`, `"n/a"` refused | `test_D3` |
| File a notification without an early warning | Stages are cumulative | `test_D4` |
| Overwrite an inconvenient filing | Stages are single-use | `test_D5` |
| Let a late filing look on time | `late_by_minutes` computed and recorded | `test_D6` |
| Date a corrective measure before awareness, shortening the 14-day clock | Refused | `test_D7` |
| Amend awareness on a whim before filing | Requires a written reason ≥ 16 chars | `test_article14.py` |

### A2 — clearing the queue

| Attack | Control | Pinned by |
|---|---|---|
| Dismiss a finding and lose the deadline with it | VEX reduces `actionable`; `reportable` moves only on `not_affected`/`fixed` | `test_vex_reduces_the_work_queue_without_touching_the_deadline` |
| Dismiss with a vague reason | `not_affected` needs a justification from a closed list | `test_sbom_vex_vuln.py` |
| Dismiss anonymously | Every statement requires an author | `test_sbom_vex_vuln.py` |
| Park everything in `under_investigation` | `staleness()` audits them; the status does not stop a clock | `test_sbom_vex_vuln.py` |
| Let an unorderable version drop out of the results | Counts as actionable, flagged `needs_manual_review` | `test_F3` |
| Rely on name matching to make a component disappear | Components without a PURL are never matched; `coverage()` reports them | `test_sbom_vex_vuln.py` |

### A3 — serving firmware

All refused, all pinned in `tests/test_adversarial.py`:

- **Downgrade** to a lower `security_version` → `RollbackAttempt` (`test_E1`)
- **Same-version reissue** is allowed, as intended (`test_E2`)
- **Tampered artefact** → artefact-binding check fails (`test_E3`)
- **Tampered manifest field** → signature fails (`test_E4`)
- **Manifest for another product** → product check fails (`test_E5`)
- **Unknown signing key** → refused, no TOFU (`test_E6`)
- **Signature transplanted between manifests** → refused (`test_E7`)
- **No bound SBOM** → refused; *what changed* must be answerable before an
  incident, not after

`verify_update` reports every failing check at once, so a device operator sees
the whole picture rather than fixing one refusal at a time.

### A4 — file-level tampering

Partially defended. Signed manifests detect edits. **Case files, SBOMs and the
advisory feed are not signed** — see residual R-1.

Malformed input is refused with a stated reason and **exit code 2**, distinct
from the exit 1 that means a real finding. An operator who cannot tell "the scan
found nothing" from "the scan never ran" has no information at all.

---

## Residual risk — accepted, not overlooked

| # | Risk | Why it is accepted | Reference |
|---|---|---|---|
| **R-1** | Case files, SBOMs and the feed are unsigned; anyone who can write them can rewrite history | The tool produces artefacts; their custody is the operator's. Signing them without a key-management story would look solved without being solved | ADR 0004 |
| **R-2** | The advisory feed is a local file with **no freshness check** | A stale feed silently produces a clean scan. This is the single largest gap and the top milestone: a fetch job plus a staleness alarm on the file's own timestamp | ADR 0003 |
| **R-3** | Release signing keys sit in the clear | Same argument as the sibling runtime: no secure element, so say so | ADR 0004 |
| **R-4** | Nothing stops a person from simply not running the tool | Out of scope for any tool. The CI `chain` job is the partial answer — it fails when the demonstration stops refusing | — |
| **R-5** | No real SBOM has been run through this | The 88 % matchable prediction in the build log is untested | Build log |
| **R-6** | Version comparison is bespoke | It is heavily tested and raises rather than guessing, but it is not a PEP 440 / semver library | ADR 0008 |

**R-2 is the one to fix first.** Every other control here operates on the feed's
contents; if the feed is six months old, the pipeline is confidently wrong and
nothing in it says so.

---

## Out of scope

- Discovering vulnerabilities. This matches known advisories against a declared
  component list.
- Authenticating the analyst. VEX statements carry an author; nothing verifies
  that the author is who they say.
- Availability, side channels, physical attack.
- The supply chain of `cryptography`, the single runtime dependency.

## Reporting

Private vulnerability reporting, and what is out of scope by design:
[SECURITY.md](../SECURITY.md).
