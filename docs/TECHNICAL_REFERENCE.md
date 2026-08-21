# Technical reference

Module by module, with the exact shape of every artefact. [ARCHITECTURE.md](ARCHITECTURE.md)
argues why the pipeline is shaped as it is; this is the file to keep open while
writing code against it.

---

## Foundations

### `canonical.py`

Canonical JSON (sorted keys, tight separators, `allow_nan=False`), SHA-256
digests, and **detached Ed25519 signatures**.

`sign_document(doc, key)` adds a `signature` block; `verify_document(doc,
public_keys)` returns the `key_id` that verified or raises `SignatureInvalid`.
The signature covers the canonical form of the document with the signature block
removed, so a manifest cannot be edited after signing.

Near-identical to the sibling runtime's module. Duplicated on purpose — ADR 0002.

### `clock.py`

`SystemClock`, `FrozenClock`, `iso()`, `parse_iso()`, `add_years()`, `add_months()`.

Article 14 **is** a clock, so time has to be injectable or the deadline logic
cannot be tested at its boundary. `add_years` and `add_months` are leap- and month-end-safe; never use
`.replace(year=…)`.

### `purl.py`

One function, `purl_base(purl)`, which strips the version (and qualifiers) from
a Package URL. Its own module because the property is load-bearing: without it
every upgrade reads as a remove plus an add and the SBOM diff is unreadable.

### `errors.py`

`ConfigurationError` · `ValidationError` · `SignatureInvalid` ·
`ReportingSequenceError` · `UpdateRejected` · `RollbackAttempt`

`RollbackAttempt` is deliberately **not** a subclass alias of `UpdateRejected`:
rolling a fleet onto a known-vulnerable build is a different event from
declining an update, and a caller must be able to tell them apart.

---

## `fleet/` — products and devices

Constants:

| Name | Value | Source |
|---|---|---|
| `MINIMUM_SUPPORT_YEARS` | 5 | Article 13(8) |
| `TECHDOC_RETENTION_YEARS` | 10 | Annex VII retention |
| `CRA_CLASSES` | `default`, `important-class-i`, `important-class-ii`, `critical` | Annex III |

`CONFORMITY_ROUTE` maps each class to its assessment route — internal control
(Module A) for `default`, up to third-party assessment for the higher classes.

`Fleet.support_report(now, horizon_days)` partitions products into `expired`,
`expiring` and `supported`. A support period shorter than five years is
permitted **only** with a written justification, which the demo exercises
deliberately with `GEA-10`.

---

## `sbom/` — CycloneDX 1.6

| Function | Does | Refuses |
|---|---|---|
| `build_sbom(...)` | Emits a CycloneDX 1.6 document | — |
| `validate_sbom(doc)` | Structural check | Wrong `bomFormat`/`specVersion`, missing metadata |
| `coverage(doc)` | Fraction of components matchable, plus what is missing `purl`, `hashes`, `licenses`, `supplier` | — |
| `diff_sboms(a, b)` | Added, removed, **changed** | — |

`Component.key` uses `purl_base`, so a version bump is a *change*, not a
remove-plus-add. This is the whole reason the diff is readable.

`crab sbom coverage` **exits 1** when anything is unmatchable. It belongs in CI.

---

## `vex/` — dismissals with owners

Schema: OpenVEX. Statuses: `not_affected`, `affected`, `fixed`,
`under_investigation`.

`not_affected` requires a justification from a **closed list**:

- `component_not_present`
- `vulnerable_code_not_present`
- `vulnerable_code_not_in_execute_path`
- `vulnerable_code_cannot_be_controlled_by_adversary`
- `inline_mitigations_already_exist`

**Never widen this list to free text.** A justification that can be anything is
a justification that means nothing.

Every statement requires an `author`. `VexDocument.staleness(now)` audits
`under_investigation` statements that have gone quiet — the status people park
things in and forget.

---

## `vuln/` — the offline scanner

### `feed.py`

`compare_versions(left, right)` → `-1 | 0 | 1`, raising `VersionUnorderable`
rather than guessing.

- `2.0` **equals** `2.0.0`; trailing numeric zeros are skipped.
- Pre-release markers sort **below** their release: `1.0.0-rc1 < 1.0.0`.
- Changing this function without re-reading its tests will silently exclude
  matches.

`Advisory.known_exploited` is a **first-class field**, not a tag among
references, because it is what starts a 24-hour clock.

`AffectedRange` is `(purl, introduced, fixed)`, matched on `purl_base` so
versions never split identity.

### `scan.py`

`scan(sbom, feed, vex, ...)` returns three counts and the findings behind them:

| Key | Meaning |
|---|---|
| `raw` | An advisory range covers a component version |
| `actionable` | Not dismissed by a VEX statement |
| `reportable` | Carries a legal deadline |

**VEX reduces `actionable`. `reportable` moves only on `not_affected` or
`fixed`.** A dismissal cannot remove a legal deadline.

An unorderable version counts as **actionable**, flagged `needs_manual_review`.
Components without a PURL are never matched; they appear in `coverage()`.

`crab scan` **exits 1** on a finding. Do not "fix" the exit code.

---

## `reporting/article14.py` — the case state machine

Stages are cumulative and single-use: `early_warning` → `notification` →
`final_report`. No skipping, no overwriting; corrections go in the next stage.

| Stage | Due | Clock starts at |
|---|---|---|
| `early_warning` | 24 h | awareness |
| `notification` | 72 h | awareness |
| `final_report` (vulnerability) | 14 days | corrective measure available |
| `final_report` (incident) | one calendar month | the 72-hour notification being filed |

Recipients: `("ENISA", "coordinating CSIRT")`.

`Case(...)` refuses an awareness timestamp in the future, and an `aware_by` that
is blank, `"unknown"` or `"n/a"`.

`amend_awareness(new, reason)` raises `ReportingSequenceError` once **any**
filing exists, and requires a reason of at least 16 characters.

`file(stage, payload, now)` validates the payload against that stage's required
fields (which differ for `severe_incident` versus
`actively_exploited_vulnerability`), computes `late_by_minutes` as
`max(0, now − due)`, and appends a `Filing`. **A late filing is accepted and
stamped, never refused and never absorbed.**

`record_corrective_measure(at)` starts the 14-day clock and refuses a date
predating awareness.

---

## `updates/` — signed manifests

`build_update_manifest(...)` refuses an empty `changelog` (an update nobody can
review cannot be scheduled during production hours) and a negative
`security_version`.

`verify_update(...)` is the device side. Fail-closed, and it reports **every**
failing check at once:

`schema` · `signature` · `product` · `applicable_from_version` ·
`anti_rollback` · `artifact_binding` · `sbom_bound`

`security_version` is monotonic — equal is fine, lower raises `RollbackAttempt`.
A manifest that binds no SBOM digest is refused.

---

## `techdoc/annex_vii.py`

Builds the Annex VII technical file. **Prints its gaps first**, and reports
`complete` only when every element has evidence. Never emits a heading with
"TBD" content.

Retention: **ten years from placing on the market, or the end of the support
period, whichever is longer** (Article 13). `techdoc_retention_until` takes the
`max` of the two — a fifteen-year support period carries a fifteen-year
retention, not a ten-year one.

---

## CLI

```
crab deadlines  compute the Article 14 deadlines from an awareness time
crab sbom       build and inspect SBOMs
crab scan       SBOM × advisories × VEX
crab support    Article 13(8) support position
crab update     update manifests
crab demo       run the whole chain end to end
```

Exit codes — these are API, and CI depends on them:

| Code | Means |
|---|---|
| `0` | Ran, found nothing to act on |
| `1` | **Ran, and found something you must act on** |
| `2` | Did not run — a broken invocation (missing file, bad JSON, a directory) |

`1` and `2` must never be conflated. An operator who cannot tell "the scan found
nothing" from "the scan never ran" has no information at all, and the two have
opposite consequences on 11 September 2026.

`crab demo` writes thirteen artefacts plus two firmware payloads to `--out`.

---

## Extending it

- **A new advisory source**: write a parser that *emits* the feed format. Do not
  make the scanner call a network. → ADR 0003
- **A new VEX justification**: it must come from the OpenVEX closed list.
- **A new reporting stage**: add to `STAGES` and give it required fields; the
  cumulative check follows automatically.
- **A new conformity class**: add to `CRA_CLASSES` and `CONFORMITY_ROUTE`
  together, or construction fails.
- **Never**: extract a shared package with the sibling runtime. → ADR 0002
