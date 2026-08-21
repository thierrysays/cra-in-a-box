# Technical documentation — GEA-100 inspection controller

*Annex VII pack generated 2026-09-28T06:40:00.000Z · retain until 2036-03-01T00:00:00.000Z*

**Conformity route:** third-party assessment (Module B+C or Module H)

## Gaps — 4 element(s) without evidence

This pack is **incomplete**. The following Annex VII elements have no evidence behind them:

| Element | Title | What is missing |
|---|---|---|
| 3 | Assessment of cybersecurity risks | a documented risk assessment per Article 13(2) |
| 5 | EU declaration of conformity | a signed declaration naming the applicable legislation |
| 6 | Reports of tests carried out | verification evidence for the essential requirements |
| 2.a | Software bill of materials — quality | only 88.9% of components carry a PURL; the remainder cannot be matched against any advisory feed, so the SBOM is present but not usable for vulnerability monitoring |

## Sections

### ✓ 1 — General description of the product

- **product_id**: GEA-100
- **name**: GEA-100 inspection controller
- **manufacturer**: Glossolalie Advisory (showcase)
- **intended_purpose**: Vision-based weld inspection controller for industrial production lines, with network management and remote update.
- **cra_class**: important-class-ii
- **conformity_route**: third-party assessment (Module B+C or Module H)
- **placed_on_market**: 2026-03-01T00:00:00Z
- **support_period_end**: 2031-03-01T00:00:00Z
- **deployed_devices**: 4
- **firmware_versions**: `['2.2.1', '2.3.0']`

### ✓ 2 — Design, development and production processes

- **covered_by**: `['2.a', '2.b', '2.c']`
- **note**: process description is assembled from the SBOM, the disclosure policy and the update policy; narrative sections remain a human responsibility

### ✓ 2.a — Software bill of materials

- **serial_number**: urn:uuid:1fc5cabb-b76c-5547-a5e6-62594b6649a8
- **spec_version**: 1.6
- **digest**: sha256:d6faa3f30d511ca7f7176d39b9609f4a1f2ea39137b0c89453a4dbed9f8b8c32
- **coverage**: `{'components': 9, 'matchable': 8, 'matchable_pct': 88.9, 'with_hash_pct': 11.1, 'with_licence_pct': 88.9, 'with_supplier_pct': 100.0, 'by_depth': {1: 6, 2: 3}, 'max_depth': 2, 'findings': ['1 component(s) have no PURL and cannot be matched against a vulnerability feed', '1 component(s) declare no licence']}`

### ✓ 2.b — Vulnerability handling and coordinated disclosure policy

- **cvd_policy_url**: https://example.invalid/security/disclosure

### ✓ 2.c — Secure update distribution

- **policy**: Signed CycloneDX-bound manifests, monotonic security version counter, mandatory installation for security releases.

### ✗ 3 — Assessment of cybersecurity risks

_No evidence recorded._

### ✓ 4 — Harmonised standards applied

- **standards**: `['EN 18031-1:2024']`

### ✗ 5 — EU declaration of conformity

_No evidence recorded._

### ✗ 6 — Reports of tests carried out

_No evidence recorded._
