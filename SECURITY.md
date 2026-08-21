# Security policy

This file is the repository's coordinated vulnerability disclosure policy. It
exists for two reasons: it is what Annex I Part II(5) of the Cyber Resilience
Act requires of a manufacturer, and a project that generates a *gap list* for
other people's technical documentation should not itself have that gap.

## Reporting a vulnerability

Report privately through **GitHub Security Advisories** — the *Report a
vulnerability* button under the Security tab of this repository. That channel is
private until an advisory is published.

Please do not open a public issue for a security report.

Include, where you can: the affected version or commit, what an attacker gains,
the steps to reproduce, and whether you intend to disclose publicly and when.

## What to expect

| Stage | Target |
|---|---|
| Acknowledgement of receipt | 3 working days |
| Initial assessment, with a severity view | 10 working days |
| Fix or documented mitigation for a confirmed high-severity issue | 30 days |
| Public advisory | at the fix, or at 90 days, whichever comes first |

These are the targets of a **single maintainer working on this outside
professional hours**, not a vendor SLA, and they are stated plainly rather than
being made to look institutional.

Credit is given in the advisory unless you ask otherwise.

## Scope

In scope: anything that causes this code to accept evidence it should refuse —
a signature that verifies when it should not, a rollback that is accepted, an
Article 14 deadline computed wrongly, a finding that is silently dropped from a
scan.

Out of scope, because they are documented design positions rather than defects:

- **Signing keys are stored in the clear.** See
  [ADR 0004](docs/adr/0004-no-hardware-root-of-trust.md). Production use needs an
  HSM or a signing service.
- **The advisory feed is a local file with no freshness check.** See
  [ADR 0003](docs/adr/0003-offline-feed.md). A deployment needs a fetch job and a
  staleness alarm.
- **`compare_versions` does not implement full PEP 440 or SemVer.** It raises on
  inputs it cannot order and the finding is counted as actionable. See
  [ADR 0008](docs/adr/0008-versions-raise-rather-than-guess.md).

If you believe one of those positions is wrong, that is a discussion worth
having in an issue rather than an advisory.

## Not a compliance product

This repository demonstrates mechanisms. It does not certify anything, and
nothing in it constitutes legal advice on the Cyber Resilience Act. Read the
Regulation, and take advice on your own products.
