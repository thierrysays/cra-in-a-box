"""Scan: SBOM × advisories × VEX → the short list that actually needs work.

Three numbers come out, and the distance between them is the point.

``raw`` — every component/advisory intersection. The number a naive tool
reports, and the number that convinces an engineering team the exercise is
hopeless.

``actionable`` — what survives the VEX statements in force. Everything dismissed
here was dismissed by a named author with a justification from a closed list, on
a date, and the dismissal is itself auditable.

``reportable`` — actionable findings whose advisory carries reliable evidence of
exploitation in the wild. Under **Article 14 this is the set that starts a
24-hour clock**, and it is normally very small. The value of the pipeline is not
that it finds vulnerabilities; it is that it tells you, defensibly, which two of
four hundred are the ones with a legal deadline attached.

A finding flagged ``needs_review`` is one where the version comparison could not
be resolved. It counts as actionable. Unresolvable is not the same as safe.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ..clock import iso
from ..fleet.inventory import Fleet
from ..purl import purl_base
from ..vex.statements import VexDocument
from .feed import AdvisoryFeed

#: VEX statuses that remove a finding from the work queue.
SUPPRESSING_STATUSES = ("not_affected", "fixed")

SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    advisory_id: str
    severity: str
    cvss: float | None
    known_exploited: bool
    component: str
    component_version: str
    product_id: str
    firmware_version: str
    summary: str
    vex_status: str | None = None
    vex_justification: str | None = None
    vex_author: str | None = None
    needs_review: str = ""
    devices: list[str] = field(default_factory=list)

    @property
    def suppressed(self) -> bool:
        return self.vex_status in SUPPRESSING_STATUSES

    @property
    def actionable(self) -> bool:
        return not self.suppressed

    @property
    def reportable(self) -> bool:
        """Actively exploited *and* not dismissed → Article 14 applies."""
        return self.actionable and self.known_exploited

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "severity": self.severity,
            "cvss": self.cvss,
            "known_exploited": self.known_exploited,
            "component": self.component,
            "component_version": self.component_version,
            "product_id": self.product_id,
            "firmware_version": self.firmware_version,
            "summary": self.summary,
            "vex_status": self.vex_status,
            "vex_justification": self.vex_justification,
            "vex_author": self.vex_author,
            "needs_review": self.needs_review,
            "devices": sorted(self.devices),
            "device_count": len(self.devices),
            "actionable": self.actionable,
            "reportable": self.reportable,
        }


def scan(
    *,
    sboms: dict[str, dict[str, Any]],
    feed: AdvisoryFeed,
    fleet: Fleet | None = None,
    vex: VexDocument | None = None,
    now: datetime,
) -> dict[str, Any]:
    """Cross an SBOM set against a feed, then apply VEX.

    Args:
        sboms: ``{"product_id@firmware_version": cyclonedx_document}``.
        feed: the offline advisory feed.
        fleet: optional — attaches device counts, which is what turns a finding
            into a decision.
        vex: optional — statements in force.
        now: injected time.
    """
    findings: list[Finding] = []

    for key, document in sboms.items():
        product_id, _, firmware_version = key.partition("@")
        for entry in document.get("components", []):
            component_purl = entry.get("purl") or ""
            component_version = str(entry.get("version", ""))
            if not component_purl:
                continue  # unmatchable; reported separately by sbom.coverage()
            for advisory in feed.advisories:
                for affected in advisory.affects:
                    hit, note = affected.matches(component_purl, component_version)
                    if not hit:
                        continue
                    finding = Finding(
                        advisory_id=advisory.id,
                        severity=advisory.severity,
                        cvss=advisory.cvss,
                        known_exploited=advisory.known_exploited,
                        component=purl_base(component_purl),
                        component_version=component_version,
                        product_id=product_id,
                        firmware_version=firmware_version,
                        summary=advisory.summary,
                        needs_review=note,
                    )
                    if vex is not None:
                        statement = vex.resolve(advisory.id, product_id) or vex.resolve(
                            advisory.id, purl_base(component_purl)
                        )
                        if statement is not None:
                            finding.vex_status = statement.status
                            finding.vex_justification = statement.justification
                            finding.vex_author = statement.author
                    if fleet is not None:
                        finding.devices = [
                            d.device_id
                            for d in fleet.devices_of(product_id)
                            if d.firmware_version == firmware_version
                        ]
                    findings.append(finding)
                    break  # one finding per advisory/component pair

    actionable = [f for f in findings if f.actionable]
    reportable = [f for f in findings if f.reportable]
    suppressed = [f for f in findings if f.suppressed]

    def order(f: Finding) -> tuple[int, int, float]:
        return (
            1 if f.reportable else 0,
            SEVERITY_RANK.get(f.severity, 0),
            f.cvss or 0.0,
        )

    return {
        "as_of": iso(now),
        "counts": {
            "raw": len(findings),
            "actionable": len(actionable),
            "suppressed_by_vex": len(suppressed),
            "reportable": len(reportable),
            "needs_manual_review": sum(1 for f in findings if f.needs_review),
            "devices_affected": len(
                {d for f in actionable for d in f.devices}
            ),
        },
        "reduction": (
            f"{len(findings)} raw match(es) → {len(actionable)} actionable → "
            f"{len(reportable)} with an Article 14 deadline"
        ),
        "reportable": [f.to_dict() for f in sorted(reportable, key=order, reverse=True)],
        "actionable": [f.to_dict() for f in sorted(actionable, key=order, reverse=True)],
        "suppressed": [f.to_dict() for f in suppressed],
    }


def triage_summary(result: dict[str, Any]) -> str:
    """One line for a status meeting. The reduction is the story."""
    counts = result["counts"]
    line = result["reduction"]
    if counts["reportable"]:
        line += (
            f"  ⚠ {counts['reportable']} exploited vulnerability(ies) — the 24-hour "
            "early-warning clock starts at the moment you became aware"
        )
    if counts["needs_manual_review"]:
        line += (
            f"  · {counts['needs_manual_review']} finding(s) need manual review "
            "(version could not be ordered — counted as actionable)"
        )
    return str(line)
