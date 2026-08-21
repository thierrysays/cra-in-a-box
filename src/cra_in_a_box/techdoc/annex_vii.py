"""Annex VII technical documentation — assembled, and honest about its holes.

Annex VII lists what the technical file must contain. Most tools that claim to
"generate" it produce a document with every heading present and half of them
containing the word *TBD*, which is worse than an obviously incomplete file:
market surveillance reads a complete-looking document as a claim.

This generator therefore does two things in one pass. It assembles what the
repository actually holds — product description, SBOM reference and coverage,
vulnerability handling posture, support period, conformity route, update
policy — and it emits a **gap list** naming every Annex VII element that has no
evidence behind it, with the reason. The pack is not signed off; it is a
statement of position at a date, which is the only thing an automated tool is
entitled to produce.

Retention: Article 31 requires the file to be kept for ten years after the
product is placed on the market, or the support period, whichever is longer. The
pack carries that date, computed, because a retention obligation nobody computed
is a retention obligation nobody will meet.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from ..canonical import digest
from ..clock import iso
from ..fleet.inventory import Product
from ..sbom.build import coverage

#: The Annex VII headings this pack accounts for, each with what would satisfy it.
ANNEX_VII_ELEMENTS = (
    ("1", "General description of the product",
     "intended purpose, versions, and the deployed device population"),
    ("2", "Design, development and production processes",
     "how the product is built and how vulnerabilities are handled"),
    ("2.a", "Software bill of materials",
     "a CycloneDX SBOM covering at least top-level dependencies"),
    ("2.b", "Vulnerability handling and coordinated disclosure policy",
     "a published CVD policy and a monitored contact point"),
    ("2.c", "Secure update distribution",
     "signed update manifests with rollback protection"),
    ("3", "Assessment of cybersecurity risks",
     "a documented risk assessment per Article 13(2)"),
    ("4", "Harmonised standards applied",
     "the standards relied on, or the alternative route taken"),
    ("5", "EU declaration of conformity",
     "a signed declaration naming the applicable legislation"),
    ("6", "Reports of tests carried out",
     "verification evidence for the essential requirements"),
)


def build_pack(
    *,
    product: Product,
    generated_at: datetime,
    sbom: dict[str, Any] | None = None,
    device_count: int = 0,
    firmware_versions: tuple[str, ...] = (),
    cvd_policy_url: str | None = None,
    risk_assessment_ref: str | None = None,
    standards: tuple[str, ...] = (),
    declaration_ref: str | None = None,
    test_reports: tuple[str, ...] = (),
    update_policy: str | None = None,
) -> dict[str, Any]:
    """Assemble the pack and compute its gaps."""
    sections: dict[str, Any] = {
        "1": {
            "title": "General description of the product",
            "content": {
                "product_id": product.product_id,
                "name": product.name,
                "manufacturer": product.manufacturer,
                "intended_purpose": product.intended_purpose,
                "cra_class": product.cra_class,
                "conformity_route": product.conformity_route,
                "placed_on_market": product.placed_on_market,
                "support_period_end": product.support_period_end,
                "deployed_devices": device_count,
                "firmware_versions": list(firmware_versions),
            },
            "evidence": True,
        }
    }

    sbom_coverage = coverage(sbom) if sbom else None
    sections["2.a"] = {
        "title": "Software bill of materials",
        "content": (
            {
                "serial_number": sbom.get("serialNumber"),
                "spec_version": sbom.get("specVersion"),
                "digest": digest(sbom),
                "coverage": sbom_coverage,
            }
            if sbom
            else None
        ),
        "evidence": sbom is not None,
    }

    sections["2.b"] = {
        "title": "Vulnerability handling and coordinated disclosure policy",
        "content": {"cvd_policy_url": cvd_policy_url} if cvd_policy_url else None,
        "evidence": bool(cvd_policy_url),
    }
    sections["2.c"] = {
        "title": "Secure update distribution",
        "content": {"policy": update_policy} if update_policy else None,
        "evidence": bool(update_policy),
    }
    sections["3"] = {
        "title": "Assessment of cybersecurity risks",
        "content": {"reference": risk_assessment_ref} if risk_assessment_ref else None,
        "evidence": bool(risk_assessment_ref),
    }
    sections["4"] = {
        "title": "Harmonised standards applied",
        "content": {"standards": list(standards)} if standards else None,
        "evidence": bool(standards),
    }
    sections["5"] = {
        "title": "EU declaration of conformity",
        "content": {"reference": declaration_ref} if declaration_ref else None,
        "evidence": bool(declaration_ref),
    }
    sections["6"] = {
        "title": "Reports of tests carried out",
        "content": {"reports": list(test_reports)} if test_reports else None,
        "evidence": bool(test_reports),
    }
    sections["2"] = {
        "title": "Design, development and production processes",
        "content": {
            "covered_by": ["2.a", "2.b", "2.c"],
            "note": (
                "process description is assembled from the SBOM, the disclosure "
                "policy and the update policy; narrative sections remain a "
                "human responsibility"
            ),
        },
        "evidence": all(sections[k]["evidence"] for k in ("2.a", "2.b", "2.c")),
    }

    gaps = []
    for number, title, satisfied_by in ANNEX_VII_ELEMENTS:
        if not sections.get(number, {}).get("evidence"):
            gaps.append(
                {
                    "element": number,
                    "title": title,
                    "missing": satisfied_by,
                }
            )

    # A specific, common, and expensive gap: an SBOM that exists but cannot be
    # matched against a feed satisfies the letter of 2.a and none of its purpose.
    if sbom_coverage and sbom_coverage["matchable_pct"] < 100:
        gaps.append(
            {
                "element": "2.a",
                "title": "Software bill of materials — quality",
                "missing": (
                    f"only {sbom_coverage['matchable_pct']}% of components carry a "
                    "PURL; the remainder cannot be matched against any advisory "
                    "feed, so the SBOM is present but not usable for vulnerability "
                    "monitoring"
                ),
            }
        )

    return {
        "schema": "cra-in-a-box/annex-vii-pack/v1",
        "product_id": product.product_id,
        "generated_at": iso(generated_at),
        "retention_until": product.techdoc_retention_until,
        "retention_basis": (
            "Article 31 — ten years from placing on the market, or the support "
            "period, whichever is longer"
        ),
        "conformity_route": product.conformity_route,
        "sections": sections,
        "gaps": gaps,
        "complete": not gaps,
    }


def render_markdown(pack: dict[str, Any]) -> str:
    """A readable version. The gap list comes first, on purpose."""
    lines: list[str] = []
    content = pack["sections"]["1"]["content"]
    lines.append(f"# Technical documentation — {content['name']}")
    lines.append("")
    lines.append(f"*Annex VII pack generated {pack['generated_at']} · "
                 f"retain until {pack['retention_until']}*")
    lines.append("")
    lines.append(f"**Conformity route:** {pack['conformity_route']}")
    lines.append("")

    if pack["gaps"]:
        lines.append(f"## Gaps — {len(pack['gaps'])} element(s) without evidence")
        lines.append("")
        lines.append("This pack is **incomplete**. The following Annex VII elements "
                     "have no evidence behind them:")
        lines.append("")
        lines.append("| Element | Title | What is missing |")
        lines.append("|---|---|---|")
        for gap in pack["gaps"]:
            lines.append(f"| {gap['element']} | {gap['title']} | {gap['missing']} |")
        lines.append("")
    else:
        lines.append("## Gaps")
        lines.append("")
        lines.append("Every Annex VII element in scope has evidence attached. This "
                     "is a statement of position, not a conformity assessment.")
        lines.append("")

    lines.append("## Sections")
    lines.append("")
    for number, title, _ in ANNEX_VII_ELEMENTS:
        section = pack["sections"].get(number)
        if section is None:
            continue
        mark = "✓" if section["evidence"] else "✗"
        lines.append(f"### {mark} {number} — {title}")
        lines.append("")
        if section["content"] is None:
            lines.append("_No evidence recorded._")
        else:
            for key, value in section["content"].items():
                if isinstance(value, (dict, list)):
                    lines.append(f"- **{key}**: `{value}`")
                else:
                    lines.append(f"- **{key}**: {value}")
        lines.append("")
    return "\n".join(lines)
