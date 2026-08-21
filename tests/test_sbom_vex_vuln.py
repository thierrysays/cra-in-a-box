"""SBOM, VEX, and the scanner.

The theme: an SBOM that cannot be matched, a VEX statement that cannot be
audited, and a scanner that cannot tell you which finding has a legal deadline
are three ways of producing paperwork instead of security.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from cra_in_a_box.errors import ConfigurationError, SbomInvalid, VexInvalid
from cra_in_a_box.sbom import Component, build_sbom, coverage, diff_sboms, validate_sbom
from cra_in_a_box.vex import VexDocument, VexStatement
from cra_in_a_box.vuln import compare_versions, purl_base, scan
from cra_in_a_box.vuln.feed import (
    Advisory,
    AdvisoryFeed,
    AffectedRange,
    VersionUnorderable,
)


# ---------------------------------------------------------------------- SBOM
def test_sbom_is_valid_cyclonedx(sbom):
    validate_sbom(sbom)
    assert sbom["specVersion"] == "1.6"
    assert sbom["metadata"]["component"]["type"] == "firmware"
    assert sbom["serialNumber"].startswith("urn:uuid:")


def test_sbom_is_reproducible(now):
    from cra_in_a_box.demo import demo_components

    args = dict(
        product_id="GEA-100", product_name="X", manufacturer="M",
        firmware_version="2.3.0", generated_at=now,
    )
    first = build_sbom(components=demo_components(), **args)
    second = build_sbom(components=demo_components(), **args)
    assert first == second
    assert first["serialNumber"] == second["serialNumber"]


def test_serial_number_changes_with_content(sbom, patched_sbom):
    assert sbom["serialNumber"] != patched_sbom["serialNumber"]


def test_empty_sbom_is_refused():
    with pytest.raises(SbomInvalid) as excinfo:
        build_sbom(product_id="P", product_name="P", manufacturer="M",
                   firmware_version="1", components=[],
                   generated_at=__import__("datetime").datetime.now(
                       __import__("datetime").timezone.utc))
    assert "no components" in str(excinfo.value)


def test_duplicate_components_are_refused(now):
    component = Component(name="zlib", version="1.2.13", purl="pkg:deb/debian/zlib@1.2.13")
    with pytest.raises(SbomInvalid):
        build_sbom(product_id="P", product_name="P", manufacturer="M",
                   firmware_version="1", components=[component, component],
                   generated_at=now)


@pytest.mark.parametrize(
    "kwargs, expected",
    [
        ({"name": "", "version": "1"}, "name must not be empty"),
        ({"name": "x", "version": ""}, "version must not be empty"),
        ({"name": "x", "version": "1", "type": "widget"}, "not a CycloneDX"),
        ({"name": "x", "version": "1", "depth": 0}, "depth starts at 1"),
        ({"name": "x", "version": "1", "sha256": "deadbeef"}, "sha256:<hex>"),
    ],
)
def test_component_validation(kwargs, expected):
    with pytest.raises(ConfigurationError) as excinfo:
        Component(**kwargs)
    assert expected in str(excinfo.value)


def test_coverage_names_the_component_that_cannot_be_matched(sbom):
    report = coverage(sbom)
    assert report["matchable_pct"] < 100
    assert any("no PURL" in f for f in report["findings"])
    assert report["max_depth"] == 2


def test_coverage_flags_an_sbom_that_stops_at_the_annex_floor(now):
    flat = [
        Component(name=f"lib{i}", version="1.0", purl=f"pkg:generic/lib{i}@1.0",
                  licenses=("MIT",), depth=1)
        for i in range(5)
    ]
    document = build_sbom(product_id="P", product_name="P", manufacturer="M",
                          firmware_version="1", components=flat, generated_at=now)
    findings = coverage(document)["findings"]
    assert any("top-level" in f for f in findings)


def test_diff_reports_the_version_change(sbom, patched_sbom):
    result = diff_sboms(sbom, patched_sbom)
    changed = {row["component"]: (row["from"], row["to"]) for row in result["changed"]}
    assert "pkg:deb/debian/openssl" in changed
    assert changed["pkg:deb/debian/openssl"] == ("3.0.11", "3.0.15")
    assert result["added"] == []
    assert result["removed"] == []


# ----------------------------------------------------------------------- VEX
def test_not_affected_requires_a_justification_from_the_closed_list(now):
    from cra_in_a_box.clock import iso

    with pytest.raises(VexInvalid) as excinfo:
        VexStatement(vulnerability="CVE-1", products=("P",), status="not_affected",
                     timestamp=iso(now), author="a.person",
                     justification="we looked at it and it's fine")
    assert "requires a justification" in str(excinfo.value)


def test_execute_path_claims_need_an_impact_statement(now):
    from cra_in_a_box.clock import iso

    with pytest.raises(VexInvalid) as excinfo:
        VexStatement(vulnerability="CVE-1", products=("P",), status="not_affected",
                     timestamp=iso(now), author="a.person",
                     justification="vulnerable_code_not_in_execute_path")
    assert "how that was established" in str(excinfo.value)


def test_affected_requires_an_action_statement(now):
    from cra_in_a_box.clock import iso

    with pytest.raises(VexInvalid) as excinfo:
        VexStatement(vulnerability="CVE-1", products=("P",), status="affected",
                     timestamp=iso(now), author="a.person")
    assert "action statement" in str(excinfo.value)


def test_every_statement_needs_an_author(now):
    from cra_in_a_box.clock import iso

    with pytest.raises(VexInvalid) as excinfo:
        VexStatement(vulnerability="CVE-1", products=("P",), status="fixed",
                     timestamp=iso(now), author="")
    assert "author" in str(excinfo.value)


def test_a_justification_on_a_non_dismissal_is_refused(now):
    from cra_in_a_box.clock import iso

    with pytest.raises(VexInvalid):
        VexStatement(vulnerability="CVE-1", products=("P",), status="fixed",
                     timestamp=iso(now), author="a.person",
                     justification="component_not_present")


def test_later_statements_supersede_earlier_ones(now):
    from cra_in_a_box.clock import iso

    old = VexStatement(vulnerability="CVE-1", products=("P",), status="under_investigation",
                       timestamp=iso(now - timedelta(days=10)), author="a.person")
    new = VexStatement(vulnerability="CVE-1", products=("P",), status="not_affected",
                       timestamp=iso(now), author="a.person",
                       justification="component_not_present")
    document = VexDocument([old, new])
    assert document.resolve("CVE-1", "P").status == "not_affected"
    assert VexDocument([new, old]).resolve("CVE-1", "P").status == "not_affected"


def test_wildcard_products_are_covered(now):
    from cra_in_a_box.clock import iso

    statement = VexStatement(vulnerability="CVE-1", products=("*",), status="fixed",
                             timestamp=iso(now), author="a.person")
    assert VexDocument([statement]).resolve("CVE-1", "anything") is not None


def test_audit_finds_the_statement_that_rotted(vex, now):
    """``under_investigation`` is honest on day one and a euphemism on day ninety."""
    report = vex.audit(now, stale_days=90)
    assert len(report["stale"]) == 1
    assert report["stale"][0]["vulnerability"] == "CVE-2026-20002"
    assert report["stale"][0]["age_days"] > 90
    assert report["by_status"]["not_affected"] == 3


def test_vex_round_trips_through_a_document(vex, now):
    document = vex.to_document(generated_at=now, doc_id="urn:vex:test")
    restored = VexDocument.from_document(document)
    assert len(restored.statements) == len(vex.statements)
    assert restored.resolve("CVE-2026-20003", "GEA-100").status == "not_affected"


# ------------------------------------------------------------------- versions
@pytest.mark.parametrize(
    "left, right, expected",
    [
        ("1.2.3", "1.2.3", 0),
        ("1.2.3", "1.2.4", -1),
        ("1.10.0", "1.9.0", 1),
        ("2.0", "2.0.0", 0),
        ("1.2", "1.2.1", -1),
        ("v3.0.11", "3.0.15", -1),
        ("1.0.0-rc1", "1.0.0", -1),
        ("1.0.0-alpha", "1.0.0-beta", -1),
        ("3.0.11", "3.0.9", 1),
    ],
)
def test_version_comparison(left, right, expected):
    assert compare_versions(left, right) == expected


def test_unorderable_versions_raise_rather_than_guess():
    with pytest.raises(VersionUnorderable):
        compare_versions("1.2.0", "1.2.final")


def test_purl_base_strips_version_and_qualifiers():
    assert purl_base("pkg:pypi/x@1.2?arch=arm64#sub") == "pkg:pypi/x"


# --------------------------------------------------------------------- scanner
def test_scan_finds_the_exploited_vulnerability(sbom, feed, fleet, now):
    result = scan(sboms={"GEA-100@2.3.0": sbom}, feed=feed, fleet=fleet, now=now)
    assert result["counts"]["raw"] == 6
    assert result["counts"]["reportable"] == 1
    assert result["reportable"][0]["advisory_id"] == "CVE-2026-31337"
    assert result["reportable"][0]["device_count"] == 3


def test_vex_reduces_the_work_queue_without_touching_the_deadline(sbom, feed, fleet, vex, now):
    raw = scan(sboms={"GEA-100@2.3.0": sbom}, feed=feed, fleet=fleet, now=now)
    triaged = scan(sboms={"GEA-100@2.3.0": sbom}, feed=feed, fleet=fleet, vex=vex, now=now)
    assert triaged["counts"]["actionable"] < raw["counts"]["actionable"]
    assert triaged["counts"]["suppressed_by_vex"] == 3
    # The reportable count must not move: a dismissal cannot remove a legal deadline
    # unless the dismissal itself says 'not_affected', which none of these do.
    assert triaged["counts"]["reportable"] == raw["counts"]["reportable"]


def test_under_investigation_does_not_suppress(sbom, feed, fleet, vex, now):
    triaged = scan(sboms={"GEA-100@2.3.0": sbom}, feed=feed, fleet=fleet, vex=vex, now=now)
    ids = {f["advisory_id"] for f in triaged["actionable"]}
    assert "CVE-2026-20002" in ids


def test_patched_build_clears_the_exploited_finding(patched_sbom, feed, fleet, now):
    result = scan(sboms={"GEA-100@2.3.1": patched_sbom}, feed=feed, fleet=fleet, now=now)
    assert result["counts"]["reportable"] == 0


def test_components_without_a_purl_are_not_silently_matched(now, feed, fleet):
    document = build_sbom(
        product_id="P", product_name="P", manufacturer="M", firmware_version="1",
        components=[Component(name="openssl", version="3.0.11")],  # no purl
        generated_at=now,
    )
    result = scan(sboms={"P@1": document}, feed=feed, fleet=fleet, now=now)
    assert result["counts"]["raw"] == 0


def test_unorderable_version_counts_as_actionable_and_is_flagged(now, fleet):
    feed = AdvisoryFeed([
        Advisory(
            id="CVE-X", summary="s", severity="high", published="2026-01-01T00:00:00Z",
            affects=(AffectedRange(purl="pkg:generic/odd", introduced="1.0",
                                   fixed="1.2.final"),),
        )
    ])
    document = build_sbom(
        product_id="P", product_name="P", manufacturer="M", firmware_version="1",
        components=[Component(name="odd", version="1.2.0",
                              purl="pkg:generic/odd@1.2.0")],
        generated_at=now,
    )
    result = scan(sboms={"P@1": document}, feed=feed, fleet=fleet, now=now)
    assert result["counts"]["needs_manual_review"] == 1
    assert result["counts"]["actionable"] == 1


def test_explicit_version_lists_are_honoured(now):
    feed = AdvisoryFeed([
        Advisory(id="CVE-Y", summary="s", severity="low",
                 published="2026-01-01T00:00:00Z",
                 affects=(AffectedRange(purl="pkg:generic/lib",
                                        versions=("1.0", "1.1")),))
    ])
    hit = build_sbom(product_id="P", product_name="P", manufacturer="M",
                     firmware_version="1",
                     components=[Component(name="lib", version="1.1",
                                           purl="pkg:generic/lib@1.1")],
                     generated_at=now)
    miss = build_sbom(product_id="P", product_name="P", manufacturer="M",
                      firmware_version="2",
                      components=[Component(name="lib", version="1.2",
                                            purl="pkg:generic/lib@1.2")],
                      generated_at=now)
    assert scan(sboms={"P@1": hit}, feed=feed, now=now)["counts"]["raw"] == 1
    assert scan(sboms={"P@2": miss}, feed=feed, now=now)["counts"]["raw"] == 0


def test_duplicate_advisory_ids_are_refused():
    advisory = Advisory(id="CVE-Z", summary="s", severity="low",
                        published="2026-01-01T00:00:00Z",
                        affects=(AffectedRange(purl="pkg:generic/a"),))
    with pytest.raises(ConfigurationError):
        AdvisoryFeed([advisory, advisory])
