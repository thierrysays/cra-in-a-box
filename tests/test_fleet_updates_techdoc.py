"""Support periods, rollback protection, and the Annex VII pack."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from cra_in_a_box.canonical import SigningKey, digest
from cra_in_a_box.errors import (
    ConfigurationError,
    RollbackAttempt,
    SupportPeriodError,
    UpdateRejected,
)
from cra_in_a_box.fleet import Device, Fleet, Product
from cra_in_a_box.techdoc import build_pack, render_markdown
from cra_in_a_box.updates import apply_update, build_update_manifest, verify_update

PURPOSE = "An industrial controller that inspects welds on a production line."


def product(**overrides) -> Product:
    base = dict(
        product_id="P1", name="Product One", manufacturer="M",
        cra_class="default", placed_on_market="2026-01-01T00:00:00Z",
        support_period_end="2031-01-01T00:00:00Z", intended_purpose=PURPOSE,
    )
    return Product(**{**base, **overrides})


# ------------------------------------------------------------- support period
def test_five_years_is_the_floor():
    with pytest.raises(SupportPeriodError) as excinfo:
        product(support_period_end="2029-01-01T00:00:00Z")
    assert "at least 5 years" in str(excinfo.value)


def test_a_shorter_period_is_allowed_when_justified():
    item = product(
        support_period_end="2027-03-01T00:00:00Z",
        shorter_support_justification=(
            "Expected lifetime is 14 months; the node is a consumable."
        ),
    )
    assert item.support_period_end.startswith("2027")


def test_support_cannot_end_before_it_starts():
    with pytest.raises(SupportPeriodError):
        product(support_period_end="2025-01-01T00:00:00Z",
                shorter_support_justification="anything")


def test_exactly_five_calendar_years_is_accepted():
    """Leap years must not turn a compliant period into a breach."""
    assert product(
        placed_on_market="2024-02-29T00:00:00Z",
        support_period_end="2029-02-28T00:00:00Z",
        shorter_support_justification="one day short of five calendar years",
    )
    assert product(
        placed_on_market="2026-01-01T00:00:00Z",
        support_period_end="2031-01-01T00:00:00Z",
    )


def test_intended_purpose_must_be_substantive():
    with pytest.raises(ConfigurationError) as excinfo:
        product(intended_purpose="a thing")
    assert "risk assessment" in str(excinfo.value)


def test_unknown_cra_class_is_refused():
    with pytest.raises(ConfigurationError):
        product(cra_class="quite-important")


def test_retention_is_ten_years_or_the_support_period():
    short = product()
    assert short.techdoc_retention_until.startswith("2036")
    long_support = product(support_period_end="2040-01-01T00:00:00Z")
    assert long_support.techdoc_retention_until.startswith("2040")


def test_conformity_route_follows_the_class():
    assert "self-assessment" in product().conformity_route
    assert "third-party" in product(cra_class="important-class-ii").conformity_route
    assert "certification" in product(cra_class="critical").conformity_route


# --------------------------------------------------------------------- fleet
def test_a_device_without_a_known_product_is_refused():
    with pytest.raises(ConfigurationError) as excinfo:
        Fleet([product()], [Device(device_id="D1", product_id="GHOST",
                                   firmware_version="1", security_version=1,
                                   deployed_at="2026-02-01T00:00:00Z")])
    assert "unattributable" in str(excinfo.value)


def test_duplicate_device_ids_are_refused():
    device = Device(device_id="D1", product_id="P1", firmware_version="1",
                    security_version=1, deployed_at="2026-02-01T00:00:00Z")
    with pytest.raises(ConfigurationError):
        Fleet([product()], [device, device])


def test_support_report_counts_devices_behind_the_date(fleet):
    now = datetime(2026, 9, 15, tzinfo=timezone.utc)
    report = fleet.support_report(now, horizon_days=365)
    expiring = {row["product_id"]: row for row in report["expiring"]}
    assert "GEA-10" in expiring
    assert expiring["GEA-10"]["devices"] == 12
    assert report["devices_expiring"] == 12
    assert report["devices_out_of_support"] == 0


def test_support_report_moves_products_to_expired(fleet):
    later = datetime(2027, 6, 1, tzinfo=timezone.utc)
    report = fleet.support_report(later)
    assert [row["product_id"] for row in report["expired"]] == ["GEA-10"]
    assert report["devices_out_of_support"] == 12


def test_fleet_round_trips(fleet):
    restored = Fleet.from_document(fleet.to_document())
    assert len(restored.devices) == len(fleet.devices)
    assert restored.firmware_versions("GEA-100") == {"2.3.0", "2.2.1"}


# -------------------------------------------------------------------- updates
def manifest_for(artifact, key, *, security_version=8, to_version="2.0.0", **kw):
    return build_update_manifest(
        product_id="P1", to_version=to_version, security_version=security_version,
        artifact_path=artifact, released_at=datetime(2026, 9, 17, tzinfo=timezone.utc),
        key=key, sbom_digest=digest({"sbom": True}),
        changelog="Fixes CVE-2026-31337 by updating OpenSSL.", **kw
    )


def test_a_valid_update_is_accepted(artifact, key, public_keys):
    manifest = manifest_for(artifact, key)
    decision = verify_update(manifest, public_keys=public_keys,
                             current_version="1.9.0", current_security_version=7,
                             product_id="P1", artifact_path=artifact)
    assert decision.accepted, decision.reasons
    state = apply_update(decision, current_security_version=7)
    assert state == {"firmware_version": "2.0.0", "security_version": 8}


def test_rollback_is_refused_even_though_the_signature_is_valid(artifact, key, public_keys):
    """The whole point: every old build was signed by you, including the bad one."""
    manifest = manifest_for(artifact, key, security_version=6, to_version="1.8.0")
    decision = verify_update(manifest, public_keys=public_keys,
                             current_version="2.0.0", current_security_version=8,
                             product_id="P1", artifact_path=artifact)
    assert not decision.accepted
    assert any("rollback refused" in r for r in decision.reasons)
    with pytest.raises(RollbackAttempt):
        apply_update(decision, current_security_version=8)


def test_reflashing_the_same_security_version_is_allowed(artifact, key, public_keys):
    manifest = manifest_for(artifact, key, security_version=8)
    decision = verify_update(manifest, public_keys=public_keys,
                             current_version="2.0.0", current_security_version=8,
                             product_id="P1", artifact_path=artifact)
    assert decision.accepted


def test_a_tampered_manifest_fails_the_signature(artifact, key, public_keys):
    manifest = manifest_for(artifact, key)
    manifest["security_version"] = 99
    decision = verify_update(manifest, public_keys=public_keys,
                             current_version="1.9.0", current_security_version=7,
                             product_id="P1", artifact_path=artifact)
    assert not decision.accepted
    assert any("does not verify" in r for r in decision.reasons)


def test_a_manifest_signed_by_an_unknown_key_is_refused(artifact, key):
    manifest = manifest_for(artifact, key)
    stranger = SigningKey.generate("someone-else")
    decision = verify_update(manifest, public_keys={stranger.key_id: stranger.public_key_b64},
                             current_version="1.9.0", current_security_version=7,
                             product_id="P1", artifact_path=artifact)
    assert not decision.accepted
    assert any("unknown signing key" in r for r in decision.reasons)


def test_wrong_product_is_refused(artifact, key, public_keys):
    decision = verify_update(manifest_for(artifact, key), public_keys=public_keys,
                             current_version="1.9.0", current_security_version=7,
                             product_id="P2", artifact_path=artifact)
    assert not decision.accepted
    assert any("targets product" in r for r in decision.reasons)


def test_artefact_mismatch_is_refused(artifact, key, public_keys, tmp_path):
    other = tmp_path / "other.bin"
    other.write_bytes(b"a different firmware image entirely")
    decision = verify_update(manifest_for(artifact, key), public_keys=public_keys,
                             current_version="1.9.0", current_security_version=7,
                             product_id="P1", artifact_path=str(other))
    assert not decision.accepted
    assert any("digest mismatch" in r for r in decision.reasons)
    with pytest.raises(UpdateRejected):
        apply_update(decision, current_security_version=7)


def test_an_unchecked_artefact_is_a_failure_not_a_skip(artifact, key, public_keys):
    decision = verify_update(manifest_for(artifact, key), public_keys=public_keys,
                             current_version="1.9.0", current_security_version=7,
                             product_id="P1")
    assert not decision.accepted
    assert any("could not be checked" in r for r in decision.reasons)


def test_a_manifest_without_an_sbom_is_refused(artifact, key, public_keys):
    manifest = build_update_manifest(
        product_id="P1", to_version="2.0.0", security_version=8,
        artifact_path=artifact, released_at=datetime(2026, 9, 17, tzinfo=timezone.utc),
        key=key, changelog="No SBOM bound to this build.",
    )
    decision = verify_update(manifest, public_keys=public_keys,
                             current_version="1.9.0", current_security_version=7,
                             product_id="P1", artifact_path=artifact)
    assert not decision.accepted
    assert any("does not bind an SBOM" in r for r in decision.reasons)


def test_an_update_without_a_changelog_cannot_be_built(artifact, key):
    with pytest.raises(ConfigurationError) as excinfo:
        build_update_manifest(
            product_id="P1", to_version="2.0.0", security_version=8,
            artifact_path=artifact,
            released_at=datetime(2026, 9, 17, tzinfo=timezone.utc),
            key=key, changelog="   ",
        )
    assert "changelog" in str(excinfo.value)


def test_applies_to_restricts_the_source_version(artifact, key, public_keys):
    manifest = manifest_for(artifact, key, applies_to=("1.9.0",))
    ok = verify_update(manifest, public_keys=public_keys, current_version="1.9.0",
                       current_security_version=7, product_id="P1",
                       artifact_path=artifact)
    assert ok.accepted
    refused = verify_update(manifest, public_keys=public_keys, current_version="1.7.0",
                            current_security_version=7, product_id="P1",
                            artifact_path=artifact)
    assert not refused.accepted


# -------------------------------------------------------------------- techdoc
def test_pack_lists_its_gaps_rather_than_papering_over_them(patched_sbom, now):
    pack = build_pack(product=product(), generated_at=now, sbom=patched_sbom,
                      device_count=4, firmware_versions=("2.3.1",))
    elements = {gap["element"] for gap in pack["gaps"]}
    assert {"2.b", "2.c", "3", "5", "6"} <= elements
    assert pack["complete"] is False


def test_a_present_but_unmatchable_sbom_is_still_a_gap(sbom, now):
    """Satisfying the letter of 2.a and none of its purpose."""
    pack = build_pack(
        product=product(), generated_at=now, sbom=sbom, device_count=1,
        cvd_policy_url="https://example.invalid/disclosure",
        update_policy="Signed manifests with rollback protection.",
        risk_assessment_ref="RA-2026-01", standards=("EN 18031-1:2024",),
        declaration_ref="DoC-2026-01", test_reports=("TR-01",),
    )
    quality = [g for g in pack["gaps"] if "quality" in g["title"]]
    assert quality, "an SBOM below 100% matchable must be reported as a gap"
    assert "cannot be matched" in quality[0]["missing"]


def test_a_complete_pack_reports_complete(now):
    from cra_in_a_box.sbom import Component, build_sbom

    clean = build_sbom(
        product_id="P1", product_name="Product One", manufacturer="M",
        firmware_version="1.0",
        components=[Component(name="zlib", version="1.3", purl="pkg:deb/debian/zlib@1.3",
                              licenses=("Zlib",), supplier="zlib", depth=1),
                    Component(name="openssl", version="3.0.15",
                              purl="pkg:deb/debian/openssl@3.0.15",
                              licenses=("Apache-2.0",), supplier="OpenSSL", depth=2)],
        generated_at=now,
    )
    pack = build_pack(
        product=product(), generated_at=now, sbom=clean, device_count=1,
        cvd_policy_url="https://example.invalid/disclosure",
        update_policy="Signed manifests with rollback protection.",
        risk_assessment_ref="RA-2026-01", standards=("EN 18031-1:2024",),
        declaration_ref="DoC-2026-01", test_reports=("TR-01",),
    )
    assert pack["gaps"] == []
    assert pack["complete"] is True


def test_markdown_puts_the_gaps_first(patched_sbom, now):
    pack = build_pack(product=product(), generated_at=now, sbom=patched_sbom,
                      device_count=4)
    text = render_markdown(pack)
    assert text.index("## Gaps") < text.index("## Sections")
    assert "incomplete" in text
    assert "retain until" in text
