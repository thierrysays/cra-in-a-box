"""Adversarial suite: attacks the obligations rather than exercising them.

The rest of the suite asks whether the chain produces the right artefact. This
file asks whether a deadline can be made to disappear — by backdating awareness
after a filing, skipping a stage, overwriting a filed one, rolling a device back
to a vulnerable build, transplanting a signature between manifests, or shipping
an artefact the manifest does not bind.

Every test here is a refusal that must hold on 11 September 2026.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

import pytest

from cra_in_a_box.canonical import SigningKey
from cra_in_a_box.clock import iso
from cra_in_a_box.errors import ConfigurationError, ReportingSequenceError
from cra_in_a_box.purl import purl_base
from cra_in_a_box.reporting.article14 import Case
from cra_in_a_box.updates.manifest import build_update_manifest, verify_update
from cra_in_a_box.vuln.feed import VersionUnorderable, compare_versions

NOW = datetime(2026, 9, 15, 8, 40, 0, tzinfo=timezone.utc)
AWARE = NOW - timedelta(hours=2)


EW = {
    "notification_type": "actively_exploited_vulnerability",
    "manufacturer_name": "Atelier Lacretelle",
    "product_identification": "GEA-100",
    "title": "Actively exploited flaw in the update path",
}


def _case(**kw):
    base = {"case_id": "CASE-X", "trigger": "actively_exploited_vulnerability",
            "product_id": "GEA-100", "aware_at": AWARE, "aware_by": "A. Named",
            "now": NOW}
    base.update(kw)
    return Case(**base)


# ------------------------------------------------- Article 14: the clock rules

def test_D1_awareness_cannot_be_backdated_after_a_filing(now=NOW):
    c = _case()
    c.file("early_warning", EW, now=NOW)
    with pytest.raises(ReportingSequenceError):
        c.amend_awareness(AWARE - timedelta(days=3), "we found it earlier than logged")


def test_D2_awareness_cannot_be_set_in_the_future():
    with pytest.raises(ConfigurationError):
        _case(aware_at=NOW + timedelta(hours=1))


def test_D3_unattributed_awareness_is_refused():
    for who in ("", "   ", "unknown", "N/A"):
        with pytest.raises(ConfigurationError):
            _case(aware_by=who)


def test_D4_stages_cannot_be_skipped():
    c = _case()
    with pytest.raises(ReportingSequenceError):
        c.file("notification", EW, now=NOW)


def test_D5_a_filed_stage_cannot_be_overwritten():
    c = _case()
    c.file("early_warning", EW, now=NOW)
    with pytest.raises(ReportingSequenceError):
        c.file("early_warning", EW, now=NOW)


def test_D6_a_late_filing_is_accepted_and_stamped_never_silently_absorbed():
    c = _case()
    late = AWARE + timedelta(hours=30)          # 24h deadline blown by 6h
    f = c.file("early_warning", EW, now=late)
    rec = f.to_record() if hasattr(f, "to_record") else f
    late_by = getattr(f, "late_by_minutes", None)
    assert late_by and late_by > 0, f"late filing not stamped: {rec}"


def test_D7_corrective_measure_cannot_predate_awareness():
    c = _case()
    with pytest.raises(ConfigurationError):
        c.record_corrective_measure(AWARE - timedelta(days=1))


# ------------------------------------------------------ updates: anti-rollback

def _manifest(tmp_path, key, *, version, secver):
    art = tmp_path / f"fw-{version}.bin"
    art.write_bytes(b"firmware-" + version.encode())
    return build_update_manifest(
        product_id="GEA-100", to_version=version, security_version=secver,
        artifact_path=str(art), key=key, released_at=NOW,
        changelog="Fixes the update-path flaw.",
        sbom_digest="sha256:" + "ab" * 32,
    ), str(art)


def test_E1_lower_security_version_raises_RollbackAttempt(tmp_path, key, public_keys):
    m, art = _manifest(tmp_path, key, version="2.2.1", secver=6)
    d = verify_update(m, public_keys=public_keys, current_version="2.3.1",
                      current_security_version=8, product_id="GEA-100",
                      artifact_path=art)
    assert not d.accepted


def test_E2_equal_security_version_is_allowed(tmp_path, key, public_keys):
    m, art = _manifest(tmp_path, key, version="2.3.2", secver=8)
    d = verify_update(m, public_keys=public_keys, current_version="2.3.1",
                      current_security_version=8, product_id="GEA-100",
                      artifact_path=art)
    assert d.accepted, d.reasons


def test_E3_tampered_artifact_is_refused(tmp_path, key, public_keys):
    m, art = _manifest(tmp_path, key, version="2.3.2", secver=9)
    with open(art, "wb") as fh:
        fh.write(b"malicious-payload")
    d = verify_update(m, public_keys=public_keys, current_version="2.3.1",
                      current_security_version=8, product_id="GEA-100",
                      artifact_path=art)
    assert not d.accepted


def test_E4_tampered_manifest_field_breaks_the_signature(tmp_path, key, public_keys):
    m, art = _manifest(tmp_path, key, version="2.3.2", secver=9)
    evil = copy.deepcopy(m)
    evil["security_version"] = 99
    d = verify_update(evil, public_keys=public_keys, current_version="2.3.1",
                      current_security_version=8, product_id="GEA-100",
                      artifact_path=art)
    assert not d.accepted


def test_E5_manifest_for_another_product_is_refused(tmp_path, key, public_keys):
    m, art = _manifest(tmp_path, key, version="2.3.2", secver=9)
    d = verify_update(m, public_keys=public_keys, current_version="2.3.1",
                      current_security_version=8, product_id="GEA-999",
                      artifact_path=art)
    assert not d.accepted


def test_E6_unknown_signing_key_is_refused(tmp_path, key):
    m, art = _manifest(tmp_path, key, version="2.3.2", secver=9)
    rogue = SigningKey.generate("rogue")
    d = verify_update(m, public_keys={rogue.key_id: rogue.public_key_b64},
                      current_version="2.3.1", current_security_version=8,
                      product_id="GEA-100", artifact_path=art)
    assert not d.accepted


def test_E7_signature_cannot_be_transplanted_between_manifests(tmp_path, key, public_keys):
    a, _ = _manifest(tmp_path, key, version="2.3.2", secver=9)
    b, art_b = _manifest(tmp_path, key, version="2.4.0", secver=10)
    forged = copy.deepcopy(b)
    forged["signature"] = a["signature"]
    d = verify_update(forged, public_keys=public_keys, current_version="2.3.1",
                      current_security_version=8, product_id="GEA-100",
                      artifact_path=art_b)
    assert not d.accepted


# ------------------------------------------------------- version comparison

def test_F1_trailing_zeros_are_equal():
    assert compare_versions("2.0", "2.0.0") == 0
    assert compare_versions("1.2.0.0", "1.2") == 0


def test_F2_prereleases_sort_below_their_release():
    assert compare_versions("1.0.0-rc1", "1.0.0") < 0
    assert compare_versions("1.0.0-alpha", "1.0.0-beta") < 0


def test_F3_unorderable_versions_raise_rather_than_guess():
    with pytest.raises(VersionUnorderable):
        compare_versions("not-a-version", "1.0.0")


# ----------------------------------------------------------------- purl trap

def test_G1_purl_identity_excludes_the_version():
    assert purl_base("pkg:deb/debian/openssl@3.0.11") == purl_base(
        "pkg:deb/debian/openssl@3.0.14")


def test_G2_purl_identity_still_separates_different_packages():
    assert purl_base("pkg:deb/debian/openssl@3.0.11") != purl_base(
        "pkg:deb/debian/openssh@3.0.11")


def test_G3_qualifiers_and_subpath_do_not_split_identity():
    a = purl_base("pkg:deb/debian/openssl@3.0.11?arch=amd64")
    b = purl_base("pkg:deb/debian/openssl@3.0.14?arch=arm64")
    assert a == b


# ---------------------------------------------- Article 14(4)(c): one month

def test_H1_add_months_is_a_calendar_month_not_thirty_days():
    """Regulation 1182/71 Art. 3(2)(c): a month runs to the corresponding day."""
    from cra_in_a_box.clock import add_months
    d = datetime(2026, 1, 31, 9, 0, tzinfo=timezone.utc)
    # 31 January + one month is the last day of February, not 2 March.
    assert add_months(d, 1) == datetime(2026, 2, 28, 9, 0, tzinfo=timezone.utc)
    assert add_months(d, 1) != d + timedelta(days=30)


def test_H2_add_months_clamps_into_a_leap_february():
    from cra_in_a_box.clock import add_months
    d = datetime(2028, 1, 31, 9, 0, tzinfo=timezone.utc)
    assert add_months(d, 1) == datetime(2028, 2, 29, 9, 0, tzinfo=timezone.utc)


def test_H3_add_months_crosses_a_year_boundary():
    from cra_in_a_box.clock import add_months
    d = datetime(2026, 12, 15, 9, 0, tzinfo=timezone.utc)
    assert add_months(d, 1) == datetime(2027, 1, 15, 9, 0, tzinfo=timezone.utc)


def test_H4_incident_final_report_is_due_a_calendar_month_after_notification():
    """The deadline the thirty-day approximation used to give away."""
    from cra_in_a_box.clock import add_months
    aware = datetime(2026, 1, 30, 8, 0, tzinfo=timezone.utc)
    now = aware
    c = Case(case_id="CASE-INC", trigger="severe_incident", product_id="GEA-100",
             aware_at=aware, aware_by="A. Named", now=now)
    ew = dict(EW)
    ew["notification_type"] = "severe_incident"
    ew["unlawful_or_malicious_suspected"] = False
    c.file("early_warning", ew, now=aware + timedelta(hours=1))

    filed_at = aware + timedelta(hours=40)
    c.file("notification", {
        "general_nature": "x" * 40, "corrective_measures_taken": "y" * 40,
        "user_measures": "z" * 40, "detected_at": iso(aware),
        "occurred_at": iso(aware), "initial_assessment": "w" * 40,
    }, now=filed_at)

    due = c.due_at("final_report")
    assert due == add_months(filed_at, 1)
    assert due != filed_at + timedelta(days=30), (
        "a calendar month and thirty days must not coincide here")
