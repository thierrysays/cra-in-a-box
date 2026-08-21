"""Article 14 — the tests that matter are about time and about order."""

from __future__ import annotations

from datetime import timedelta

import pytest

from cra_in_a_box.errors import ConfigurationError, ReportingSequenceError
from cra_in_a_box.reporting import Case, Register

EARLY = {
    "notification_type": "actively exploited vulnerability",
    "manufacturer_name": "Example Manufacturer",
    "product_identification": "GEA-100 firmware 2.3.0",
    "title": "Actively exploited heap overflow",
}
NOTIFY = {
    "general_nature": "Heap overflow in the certificate parser, exploited remotely.",
    "corrective_measures_taken": "Management interface restricted to a trusted VLAN.",
    "user_measures": "Restrict the interface and install 2.3.1 when published.",
}
FINAL = {
    "description": "Heap overflow in the OpenSSL certificate parser.",
    "severity": "critical",
    "impact": "Remote code execution on exposed units.",
    "security_update_details": "Firmware 2.3.1, security version 8.",
    "corrective_measure_available_at": "2026-09-19T06:40:00.000Z",
}


def open_case(now, *, trigger="actively_exploited_vulnerability", hours_ago=1):
    return Case(
        case_id="CASE-1",
        trigger=trigger,
        product_id="GEA-100",
        aware_at=now - timedelta(hours=hours_ago),
        aware_by="duty security officer",
        now=now,
    )


# ------------------------------------------------------------------- awareness
def test_awareness_must_be_attributed(now):
    for who in ("", "   ", "unknown", "N/A"):
        with pytest.raises(ConfigurationError):
            Case(case_id="C", trigger="severe_incident", product_id="P",
                 aware_at=now, aware_by=who, now=now)


def test_awareness_cannot_be_in_the_future(now):
    with pytest.raises(ConfigurationError):
        Case(case_id="C", trigger="severe_incident", product_id="P",
             aware_at=now + timedelta(minutes=1), aware_by="soc", now=now)


def test_awareness_cannot_be_amended_once_anything_is_filed(now):
    """The single most tempting move during a late disclosure."""
    case = open_case(now)
    case.file("early_warning", EARLY, now)
    with pytest.raises(ReportingSequenceError) as excinfo:
        case.amend_awareness(now - timedelta(hours=1), "we found an earlier email")
    assert "cannot be amended" in str(excinfo.value)


def test_awareness_may_be_corrected_before_filing_with_a_reason(now):
    case = open_case(now)
    case.amend_awareness(
        now - timedelta(hours=6),
        "SOC handover log shows the alert was seen six hours earlier",
    )
    assert case.due_at("early_warning") == now + timedelta(hours=18)


def test_amending_awareness_needs_a_written_reason(now):
    case = open_case(now)
    with pytest.raises(ConfigurationError):
        case.amend_awareness(now - timedelta(hours=6), "typo")


# -------------------------------------------------------------------- deadlines
def test_the_two_early_clocks_run_from_awareness(now):
    case = open_case(now, hours_ago=2)
    assert case.due_at("early_warning") == now + timedelta(hours=22)
    assert case.due_at("notification") == now + timedelta(hours=70)


def test_vulnerability_final_clock_runs_from_the_corrective_measure(now):
    case = open_case(now)
    assert case.due_at("final_report") is None
    available = now + timedelta(days=3)
    case.record_corrective_measure(available)
    assert case.due_at("final_report") == available + timedelta(days=14)


def test_incident_final_clock_runs_from_the_notification(now):
    case = open_case(now, trigger="severe_incident")
    case.file("early_warning", {**EARLY, "unlawful_or_malicious_suspected": "yes"}, now)
    assert case.due_at("final_report") is None
    filed_at = now + timedelta(hours=40)
    case.file("notification", {
        **NOTIFY,
        "detected_at": "2026-09-15T06:00:00Z",
        "occurred_at": "2026-09-14T23:00:00Z",
        "initial_assessment": "Unauthorised access to the management interface.",
    }, filed_at)
    assert case.due_at("final_report") == filed_at + timedelta(days=30)


def test_a_corrective_measure_cannot_predate_awareness(now):
    case = open_case(now, hours_ago=2)
    with pytest.raises(ConfigurationError):
        case.record_corrective_measure(now - timedelta(days=1))


def test_incident_cases_reject_the_corrective_measure_clock(now):
    case = open_case(now, trigger="severe_incident")
    with pytest.raises(ConfigurationError):
        case.record_corrective_measure(now)


# ----------------------------------------------------------------------- order
def test_stages_are_cumulative(now):
    case = open_case(now)
    with pytest.raises(ReportingSequenceError) as excinfo:
        case.file("notification", NOTIFY, now)
    assert "before early_warning" in str(excinfo.value)


def test_a_stage_cannot_be_filed_twice(now):
    case = open_case(now)
    case.file("early_warning", EARLY, now)
    with pytest.raises(ReportingSequenceError):
        case.file("early_warning", EARLY, now)


def test_final_report_refuses_to_file_before_its_clock_starts(now):
    case = open_case(now)
    case.file("early_warning", EARLY, now)
    case.file("notification", NOTIFY, now + timedelta(hours=40))
    with pytest.raises(ReportingSequenceError) as excinfo:
        case.file("final_report", FINAL, now + timedelta(days=5))
    assert "clock has not started" in str(excinfo.value)


# ------------------------------------------------------------------- payloads
@pytest.mark.parametrize("missing", sorted(EARLY))
def test_early_warning_content_is_mandatory(now, missing):
    case = open_case(now)
    payload = {k: v for k, v in EARLY.items() if k != missing}
    with pytest.raises(ConfigurationError) as excinfo:
        case.file("early_warning", payload, now)
    assert missing in str(excinfo.value)


def test_incident_early_warning_needs_the_malice_question(now):
    case = open_case(now, trigger="severe_incident")
    with pytest.raises(ConfigurationError) as excinfo:
        case.file("early_warning", EARLY, now)
    assert "unlawful_or_malicious_suspected" in str(excinfo.value)


def test_blank_strings_do_not_satisfy_a_required_field(now):
    case = open_case(now)
    with pytest.raises(ConfigurationError):
        case.file("early_warning", {**EARLY, "title": "   "}, now)


def test_vulnerability_final_requires_the_availability_date(now):
    case = open_case(now)
    case.file("early_warning", EARLY, now)
    case.file("notification", NOTIFY, now + timedelta(hours=40))
    case.record_corrective_measure(now + timedelta(days=2))
    payload = {k: v for k, v in FINAL.items() if k != "corrective_measure_available_at"}
    with pytest.raises(ConfigurationError) as excinfo:
        case.file("final_report", payload, now + timedelta(days=4))
    assert "corrective_measure_available_at" in str(excinfo.value)


# ------------------------------------------------------------------- lateness
def test_a_late_filing_is_accepted_and_stamped(now):
    """Refusing a late filing helps nobody; absorbing it silently helps the wrong people."""
    case = open_case(now)
    filed_at = now + timedelta(hours=30)   # aware + 31h, due at aware + 24h
    filing = case.file("early_warning", EARLY, filed_at)
    assert filing.late is True
    assert filing.late_by_minutes == 7 * 60
    assert case.status(filed_at)["breaches"] == 1


def test_status_reports_a_breach_before_anything_is_filed(now):
    case = open_case(now)
    later = now + timedelta(hours=40)
    stages = {s["stage"]: s for s in case.status(later)["stages"]}
    assert stages["early_warning"]["state"] == "BREACHED"
    assert stages["notification"]["state"] == "pending"


def test_a_complete_case_reports_complete(now):
    case = open_case(now)
    case.file("early_warning", EARLY, now)
    case.file("notification", NOTIFY, now + timedelta(hours=40))
    case.record_corrective_measure(now + timedelta(days=2))
    case.file("final_report", FINAL, now + timedelta(days=6))
    status = case.status(now + timedelta(days=6))
    assert status["complete"] is True
    assert status["breaches"] == 0


# ------------------------------------------------------------------ dashboard
def test_dashboard_sorts_imminent_by_time_remaining(now):
    register = Register()
    for index, hours in enumerate([20, 2, 10]):
        register.add(Case(
            case_id=f"CASE-{index}", trigger="actively_exploited_vulnerability",
            product_id="GEA-100", aware_at=now - timedelta(hours=hours),
            aware_by="soc", now=now,
        ))
    board = register.dashboard(now, warn_within_minutes=24 * 60)
    remaining = [row["stage"]["minutes"] for row in board["imminent"]]
    assert remaining == sorted(remaining)
    assert board["counts"]["breached"] == 0


def test_dashboard_separates_breached_from_imminent(now):
    register = Register()
    register.add(Case(case_id="OVER", trigger="severe_incident", product_id="P",
                      aware_at=now - timedelta(hours=30), aware_by="soc", now=now))
    register.add(Case(case_id="SOON", trigger="severe_incident", product_id="P",
                      aware_at=now - timedelta(hours=21), aware_by="soc", now=now))
    board = register.dashboard(now)
    assert board["counts"]["breached"] == 1
    assert board["counts"]["imminent"] == 1
    assert board["breached"][0]["case_id"] == "OVER"


def test_duplicate_case_ids_are_refused(now):
    register = Register()
    register.add(open_case(now))
    with pytest.raises(ConfigurationError):
        register.add(open_case(now))
