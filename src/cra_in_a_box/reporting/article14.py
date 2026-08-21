"""Article 14 — the clock that starts on 11 September 2026.

From that date a manufacturer must notify **ENISA and the coordinating CSIRT
simultaneously, through a single reporting entry point**, in three stages:

| Stage | Deadline | Trigger of the clock |
|---|---|---|
| Early warning | **24 hours** | becoming aware |
| Notification | **72 hours** | becoming aware |
| Final report — vulnerability | **14 days** | a corrective or mitigating measure becoming available |
| Final report — severe incident | **1 month** | the 72-hour notification |

Three design commitments, each of which exists because of a specific way this
obligation is failed in practice.

**Awareness is an organisational fact, and it is immutable here.** The 24-hour
clock does not start when engineering confirms the finding; it starts when the
organisation became aware. A case therefore records *who* became aware and
*when*, refuses a future timestamp, and refuses to have that timestamp amended
once any filing exists. Backdating awareness is the single most tempting move
available during a late disclosure, so the tool declines to help.

**Stages are ordered and single-use.** Filing a notification before an early
warning is a sequence error, not a shortcut. Filing the same stage twice is a
sequence error too — corrections belong in the next stage or in a supplementary
filing, both of which leave the original in place.

**Lateness is recorded, never silently absorbed.** A filing after its deadline is
accepted — refusing it would help nobody — and stamped ``late`` with the overrun
in minutes. A register that quietly accepts late filings produces a compliance
report that says everything was fine.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Iterable

from ..clock import add_months, iso, parse_iso
from ..errors import ConfigurationError, ReportingSequenceError

TRIGGERS = ("actively_exploited_vulnerability", "severe_incident")
STAGES = ("early_warning", "notification", "final_report")

EARLY_WARNING_HOURS = 24
NOTIFICATION_HOURS = 72
FINAL_VULNERABILITY_DAYS = 14
#: Article 14(4)(c) says "one month", not thirty days. A calendar month is what
#: Regulation (EEC, Euratom) No 1182/71 Article 3(2)(c) defines, and the two
#: differ by up to three days — on a deadline whose breach is itself reportable.
#: See :func:`cra_in_a_box.clock.add_months`.
FINAL_INCIDENT_MONTHS = 1

RECIPIENTS = ("ENISA", "coordinating CSIRT")

#: Article 14(1)(a) / 14(4)(a) — content of the early warning.
EARLY_WARNING_FIELDS = (
    "notification_type",
    "manufacturer_name",
    "product_identification",
    "title",
)
#: Additional field required when the trigger is a severe incident.
INCIDENT_EARLY_WARNING_FIELDS = ("unlawful_or_malicious_suspected",)

#: Article 14(1)(b) / 14(4)(b) — the first substantive filing.
NOTIFICATION_FIELDS = (
    "general_nature",
    "corrective_measures_taken",
    "user_measures",
)
INCIDENT_NOTIFICATION_FIELDS = (
    "detected_at",
    "occurred_at",
    "initial_assessment",
)

#: Article 14(1)(c) / 14(4)(c) — the final report.
FINAL_FIELDS = (
    "description",
    "severity",
    "impact",
    "security_update_details",
)
VULNERABILITY_FINAL_FIELDS = ("corrective_measure_available_at",)
INCIDENT_FINAL_FIELDS = ("root_cause", "ongoing_mitigations")


def _require_fields(stage: str, payload: dict[str, Any], fields: Iterable[str]) -> None:
    missing = [
        f for f in fields
        if f not in payload
        or payload[f] is None
        or (isinstance(payload[f], str) and not payload[f].strip())
    ]
    if missing:
        raise ConfigurationError(
            f"{stage}: Article 14 requires these fields and they are empty: "
            f"{sorted(missing)}"
        )


@dataclass(frozen=True)
class Filing:
    stage: str
    filed_at: str
    due_at: str
    late_by_minutes: int
    payload: dict[str, Any]
    recipients: tuple[str, ...] = RECIPIENTS

    @property
    def late(self) -> bool:
        return self.late_by_minutes > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "filed_at": self.filed_at,
            "due_at": self.due_at,
            "late": self.late,
            "late_by_minutes": self.late_by_minutes,
            "recipients": list(self.recipients),
            "payload": self.payload,
        }


class Case:
    """One reportable event, from awareness to final report."""

    SCHEMA = "cra-in-a-box/article14-case/v1"

    def __init__(
        self,
        *,
        case_id: str,
        trigger: str,
        product_id: str,
        aware_at: datetime,
        aware_by: str,
        now: datetime,
        advisory_id: str | None = None,
        devices_affected: int = 0,
    ) -> None:
        if trigger not in TRIGGERS:
            raise ConfigurationError(f"trigger must be one of {TRIGGERS}")
        if not aware_by.strip() or aware_by.strip().lower() in ("unknown", "n/a"):
            raise ConfigurationError(
                "awareness must be attributed to a named person or function: the "
                "24-hour clock starts at an organisational fact, and an "
                "unattributed one cannot be defended"
            )
        if aware_at > now:
            raise ConfigurationError(
                f"awareness timestamp {iso(aware_at)} is in the future"
            )
        self.case_id = case_id
        self.trigger = trigger
        self.product_id = product_id
        self.advisory_id = advisory_id
        self.devices_affected = devices_affected
        self._aware_at = aware_at
        self.aware_by = aware_by
        self.opened_at = now
        self.filings: list[Filing] = []
        self._corrective_measure_at: datetime | None = None

    # ------------------------------------------------------------- immutability
    @property
    def aware_at(self) -> datetime:
        return self._aware_at

    def amend_awareness(self, new_aware_at: datetime, reason: str) -> None:
        """Correct an awareness timestamp — only before anything has been filed."""
        if self.filings:
            raise ReportingSequenceError(
                "awareness cannot be amended once a filing exists: the deadlines "
                "in the filed documents were computed from it"
            )
        if len(reason.strip()) < 16:
            raise ConfigurationError("amending awareness requires a written reason")
        if new_aware_at > self.opened_at:
            raise ConfigurationError("amended awareness is in the future")
        self._aware_at = new_aware_at

    def record_corrective_measure(self, available_at: datetime) -> None:
        """Start the 14-day final-report clock for a vulnerability case."""
        if self.trigger != "actively_exploited_vulnerability":
            raise ConfigurationError(
                "the corrective-measure date drives the 14-day clock, which "
                "applies to vulnerability cases; incident finals run one month "
                "from the 72-hour notification"
            )
        if available_at < self._aware_at:
            raise ConfigurationError(
                "a corrective measure cannot predate awareness of the problem"
            )
        self._corrective_measure_at = available_at

    # ----------------------------------------------------------------- deadlines
    def due_at(self, stage: str) -> datetime | None:
        """When ``stage`` is due, or ``None`` if its clock has not started."""
        if stage == "early_warning":
            return self._aware_at + timedelta(hours=EARLY_WARNING_HOURS)
        if stage == "notification":
            return self._aware_at + timedelta(hours=NOTIFICATION_HOURS)
        if stage == "final_report":
            if self.trigger == "actively_exploited_vulnerability":
                if self._corrective_measure_at is None:
                    return None
                return self._corrective_measure_at + timedelta(
                    days=FINAL_VULNERABILITY_DAYS
                )
            filed = self.filed(stage="notification")
            if filed is None:
                return None
            return add_months(parse_iso(filed.filed_at), FINAL_INCIDENT_MONTHS)
        raise ConfigurationError(f"unknown stage {stage!r}")

    def filed(self, stage: str) -> Filing | None:
        for filing in self.filings:
            if filing.stage == stage:
                return filing
        return None

    # -------------------------------------------------------------------- filing
    def file(self, stage: str, payload: dict[str, Any], now: datetime) -> Filing:
        if stage not in STAGES:
            raise ConfigurationError(f"unknown stage {stage!r}")
        if self.filed(stage) is not None:
            raise ReportingSequenceError(
                f"{stage} has already been filed; corrections go in the next "
                "stage or a supplementary filing, leaving the original in place"
            )
        index = STAGES.index(stage)
        for earlier in STAGES[:index]:
            if self.filed(earlier) is None:
                raise ReportingSequenceError(
                    f"cannot file {stage} before {earlier}: the stages are "
                    "cumulative, and a regulator reading the second without the "
                    "first has no record of when you became aware"
                )

        self._validate_payload(stage, payload)
        due = self.due_at(stage)
        if due is None:
            raise ReportingSequenceError(
                "the final-report clock has not started: record the date the "
                "corrective measure became available first"
                if self.trigger == "actively_exploited_vulnerability"
                else "the final-report clock starts at the 72-hour notification"
            )
        overrun = max(0, int((now - due).total_seconds() // 60))
        filing = Filing(
            stage=stage,
            filed_at=iso(now),
            due_at=iso(due),
            late_by_minutes=overrun,
            payload=dict(payload),
        )
        self.filings.append(filing)
        return filing

    def _validate_payload(self, stage: str, payload: dict[str, Any]) -> None:
        incident = self.trigger == "severe_incident"
        if stage == "early_warning":
            _require_fields(stage, payload, EARLY_WARNING_FIELDS)
            if incident:
                _require_fields(stage, payload, INCIDENT_EARLY_WARNING_FIELDS)
        elif stage == "notification":
            _require_fields(stage, payload, NOTIFICATION_FIELDS)
            if incident:
                _require_fields(stage, payload, INCIDENT_NOTIFICATION_FIELDS)
        else:
            _require_fields(stage, payload, FINAL_FIELDS)
            _require_fields(
                stage, payload,
                INCIDENT_FINAL_FIELDS if incident else VULNERABILITY_FINAL_FIELDS,
            )

    # -------------------------------------------------------------------- status
    def status(self, now: datetime) -> dict[str, Any]:
        stages: list[dict[str, Any]] = []
        for stage in STAGES:
            due = self.due_at(stage)
            filing = self.filed(stage)
            if filing is not None:
                state = "filed_late" if filing.late else "filed"
                remaining = None
            elif due is None:
                state = "clock_not_started"
                remaining = None
            elif now > due:
                state = "BREACHED"
                remaining = int((now - due).total_seconds() // 60)
            else:
                state = "pending"
                remaining = int((due - now).total_seconds() // 60)
            stages.append(
                {
                    "stage": stage,
                    "state": state,
                    "due_at": iso(due) if due else None,
                    "filed_at": filing.filed_at if filing else None,
                    "late_by_minutes": filing.late_by_minutes if filing else None,
                    "minutes": remaining,
                }
            )
        breached = [s for s in stages if s["state"] in ("BREACHED", "filed_late")]
        return {
            "case_id": self.case_id,
            "trigger": self.trigger,
            "product_id": self.product_id,
            "advisory_id": self.advisory_id,
            "devices_affected": self.devices_affected,
            "aware_at": iso(self._aware_at),
            "aware_by": self.aware_by,
            "as_of": iso(now),
            "stages": stages,
            "complete": all(self.filed(s) is not None for s in STAGES),
            "breaches": len(breached),
        }

    def to_document(self, now: datetime) -> dict[str, Any]:
        return {
            "schema": self.SCHEMA,
            "case_id": self.case_id,
            "trigger": self.trigger,
            "product_id": self.product_id,
            "advisory_id": self.advisory_id,
            "devices_affected": self.devices_affected,
            "aware_at": iso(self._aware_at),
            "aware_by": self.aware_by,
            "opened_at": iso(self.opened_at),
            "corrective_measure_available_at": (
                iso(self._corrective_measure_at) if self._corrective_measure_at else None
            ),
            "recipients": list(RECIPIENTS),
            "filings": [f.to_dict() for f in self.filings],
            "status": self.status(now),
        }


class Register:
    """Every open case, and the ones about to go over."""

    def __init__(self, cases: Iterable[Case] = ()) -> None:
        self.cases: dict[str, Case] = {}
        for case in cases:
            self.add(case)

    def add(self, case: Case) -> Case:
        if case.case_id in self.cases:
            raise ConfigurationError(f"duplicate case id {case.case_id!r}")
        self.cases[case.case_id] = case
        return case

    def dashboard(self, now: datetime, warn_within_minutes: int = 240) -> dict[str, Any]:
        """What a duty officer needs: what is over, what is about to be.

        Sorted by time remaining ascending, so the top of the list is always the
        next thing to go wrong.
        """
        breached, imminent, pending, complete = [], [], [], []
        for case in self.cases.values():
            status = case.status(now)
            if status["complete"]:
                complete.append(status)
                continue
            row_added = False
            for stage in status["stages"]:
                if stage["state"] == "BREACHED":
                    breached.append({**status, "stage": stage})
                    row_added = True
                    break
                if (
                    stage["state"] == "pending"
                    and stage["minutes"] is not None
                    and stage["minutes"] <= warn_within_minutes
                ):
                    imminent.append({**status, "stage": stage})
                    row_added = True
                    break
            if not row_added:
                pending.append(status)
        imminent.sort(key=lambda r: r["stage"]["minutes"])
        return {
            "as_of": iso(now),
            "breached": breached,
            "imminent": imminent,
            "pending": pending,
            "complete": complete,
            "counts": {
                "breached": len(breached),
                "imminent": len(imminent),
                "pending": len(pending),
                "complete": len(complete),
            },
        }
