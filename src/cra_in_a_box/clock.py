"""Injectable time.

The whole of Article 14 is a clock: 24 hours to an early warning, 72 to a
notification, 14 days or a month to a final report. A deadline engine that reads
the system clock directly cannot be tested against the cases that matter — the
ones near midnight, across a weekend, or an hour late.

Time is therefore injected everywhere, and every timestamp is timezone-aware
UTC. A naive datetime raises rather than being coerced: an incident timestamped
in an unstated timezone is an incident whose 24-hour deadline is unknown.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Protocol


class Clock(Protocol):
    def now(self) -> datetime:  # pragma: no cover - protocol definition
        ...


class SystemClock:
    """Wall clock, always timezone-aware UTC."""

    def now(self) -> datetime:
        return datetime.now(timezone.utc)


class FrozenClock:
    """Deterministic clock for tests and replay."""

    def __init__(self, start: datetime) -> None:
        if start.tzinfo is None:
            raise ValueError("FrozenClock requires a timezone-aware datetime")
        self._now = start.astimezone(timezone.utc)

    def now(self) -> datetime:
        return self._now

    def advance(self, **kwargs: float) -> datetime:
        """Advance the clock, e.g. ``advance(seconds=30)``."""
        self._now = self._now + timedelta(**kwargs)
        return self._now


def iso(moment: datetime) -> str:
    """RFC 3339 / ISO 8601 in UTC with a trailing ``Z``.

    Journal records are compared byte-for-byte across machines, so the string
    form is normalised here rather than at each call site.
    """
    if moment.tzinfo is None:
        raise ValueError("refusing to serialise a naive datetime")
    return (
        moment.astimezone(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def parse_iso(value: str) -> datetime:
    """Parse an RFC 3339 timestamp, accepting the ``Z`` suffix."""
    text = value.replace("Z", "+00:00")
    moment = datetime.fromisoformat(text)
    if moment.tzinfo is None:
        raise ValueError(f"timestamp without timezone: {value!r}")
    return moment.astimezone(timezone.utc)


def add_months(moment: datetime, months: int) -> datetime:
    """Add calendar months, clamping to the last day of the target month.

    Article 14(4)(c) gives "one month" for the final report on a severe
    incident. In EU law a period expressed in months runs to the corresponding
    day of the following month, and where there is no corresponding day, to that
    month's last day — Regulation (EEC, Euratom) No 1182/71, Article 3(2)(c).

    Thirty days is not that. A notification filed on 31 January is due on 28 or
    29 February, not on 2 March: the approximation gives away two days of a
    deadline whose breach is itself reportable. The same argument as
    :func:`add_years`, one unit down.
    """
    total = moment.month - 1 + months
    year = moment.year + total // 12
    month = total % 12 + 1
    day = moment.day
    while True:
        try:
            return moment.replace(year=year, month=month, day=day)
        except ValueError:
            day -= 1


def add_years(moment: datetime, years: int) -> datetime:
    """Add calendar years, clamping 29 February to 28 February.

    ``datetime.replace(year=...)`` raises on a leap day, which means a product
    placed on the market on 29 February would crash the support-period check
    rather than fail it. Clamping down is the conservative direction: the
    obligation ends a day earlier, never a day later.
    """
    try:
        return moment.replace(year=moment.year + years)
    except ValueError:
        return moment.replace(year=moment.year + years, day=28)
