"""Advisories, and comparing versions without pretending to be a package manager.

The feed format here is deliberately minimal and **offline**. A device fleet's
vulnerability position must be computable on a laptop, on a plane, during an
incident, from files you already hold. A toolchain that requires a live API to
answer "are we affected?" fails at exactly the moment the question is asked.

On version comparison: this is not a full PEP 440 or SemVer implementation and
does not claim to be. It splits on the usual separators, compares numeric
segments numerically and the rest lexically, and orders any pre-release marker
*below* the release it qualifies. That is correct for the overwhelming majority
of embedded dependency versions and wrong for some exotic ones — so
:func:`compare_versions` raises on inputs it cannot order rather than guessing,
and the caller records the component as needing manual review. A silent wrong
answer here is a missed vulnerability.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

from ..clock import parse_iso
from ..errors import ConfigurationError
from ..purl import purl_base

SEVERITIES = ("none", "low", "medium", "high", "critical")

_SEGMENT = re.compile(r"[.\-_+~]")
_PRERELEASE = re.compile(r"^(a|b|rc|alpha|beta|pre|dev|snapshot)\d*$", re.IGNORECASE)


class VersionUnorderable(ConfigurationError):
    """The two versions cannot be ordered by the rules this module implements."""

    code = "version_unorderable"


def _segments(version: str) -> list[Any]:
    parts = [p for p in _SEGMENT.split(version.strip().lstrip("vV")) if p != ""]
    if not parts:
        raise VersionUnorderable(f"empty version string: {version!r}")
    out: list[Any] = []
    for part in parts:
        if part.isdigit():
            out.append(int(part))
        else:
            out.append(part.lower())
    return out


def compare_versions(left: str, right: str) -> int:
    """Return -1, 0, or 1. Raises :class:`VersionUnorderable` when unsure."""
    a, b = _segments(left), _segments(right)
    for index in range(max(len(a), len(b))):
        if index >= len(a):
            # "2.0" vs "2.0.0" are the same version; "1.2" vs "1.2.1" is not;
            # and "1.0.0" outranks "1.0.0-rc1" because a pre-release marker
            # qualifies the release it precedes.
            tail = b[index]
            if isinstance(tail, str) and _PRERELEASE.match(tail):
                return 1
            if tail == 0:
                continue
            return -1
        if index >= len(b):
            tail = a[index]
            if isinstance(tail, str) and _PRERELEASE.match(tail):
                return -1
            if tail == 0:
                continue
            return 1
        x, y = a[index], b[index]
        if isinstance(x, int) and isinstance(y, int):
            if x != y:
                return -1 if x < y else 1
        elif isinstance(x, str) and isinstance(y, str):
            x_pre, y_pre = bool(_PRERELEASE.match(x)), bool(_PRERELEASE.match(y))
            if x_pre != y_pre:
                return -1 if x_pre else 1
            if x != y:
                return -1 if x < y else 1
        else:
            # A number against a word: "1.2.0" vs "1.2.final". Refuse rather
            # than invent an ordering that would silently exclude a match.
            raise VersionUnorderable(
                f"cannot order {left!r} against {right!r}: segment {index} "
                f"compares {x!r} with {y!r}"
            )
    return 0


@dataclass(frozen=True)
class AffectedRange:
    purl: str
    introduced: str | None = None
    fixed: str | None = None
    #: Explicit versions, when a range cannot express the truth.
    versions: tuple[str, ...] = ()

    def matches(self, component_purl: str, version: str) -> tuple[bool, str]:
        """Return ``(affected, note)``. The note explains an inconclusive result."""
        if purl_base(component_purl) != purl_base(self.purl):
            return False, ""
        if self.versions:
            return (version in self.versions), ""
        try:
            if self.introduced is not None and compare_versions(version, self.introduced) < 0:
                return False, ""
            if self.fixed is not None and compare_versions(version, self.fixed) >= 0:
                return False, ""
        except VersionUnorderable as exc:
            return True, f"needs manual review: {exc}"
        return True, ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "AffectedRange":
        if "purl" not in raw:
            raise ConfigurationError("affected range must name a purl")
        return cls(
            purl=raw["purl"],
            introduced=raw.get("introduced"),
            fixed=raw.get("fixed"),
            versions=tuple(raw.get("versions", ())),
        )


@dataclass(frozen=True)
class Advisory:
    id: str
    summary: str
    severity: str
    published: str
    affects: tuple[AffectedRange, ...]
    cvss: float | None = None
    #: Reliable evidence of exploitation in the wild. Under Article 14 this is
    #: the flag that starts a 24-hour clock, which is why it is a first-class
    #: field and not a tag buried in the references.
    known_exploited: bool = False
    references: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ConfigurationError(
                f"{self.id}: severity must be one of {SEVERITIES}"
            )
        if not self.affects:
            raise ConfigurationError(f"{self.id}: advisory affects nothing")
        parse_iso(self.published)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Advisory":
        for field in ("id", "summary", "severity", "published", "affects"):
            if field not in raw:
                raise ConfigurationError(f"advisory missing {field!r}")
        return cls(
            id=raw["id"],
            summary=raw["summary"],
            severity=raw["severity"],
            published=raw["published"],
            affects=tuple(AffectedRange.from_dict(a) for a in raw["affects"]),
            cvss=raw.get("cvss"),
            known_exploited=bool(raw.get("known_exploited", False)),
            references=tuple(raw.get("references", ())),
        )


class AdvisoryFeed:
    SCHEMA = "cra-in-a-box/advisory-feed/v1"

    def __init__(self, advisories: Iterable[Advisory], *, source: str = "local") -> None:
        self.advisories = list(advisories)
        self.source = source
        seen: set[str] = set()
        for advisory in self.advisories:
            if advisory.id in seen:
                raise ConfigurationError(f"duplicate advisory id {advisory.id!r}")
            seen.add(advisory.id)

    @classmethod
    def from_document(cls, document: Any) -> "AdvisoryFeed":
        if not isinstance(document, dict) or document.get("schema") != cls.SCHEMA:
            raise ConfigurationError(f"feed must use schema {cls.SCHEMA!r}")
        return cls(
            [Advisory.from_dict(a) for a in document.get("advisories", [])],
            source=document.get("source", "local"),
        )

    def to_document(self) -> dict[str, Any]:
        return {
            "schema": self.SCHEMA,
            "source": self.source,
            "advisories": [
                {
                    "id": a.id,
                    "summary": a.summary,
                    "severity": a.severity,
                    "cvss": a.cvss,
                    "published": a.published,
                    "known_exploited": a.known_exploited,
                    "references": list(a.references),
                    "affects": [
                        {
                            "purl": r.purl,
                            "introduced": r.introduced,
                            "fixed": r.fixed,
                            "versions": list(r.versions),
                        }
                        for r in a.affects
                    ],
                }
                for a in self.advisories
            ],
        }
