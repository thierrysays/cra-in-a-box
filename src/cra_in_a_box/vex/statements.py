"""VEX — the half of the obligation everyone skips.

An SBOM tells you what you ship. A vulnerability feed tells you what is broken.
Naively intersecting the two produces a number that is wrong by an order of
magnitude in the *unsafe* direction: most matches are not exploitable in your
product, because the vulnerable code is not reachable, not compiled in, or
already mitigated.

The consequence is not merely noise. Annex I Part II obliges a manufacturer to
address vulnerabilities "without delay". An organisation facing four hundred
matches it cannot triage will not address any of them without delay; it will
build a spreadsheet and fall behind. VEX is what converts four hundred matches
into the six that matter — and, just as importantly, it puts a name and a
justification against the three hundred and ninety-four dismissals.

This module follows the OpenVEX status vocabulary. Two rules are enforced rather
than suggested:

* ``not_affected`` **requires** a justification from the closed list. "We looked
  at it and it's fine" is not a justification; it is the absence of one.
* ``affected`` **requires** an action statement. A status that tells a user they
  are exposed without telling them what to do is an incomplete disclosure.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable

from ..clock import iso, parse_iso
from ..errors import VexInvalid

VEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"

STATUSES = ("not_affected", "affected", "fixed", "under_investigation")

#: Closed list from OpenVEX. Closed on purpose: a free-text justification field
#: becomes a free-text dismissal field within one quarter.
JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)


@dataclass(frozen=True)
class VexStatement:
    vulnerability: str
    products: tuple[str, ...]
    status: str
    timestamp: str
    justification: str | None = None
    impact_statement: str = ""
    action_statement: str = ""
    author: str = ""

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise VexInvalid(
                f"{self.vulnerability}: status must be one of {STATUSES}"
            )
        if not self.products:
            raise VexInvalid(
                f"{self.vulnerability}: a statement about no product asserts nothing"
            )
        if not self.author.strip():
            raise VexInvalid(
                f"{self.vulnerability}: every statement needs an author — a "
                "dismissal nobody signed is a dismissal nobody owns"
            )
        parse_iso(self.timestamp)

        if self.status == "not_affected":
            if self.justification not in JUSTIFICATIONS:
                raise VexInvalid(
                    f"{self.vulnerability}: 'not_affected' requires a justification "
                    f"from {JUSTIFICATIONS}; got {self.justification!r}"
                )
            if (
                self.justification == "vulnerable_code_not_in_execute_path"
                and len(self.impact_statement.strip()) < 16
            ):
                raise VexInvalid(
                    f"{self.vulnerability}: claiming the vulnerable code is not on "
                    "the execute path requires an impact statement saying how that "
                    "was established"
                )
        elif self.justification is not None:
            raise VexInvalid(
                f"{self.vulnerability}: justification applies only to 'not_affected'"
            )

        if self.status == "affected" and len(self.action_statement.strip()) < 8:
            raise VexInvalid(
                f"{self.vulnerability}: 'affected' requires an action statement — "
                "telling a user they are exposed without telling them what to do is "
                "an incomplete disclosure"
            )

    def covers(self, product_ref: str) -> bool:
        return product_ref in self.products or "*" in self.products

    def to_dict(self) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "vulnerability": {"name": self.vulnerability},
            "products": [{"@id": p} for p in self.products],
            "status": self.status,
            "timestamp": self.timestamp,
            "author": self.author,
        }
        if self.justification:
            entry["justification"] = self.justification
        if self.impact_statement:
            entry["impact_statement"] = self.impact_statement
        if self.action_statement:
            entry["action_statement"] = self.action_statement
        return entry

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "VexStatement":
        vulnerability = raw.get("vulnerability")
        if isinstance(vulnerability, dict):
            vulnerability = vulnerability.get("name")
        products = raw.get("products", [])
        refs = tuple(
            p["@id"] if isinstance(p, dict) else str(p) for p in products
        )
        if not vulnerability:
            raise VexInvalid("statement does not name a vulnerability")
        return cls(
            vulnerability=vulnerability,
            products=refs,
            status=raw.get("status", ""),
            timestamp=raw.get("timestamp", ""),
            justification=raw.get("justification"),
            impact_statement=raw.get("impact_statement", ""),
            action_statement=raw.get("action_statement", ""),
            author=raw.get("author", ""),
        )


class VexDocument:
    """A set of statements, newest-wins per (vulnerability, product)."""

    def __init__(self, statements: Iterable[VexStatement], *, author: str = "") -> None:
        self.statements = list(statements)
        self.author = author

    def resolve(self, vulnerability: str, product_ref: str) -> VexStatement | None:
        """The statement in force. Later timestamps supersede earlier ones.

        Superseding rather than merging is deliberate: two live statements with
        opposite conclusions is a state no consumer can act on, and the one that
        would win in practice is whichever the parser read last.
        """
        candidates = [
            s for s in self.statements
            if s.vulnerability == vulnerability and s.covers(product_ref)
        ]
        if not candidates:
            return None
        return max(candidates, key=lambda s: parse_iso(s.timestamp))

    def to_document(self, *, generated_at: datetime, doc_id: str) -> dict[str, Any]:
        return {
            "@context": VEX_CONTEXT,
            "@id": doc_id,
            "author": self.author,
            "timestamp": iso(generated_at),
            "version": 1,
            "statements": [s.to_dict() for s in self.statements],
        }

    @classmethod
    def from_document(cls, document: Any) -> "VexDocument":
        if not isinstance(document, dict):
            raise VexInvalid("VEX document must be a JSON object")
        raw = document.get("statements")
        if not isinstance(raw, list):
            raise VexInvalid("VEX document has no statements array")
        return cls(
            [VexStatement.from_dict(s) for s in raw],
            author=document.get("author", ""),
        )

    def audit(self, now: datetime, stale_days: int = 90) -> dict[str, Any]:
        """Find the statements that have quietly rotted.

        ``under_investigation`` is the status that decays: it is honest on day
        one and a euphemism on day ninety. Nothing else in a VEX pipeline will
        tell you, because a stale statement is syntactically perfect.
        """
        stale, investigating = [], []
        for statement in self.statements:
            age = (now - parse_iso(statement.timestamp)).days
            if statement.status == "under_investigation":
                investigating.append(
                    {"vulnerability": statement.vulnerability, "age_days": age,
                     "author": statement.author}
                )
                if age > stale_days:
                    stale.append(
                        {
                            "vulnerability": statement.vulnerability,
                            "age_days": age,
                            "author": statement.author,
                            "problem": (
                                f"under investigation for {age} days — Annex I "
                                "Part II requires vulnerabilities to be addressed "
                                "without delay"
                            ),
                        }
                    )
        return {
            "as_of": iso(now),
            "statements": len(self.statements),
            "under_investigation": investigating,
            "stale": stale,
            "by_status": {
                status: sum(1 for s in self.statements if s.status == status)
                for status in STATUSES
            },
        }
