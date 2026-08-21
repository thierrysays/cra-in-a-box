"""CycloneDX 1.6 software bill of materials.

Annex I Part II(1) requires manufacturers to identify and document the
components in a product, "including by drawing up a software bill of materials
in a commonly used machine-readable format covering at the very least the
top-level dependencies".

Two things follow from that sentence that most implementations miss.

First, **top-level dependencies are the floor, not the target**. An SBOM listing
only direct dependencies will not tell you whether you ship the library that was
compromised, because the compromised library is almost always three levels down.
This module records depth and reports it, so the gap between the floor and
reality is visible rather than assumed away.

Second, **an SBOM is only as useful as its identifiers**. A component named
"crypto" with no PURL and no hash cannot be matched against an advisory; it is
an entry that makes the document longer without making the product safer.
:func:`coverage` scores exactly that, because a 400-component SBOM with 30 %
identifier coverage is worse than a 40-component one at 100 %: it produces the
appearance of diligence and none of the effect.

Serial numbers are derived deterministically from content, so rebuilding the
same firmware produces the same SBOM byte for byte. Non-reproducible SBOMs make
the diff between two releases unreadable, and the diff is the thing you actually
use during an incident.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable

from ..canonical import bare_hex, canonical_bytes, digest, is_digest
from ..purl import purl_base
from ..clock import iso
from ..errors import ConfigurationError, SbomInvalid

SPEC_VERSION = "1.6"
BOM_FORMAT = "CycloneDX"

#: Namespace for deterministic serial numbers. A fixed random UUID, as RFC 4122
#: intends; regenerating it would silently change every serial number ever
#: issued, so it is pinned here and never edited.
SERIAL_NAMESPACE = uuid.UUID("6f2a1c58-2b6d-4d3a-9d1e-7d5b0c9a4e11")

COMPONENT_TYPES = (
    "application", "framework", "library", "container", "platform",
    "operating-system", "device", "device-driver", "firmware", "file",
    "machine-learning-model", "data",
)


@dataclass(frozen=True)
class Component:
    """One component. ``depth`` 1 means a top-level dependency."""

    name: str
    version: str
    type: str = "library"
    purl: str | None = None
    supplier: str | None = None
    licenses: tuple[str, ...] = ()
    sha256: str | None = None
    depth: int = 1
    #: Free-text note — where it came from, why it is pinned, who owns it.
    note: str = ""

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ConfigurationError("component name must not be empty")
        if not self.version.strip():
            raise ConfigurationError(f"{self.name}: version must not be empty")
        if self.type not in COMPONENT_TYPES:
            raise ConfigurationError(
                f"{self.name}: type {self.type!r} is not a CycloneDX component type"
            )
        if self.depth < 1:
            raise ConfigurationError(f"{self.name}: depth starts at 1")
        if self.sha256 is not None and not is_digest(self.sha256):
            raise ConfigurationError(
                f"{self.name}: sha256 must be a sha256:<hex> digest"
            )

    @property
    def key(self) -> str:
        """Identity for diffing, **without** the version.

        Names collide across ecosystems and PURLs do not, so the PURL wins when
        present — but stripped of its version, or every upgrade would read as one
        component removed and a different one added.
        """
        return purl_base(self.purl) if self.purl else f"{self.type}:{self.name}"

    def to_cyclonedx(self) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "type": self.type,
            "name": self.name,
            "version": self.version,
            "bom-ref": f"{self.key}@{self.version}",
        }
        if self.purl:
            entry["purl"] = self.purl
        if self.supplier:
            entry["supplier"] = {"name": self.supplier}
        if self.licenses:
            entry["licenses"] = [{"license": {"id": lic}} for lic in self.licenses]
        if self.sha256:
            entry["hashes"] = [{"alg": "SHA-256", "content": bare_hex(self.sha256)}]
        properties = [{"name": "cra:depth", "value": str(self.depth)}]
        if self.note:
            properties.append({"name": "cra:note", "value": self.note})
        entry["properties"] = properties
        return entry

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Component":
        licenses = raw.get("licenses", [])
        if isinstance(licenses, str):
            licenses = [licenses]
        return cls(
            name=raw["name"],
            version=str(raw["version"]),
            type=raw.get("type", "library"),
            purl=raw.get("purl"),
            supplier=raw.get("supplier"),
            licenses=tuple(licenses),
            sha256=raw.get("sha256"),
            depth=int(raw.get("depth", 1)),
            note=raw.get("note", ""),
        )


def build_sbom(
    *,
    product_id: str,
    product_name: str,
    manufacturer: str,
    firmware_version: str,
    components: Iterable[Component],
    generated_at: datetime,
    firmware_sha256: str | None = None,
    tool_version: str = "cra-in-a-box",
) -> dict[str, Any]:
    """Produce a CycloneDX 1.6 document for one firmware build."""
    component_list = list(components)
    if not component_list:
        raise SbomInvalid(
            "refusing to emit an SBOM with no components: an empty bill of "
            "materials is a claim that the product contains no third-party code"
        )

    seen: set[str] = set()
    for component in component_list:
        identity = f"{component.key}@{component.version}"
        if identity in seen:
            raise SbomInvalid(f"duplicate component {identity!r}")
        seen.add(identity)

    root_ref = f"pkg:generic/{manufacturer}/{product_id}@{firmware_version}"
    root: dict[str, Any] = {
        "type": "firmware",
        "bom-ref": root_ref,
        "name": product_name,
        "version": firmware_version,
        "supplier": {"name": manufacturer},
    }
    if firmware_sha256:
        root["hashes"] = [{"alg": "SHA-256", "content": bare_hex(firmware_sha256)}]

    body = {
        "bomFormat": BOM_FORMAT,
        "specVersion": SPEC_VERSION,
        "version": 1,
        "metadata": {
            "timestamp": iso(generated_at),
            "tools": {"components": [
                {"type": "application", "name": "cra-in-a-box", "version": tool_version}
            ]},
            "component": root,
            "supplier": {"name": manufacturer},
            "properties": [
                {"name": "cra:product_id", "value": product_id},
                {"name": "cra:annex", "value": "I.II.1"},
            ],
        },
        "components": [c.to_cyclonedx() for c in component_list],
        "dependencies": _dependency_graph(root_ref, component_list),
    }
    # Derived after the fact from everything except the serial itself, so the
    # same inputs always produce the same document.
    serial = uuid.uuid5(SERIAL_NAMESPACE, digest(body))
    return {"serialNumber": f"urn:uuid:{serial}", **body}


def _dependency_graph(root_ref: str, components: list[Component]) -> list[dict[str, Any]]:
    """A flat two-level graph: root depends on depth-1, depth-1 on the rest.

    Honest about its own limitation — the real graph is not recoverable from a
    flat component list, and inventing edges would be worse than declaring a
    shallow one. ``cra:depth`` carries the truth the graph cannot.
    """
    top = [c for c in components if c.depth == 1]
    deeper = [c for c in components if c.depth > 1]
    graph = [
        {"ref": root_ref, "dependsOn": [f"{c.key}@{c.version}" for c in top]}
    ]
    if deeper:
        graph.extend(
            {"ref": f"{c.key}@{c.version}", "dependsOn": []} for c in deeper
        )
    return graph


def validate_sbom(document: Any) -> dict[str, Any]:
    """Structural validation of a CycloneDX document this tool will consume."""
    if not isinstance(document, dict):
        raise SbomInvalid("SBOM must be a JSON object")
    if document.get("bomFormat") != BOM_FORMAT:
        raise SbomInvalid(f"bomFormat must be {BOM_FORMAT!r}")
    if document.get("specVersion") != SPEC_VERSION:
        raise SbomInvalid(
            f"specVersion {document.get('specVersion')!r} is not supported "
            f"(expected {SPEC_VERSION!r})"
        )
    components = document.get("components")
    if not isinstance(components, list) or not components:
        raise SbomInvalid("SBOM contains no components")
    for entry in components:
        if not isinstance(entry, dict) or "name" not in entry or "version" not in entry:
            raise SbomInvalid("every component needs a name and a version")
    metadata = document.get("metadata")
    if not isinstance(metadata, dict) or "component" not in metadata:
        raise SbomInvalid("SBOM metadata must name the product it describes")
    return document


def coverage(document: dict[str, Any]) -> dict[str, Any]:
    """Score the SBOM on whether it can actually be matched against advisories.

    ``matchable`` is the figure that matters: components carrying both a PURL
    and a version. Everything else is inventory.
    """
    validate_sbom(document)
    components = document["components"]
    total = len(components)

    def has(entry: dict[str, Any], field: str) -> bool:
        return bool(entry.get(field))

    with_purl = sum(1 for c in components if has(c, "purl"))
    with_hash = sum(1 for c in components if has(c, "hashes"))
    with_licence = sum(1 for c in components if has(c, "licenses"))
    with_supplier = sum(1 for c in components if has(c, "supplier"))

    depths: dict[int, int] = {}
    for entry in components:
        depth = 1
        for prop in entry.get("properties", []):
            if prop.get("name") == "cra:depth":
                depth = int(prop.get("value", 1))
        depths[depth] = depths.get(depth, 0) + 1

    def pct(count: int) -> float:
        return round(100.0 * count / total, 1) if total else 0.0

    findings: list[str] = []
    if pct(with_purl) < 100:
        findings.append(
            f"{total - with_purl} component(s) have no PURL and cannot be matched "
            "against a vulnerability feed"
        )
    if max(depths, default=1) == 1 and total > 3:
        findings.append(
            "every component is declared top-level: either the product genuinely "
            "has no transitive dependencies, or the SBOM stops at the Annex I floor"
        )
    if pct(with_licence) < 100:
        findings.append(f"{total - with_licence} component(s) declare no licence")

    return {
        "components": total,
        "matchable": with_purl,
        "matchable_pct": pct(with_purl),
        "with_hash_pct": pct(with_hash),
        "with_licence_pct": pct(with_licence),
        "with_supplier_pct": pct(with_supplier),
        "by_depth": dict(sorted(depths.items())),
        "max_depth": max(depths, default=0),
        "findings": findings,
    }


def diff_sboms(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """What changed between two firmware builds.

    The artefact you reach for at hour two of an incident, and the one that makes
    an update reviewable rather than merely signed.
    """
    validate_sbom(old)
    validate_sbom(new)

    def index(document: dict[str, Any]) -> dict[str, str]:
        out: dict[str, str] = {}
        for entry in document["components"]:
            purl = entry.get("purl")
            key = purl_base(purl) if purl else (
                f"{entry.get('type', 'library')}:{entry['name']}"
            )
            out[key] = entry["version"]
        return out

    before, after = index(old), index(new)
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(k for k in set(before) & set(after) if before[k] != after[k])

    return {
        "added": [{"component": k, "version": after[k]} for k in added],
        "removed": [{"component": k, "version": before[k]} for k in removed],
        "changed": [
            {"component": k, "from": before[k], "to": after[k]} for k in changed
        ],
        "unchanged": len(set(before) & set(after)) - len(changed),
        "summary": (
            f"{len(added)} added, {len(removed)} removed, {len(changed)} version "
            f"change(s)"
        ),
    }


def serialise(document: dict[str, Any]) -> bytes:
    """Canonical bytes, so a rebuilt SBOM is byte-identical to the original."""
    return canonical_bytes(document)
