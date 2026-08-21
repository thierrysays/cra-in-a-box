"""The whole chain, deterministically, in one run.

A manufacturer places three products on the market, built on the boards this
project targets. An advisory feed arrives. Most of it does not apply, and the
VEX statements say why and who said so. One advisory does apply and is being
exploited in the wild — which starts a twenty-four hour clock.

The run then does what a real incident requires: files the three Article 14
stages against their deadlines, ships a signed update that fixes the
vulnerability, has a device refuse the rollback that would undo it, and emits
the Annex VII pack with its gaps listed rather than papered over.

Everything is seeded and clock-injected: two runs produce identical artefacts.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Any

from .canonical import SigningKey, digest, digest_file
from .clock import FrozenClock, iso
from .fleet import Device, Fleet, Product
from .reporting import Case, Register
from .sbom import Component, build_sbom, coverage, diff_sboms
from .techdoc import build_pack, render_markdown
from .updates import apply_update, build_update_manifest, verify_update
from .vex import VexDocument, VexStatement
from .vuln import AdvisoryFeed, scan, triage_summary
from .vuln.feed import Advisory

#: The morning the fictional advisory lands. Deliberately after 11 September
#: 2026, the date the Article 14 obligations begin to apply.
DEMO_EPOCH = datetime(2026, 9, 15, 8, 40, 0, tzinfo=timezone.utc)

MANUFACTURER = "Glossolalie Advisory (showcase)"


def demo_fleet() -> Fleet:
    products = [
        Product(
            product_id="GEA-100",
            name="GEA-100 inspection controller",
            manufacturer=MANUFACTURER,
            cra_class="important-class-ii",
            placed_on_market="2026-03-01T00:00:00Z",
            support_period_end="2031-03-01T00:00:00Z",
            intended_purpose=(
                "Vision-based weld inspection controller for industrial production "
                "lines, with network management and remote update."
            ),
        ),
        Product(
            product_id="GEA-50",
            name="GEA-50 edge gateway",
            manufacturer=MANUFACTURER,
            cra_class="important-class-i",
            placed_on_market="2025-11-15T00:00:00Z",
            support_period_end="2030-11-15T00:00:00Z",
            intended_purpose=(
                "Edge gateway aggregating shop-floor telemetry and forwarding it "
                "over TLS to a plant historian."
            ),
        ),
        Product(
            product_id="GEA-10",
            name="GEA-10 sensor node",
            manufacturer=MANUFACTURER,
            cra_class="default",
            placed_on_market="2025-09-30T00:00:00Z",
            # Support ends within the demo's horizon: the point is the device
            # count behind the date, not the date.
            support_period_end="2026-12-31T00:00:00Z",
            intended_purpose=(
                "Battery-powered environmental sensor node reporting over a "
                "low-power radio link."
            ),
            shorter_support_justification=(
                "Expected product lifetime is 14 months; the node is a consumable "
                "replaced at each maintenance cycle. Article 13(8) second "
                "subparagraph."
            ),
        ),
    ]
    devices = []
    for index in range(1, 5):
        devices.append(Device(
            device_id=f"GEA-100-{index:03d}",
            product_id="GEA-100",
            firmware_version="2.3.0" if index <= 3 else "2.2.1",
            security_version=7 if index <= 3 else 6,
            deployed_at="2026-04-02T00:00:00Z",
            site="Lyon" if index % 2 else "Rennes",
        ))
    for index in range(1, 7):
        devices.append(Device(
            device_id=f"GEA-50-{index:03d}",
            product_id="GEA-50",
            firmware_version="1.8.4",
            security_version=4,
            deployed_at="2026-01-20T00:00:00Z",
            site="Lyon",
        ))
    for index in range(1, 13):
        devices.append(Device(
            device_id=f"GEA-10-{index:03d}",
            product_id="GEA-10",
            firmware_version="0.9.2",
            security_version=2,
            deployed_at="2025-10-05T00:00:00Z",
            site="Rennes",
        ))
    return Fleet(products, devices)


def demo_components(*, patched: bool = False) -> list[Component]:
    """The GEA-100 build. ``patched`` bumps the vulnerable library."""
    return [
        Component(name="debian-base", version="12.7", type="operating-system",
                  purl="pkg:deb/debian/base-files@12.7", supplier="Debian",
                  licenses=("GPL-2.0-only",), depth=1,
                  note="Dragonwing board support package"),
        Component(name="openssl", version="3.0.15" if patched else "3.0.11",
                  purl="pkg:deb/debian/openssl@3.0.15" if patched
                  else "pkg:deb/debian/openssl@3.0.11",
                  supplier="OpenSSL Project", licenses=("Apache-2.0",), depth=1,
                  sha256="sha256:" + "1a" * 32),
        Component(name="zlib", version="1.2.13", purl="pkg:deb/debian/zlib@1.2.13",
                  supplier="zlib", licenses=("Zlib",), depth=2),
        Component(name="libcamera", version="0.3.1",
                  purl="pkg:deb/debian/libcamera@0.3.1", supplier="libcamera",
                  licenses=("LGPL-2.1-or-later",), depth=1),
        Component(name="python3", version="3.11.9", type="application",
                  purl="pkg:deb/debian/python3@3.11.9", supplier="Python",
                  licenses=("PSF-2.0",), depth=1),
        Component(name="cryptography", version="43.0.1",
                  purl="pkg:pypi/cryptography@43.0.1", supplier="PyCA",
                  licenses=("Apache-2.0",), depth=2),
        Component(name="paho-mqtt", version="1.6.1",
                  purl="pkg:pypi/paho-mqtt@1.6.1", supplier="Eclipse",
                  licenses=("EPL-2.0",), depth=2),
        Component(name="zephyr-rtos", version="3.6.0", type="firmware",
                  purl="pkg:generic/zephyr@3.6.0",
                  supplier="Zephyr Project", licenses=("Apache-2.0",), depth=1,
                  note="STM32H5 actuation core"),
        # No PURL, on purpose: coverage() must report it, because this is what
        # a real SBOM looks like and pretending otherwise teaches nothing.
        Component(name="vendor-blob-isp", version="1.4", type="library",
                  supplier="silicon vendor", depth=1,
                  note="binary image-signal-processor blob, no upstream identifier"),
    ]


def demo_feed() -> AdvisoryFeed:
    return AdvisoryFeed([
        Advisory(
            id="CVE-2026-31337",
            summary="Heap overflow in the OpenSSL certificate parser reachable from "
                    "TLS handshake.",
            severity="critical", cvss=9.1, published="2026-09-15T06:00:00Z",
            known_exploited=True,
            affects=(_range("pkg:deb/debian/openssl", "3.0.0", "3.0.14"),),
            references=("https://example.invalid/advisories/CVE-2026-31337",),
        ),
        Advisory(
            id="CVE-2026-20001",
            summary="Denial of service in zlib inflate on malformed streams.",
            severity="medium", cvss=5.5, published="2026-06-02T00:00:00Z",
            affects=(_range("pkg:deb/debian/zlib", "1.2.0", "1.3.0"),),
        ),
        Advisory(
            id="CVE-2026-20002",
            summary="Path traversal in the libcamera IPA module loader.",
            severity="high", cvss=7.8, published="2026-07-11T00:00:00Z",
            affects=(_range("pkg:deb/debian/libcamera", "0.2.0", "0.4.0"),),
        ),
        Advisory(
            id="CVE-2026-20003",
            summary="Integer overflow in the CPython tarfile module.",
            severity="medium", cvss=6.2, published="2026-05-20T00:00:00Z",
            affects=(_range("pkg:deb/debian/python3", "3.11.0", "3.12.0"),),
        ),
        Advisory(
            id="CVE-2026-20004",
            summary="Improper certificate validation in paho-mqtt when hostname "
                    "checking is disabled.",
            severity="high", cvss=7.4, published="2026-04-04T00:00:00Z",
            affects=(_range("pkg:pypi/paho-mqtt", "1.0.0", "2.0.0"),),
        ),
        Advisory(
            id="CVE-2026-20005",
            summary="Side-channel in the Zephyr crypto shim on selected targets.",
            severity="low", cvss=3.1, published="2026-02-18T00:00:00Z",
            affects=(_range("pkg:generic/zephyr", "3.0.0", "3.7.0"),),
        ),
    ], source="offline demonstration feed")


def _range(purl: str, introduced: str, fixed: str):
    from .vuln.feed import AffectedRange

    return AffectedRange(purl=purl, introduced=introduced, fixed=fixed)


def demo_vex(now: datetime) -> VexDocument:
    stamp = iso(now - timedelta(days=3))
    return VexDocument([
        VexStatement(
            vulnerability="CVE-2026-20001", products=("GEA-100",),
            status="not_affected", timestamp=stamp,
            justification="vulnerable_code_not_in_execute_path",
            impact_statement=(
                "zlib inflate is linked but only reached through the update "
                "verifier, which processes signed archives exclusively."
            ),
            author="k.mercier (product security)",
        ),
        VexStatement(
            vulnerability="CVE-2026-20003", products=("GEA-100",),
            status="not_affected", timestamp=stamp,
            justification="vulnerable_code_not_present",
            impact_statement="The tarfile module is stripped from the firmware image.",
            author="k.mercier (product security)",
        ),
        VexStatement(
            vulnerability="CVE-2026-20005", products=("GEA-100",),
            status="not_affected", timestamp=stamp,
            justification="inline_mitigations_already_exist",
            impact_statement="Crypto shim is disabled; the STM32H5 hardware "
                             "accelerator is used instead.",
            author="s.varga (firmware)",
        ),
        VexStatement(
            vulnerability="CVE-2026-20004", products=("GEA-100",),
            status="affected", timestamp=stamp,
            action_statement=(
                "Hostname verification is enabled by default from 2.3.0; operators "
                "on earlier builds must set mqtt.tls.verify_hostname=true."
            ),
            author="k.mercier (product security)",
        ),
        VexStatement(
            vulnerability="CVE-2026-20002", products=("GEA-100",),
            status="under_investigation",
            # Old enough to be flagged as stale by the audit: this is the
            # statement type that rots, and nothing else will tell you.
            timestamp=iso(now - timedelta(days=142)),
            author="s.varga (firmware)",
        ),
    ], author=MANUFACTURER)


def run(workdir: str) -> dict[str, Any]:
    """Run the full chain and return every artefact."""
    os.makedirs(workdir, exist_ok=True)
    clock = FrozenClock(DEMO_EPOCH)
    key = SigningKey.generate("release-signing-2026")
    public_keys = {key.key_id: key.public_key_b64}
    fleet = demo_fleet()
    product = fleet.products["GEA-100"]

    # 1 — SBOM for the build in the field ------------------------------------
    sbom = build_sbom(
        product_id="GEA-100", product_name=product.name, manufacturer=MANUFACTURER,
        firmware_version="2.3.0", components=demo_components(),
        generated_at=clock.now(),
    )
    sbom_report = coverage(sbom)

    # 2 — scan against the feed, then apply VEX -------------------------------
    feed = demo_feed()
    vex = demo_vex(clock.now())
    raw = scan(sboms={"GEA-100@2.3.0": sbom}, feed=feed, fleet=fleet, now=clock.now())
    triaged = scan(
        sboms={"GEA-100@2.3.0": sbom}, feed=feed, fleet=fleet, vex=vex, now=clock.now()
    )
    vex_audit = vex.audit(clock.now())

    # 3 — Article 14: the clock starts at awareness ---------------------------
    aware_at = clock.now() - timedelta(hours=1, minutes=20)
    register = Register()
    case = register.add(Case(
        case_id="CASE-2026-004",
        trigger="actively_exploited_vulnerability",
        product_id="GEA-100",
        advisory_id="CVE-2026-31337",
        aware_at=aware_at,
        aware_by="duty security officer (SOC handover, 07:20 UTC)",
        devices_affected=len({d for f in triaged["reportable"] for d in f["devices"]}),
        now=clock.now(),
    ))

    clock.advance(hours=2)   # early warning at aware + 3h20
    early = case.file("early_warning", {
        "notification_type": "actively exploited vulnerability",
        "manufacturer_name": MANUFACTURER,
        "product_identification": "GEA-100 inspection controller, firmware 2.3.0",
        "title": "Actively exploited heap overflow in bundled OpenSSL",
    }, clock.now())

    clock.advance(hours=44)  # notification at aware + 47h20
    notification = case.file("notification", {
        "general_nature": (
            "CVE-2026-31337: heap overflow in the OpenSSL certificate parser, "
            "reachable from the TLS handshake on the management interface. "
            "Exploitation observed against internet-exposed units."
        ),
        "corrective_measures_taken": (
            "Management interface restricted to the maintenance VLAN by remote "
            "configuration push; patched firmware 2.3.1 in validation."
        ),
        "user_measures": (
            "Restrict the management interface to a trusted network and install "
            "firmware 2.3.1 as soon as it is published."
        ),
    }, clock.now())

    # 4 — the corrective measure, and the update that carries it --------------
    clock.advance(days=2)
    patched_sbom = build_sbom(
        product_id="GEA-100", product_name=product.name, manufacturer=MANUFACTURER,
        firmware_version="2.3.1", components=demo_components(patched=True),
        generated_at=clock.now(),
    )
    sbom_delta = diff_sboms(sbom, patched_sbom)

    artifact_path = os.path.join(workdir, "GEA-100-2.3.1.bin")
    with open(artifact_path, "wb") as handle:
        handle.write(b"firmware image 2.3.1 for demonstration purposes")

    manifest = build_update_manifest(
        product_id="GEA-100", to_version="2.3.1", security_version=8,
        artifact_path=artifact_path, released_at=clock.now(), key=key,
        sbom_digest=digest(patched_sbom),
        changelog="Updates bundled OpenSSL to 3.0.15, remediating CVE-2026-31337.",
        fixes=("CVE-2026-31337",),
    )
    case.record_corrective_measure(clock.now())

    accepted = verify_update(
        manifest, public_keys=public_keys, current_version="2.3.0",
        current_security_version=7, product_id="GEA-100",
        artifact_path=artifact_path,
    )
    new_state = apply_update(accepted, current_security_version=7)

    # The rollback an attacker would serve: an older, validly signed build.
    stale_artifact = os.path.join(workdir, "GEA-100-2.2.1.bin")
    with open(stale_artifact, "wb") as handle:
        handle.write(b"firmware image 2.2.1 for demonstration purposes")
    stale_manifest = build_update_manifest(
        product_id="GEA-100", to_version="2.2.1", security_version=6,
        artifact_path=stale_artifact, released_at=clock.now() - timedelta(days=200),
        key=key, sbom_digest=digest(sbom),
        changelog="Historical build, validly signed at the time of release.",
    )
    refused = verify_update(
        stale_manifest, public_keys=public_keys,
        current_version=new_state["firmware_version"],
        current_security_version=new_state["security_version"],
        product_id="GEA-100", artifact_path=stale_artifact,
    )

    # 5 — final report, within 14 days of the corrective measure --------------
    clock.advance(days=9)
    final = case.file("final_report", {
        "description": (
            "Heap overflow in the OpenSSL certificate parser reachable from the "
            "TLS handshake on the GEA-100 management interface."
        ),
        "severity": "critical",
        "impact": (
            "Remote code execution on units whose management interface was "
            "reachable from an untrusted network. Three units affected."
        ),
        "security_update_details": (
            "Firmware 2.3.1, security version 8, OpenSSL 3.0.15. Signed manifest "
            "with rollback protection; mandatory update."
        ),
        "corrective_measure_available_at": manifest["released_at"],
    }, clock.now())

    # 6 — Annex VII pack, gaps and all ----------------------------------------
    pack = build_pack(
        product=product, generated_at=clock.now(), sbom=patched_sbom,
        device_count=len(fleet.devices_of("GEA-100")),
        firmware_versions=tuple(sorted(fleet.firmware_versions("GEA-100"))),
        cvd_policy_url="https://example.invalid/security/disclosure",
        update_policy=(
            "Signed CycloneDX-bound manifests, monotonic security version counter, "
            "mandatory installation for security releases."
        ),
        risk_assessment_ref=None,      # deliberately missing → appears in gaps
        standards=("EN 18031-1:2024",),
        declaration_ref=None,          # deliberately missing → appears in gaps
    )

    return {
        "fleet": fleet.to_document(),
        "support": fleet.support_report(clock.now()),
        "sbom": sbom,
        "sbom_coverage": sbom_report,
        "sbom_patched": patched_sbom,
        "sbom_diff": sbom_delta,
        "feed": feed.to_document(),
        "vex": vex.to_document(generated_at=DEMO_EPOCH, doc_id="urn:vex:gea-100:2026-09"),
        "vex_audit": vex_audit,
        "scan_raw": raw,
        "scan_triaged": triaged,
        "triage_line": triage_summary(triaged),
        "case": case.to_document(clock.now()),
        "dashboard": register.dashboard(clock.now()),
        "filings": [early.to_dict(), notification.to_dict(), final.to_dict()],
        "update_manifest": manifest,
        "update_accepted": accepted.to_dict(),
        "update_refused": refused.to_dict(),
        "device_state_after_update": new_state,
        "techdoc": pack,
        "techdoc_markdown": render_markdown(pack),
        "artifact_digest": digest_file(artifact_path),
    }


def write_artifacts(workdir: str, result: dict[str, Any]) -> dict[str, str]:
    import json

    paths: dict[str, str] = {}
    files = {
        "fleet.json": result["fleet"],
        "sbom-2.3.0.cdx.json": result["sbom"],
        "sbom-2.3.1.cdx.json": result["sbom_patched"],
        "sbom-diff.json": result["sbom_diff"],
        "advisories.json": result["feed"],
        "vex.openvex.json": result["vex"],
        "scan-raw.json": result["scan_raw"],
        "scan-triaged.json": result["scan_triaged"],
        "case-CASE-2026-004.json": result["case"],
        "update-manifest-2.3.1.json": result["update_manifest"],
        "support-report.json": result["support"],
        "annex-vii-pack.json": result["techdoc"],
    }
    for name, payload in files.items():
        path = os.path.join(workdir, name)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        paths[name] = path
    markdown = os.path.join(workdir, "annex-vii-pack.md")
    with open(markdown, "w", encoding="utf-8") as handle:
        handle.write(result["techdoc_markdown"])
    paths["annex-vii-pack.md"] = markdown
    return paths
