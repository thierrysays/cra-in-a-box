"""The chain end to end, and the commands an operator actually types."""

from __future__ import annotations

import json
import os

import pytest

from cra_in_a_box.cli import main
from cra_in_a_box.demo import run, write_artifacts


# ------------------------------------------------------------------- the chain
def test_the_whole_chain_runs(tmp_path):
    result = run(str(tmp_path))

    # SBOM: honest about the component that cannot be matched.
    assert result["sbom_coverage"]["matchable_pct"] < 100

    # Triage: VEX removes work without removing the legal deadline.
    raw = result["scan_raw"]["counts"]
    triaged = result["scan_triaged"]["counts"]
    assert triaged["actionable"] < raw["actionable"]
    assert triaged["reportable"] == raw["reportable"] == 1

    # Article 14: three stages, all on time.
    stages = {s["stage"]: s for s in result["case"]["status"]["stages"]}
    assert all(s["state"] == "filed" for s in stages.values())
    assert result["case"]["status"]["breaches"] == 0

    # Update: forward accepted, backward refused.
    assert result["update_accepted"]["accepted"] is True
    assert result["update_refused"]["accepted"] is False
    assert any("rollback refused" in r for r in result["update_refused"]["reasons"])

    # Annex VII: incomplete, and says which elements are missing.
    assert result["techdoc"]["complete"] is False
    assert result["techdoc"]["gaps"]


def test_the_chain_is_deterministic(tmp_path):
    a = run(str(tmp_path / "a"))
    b = run(str(tmp_path / "b"))
    assert a["sbom"] == b["sbom"]
    assert a["scan_triaged"]["counts"] == b["scan_triaged"]["counts"]
    assert a["case"]["status"] == b["case"]["status"]
    assert a["techdoc"]["gaps"] == b["techdoc"]["gaps"]


def test_the_patch_closes_the_finding_that_had_a_deadline(tmp_path):
    result = run(str(tmp_path))
    changed = {row["component"] for row in result["sbom_diff"]["changed"]}
    assert "pkg:deb/debian/openssl" in changed
    assert result["update_manifest"]["fixes"] == ["CVE-2026-31337"]


def test_artifacts_are_written(tmp_path):
    result = run(str(tmp_path))
    paths = write_artifacts(str(tmp_path), result)
    for name in ("sbom-2.3.0.cdx.json", "vex.openvex.json",
                 "case-CASE-2026-004.json", "annex-vii-pack.md"):
        assert os.path.exists(paths[name])
    with open(paths["sbom-2.3.0.cdx.json"], encoding="utf-8") as handle:
        assert json.load(handle)["specVersion"] == "1.6"


# ---------------------------------------------------------------------- CLI
def test_demo_command(tmp_path, capsys):
    assert main(["demo", "--out", str(tmp_path / "run")]) == 0
    output = capsys.readouterr().out
    assert "raw match(es)" in output
    assert "rollback to 2.2.1" in output
    assert "Annex VII pack" in output


def test_deadlines_command_prints_both_early_clocks(capsys):
    # A date safely in the past: the command reads the wall clock, because the
    # question it answers ("how long have I got?") is meaningless without it.
    assert main(["deadlines", "--aware-at", "2026-08-01T07:20:00Z"]) == 0
    output = capsys.readouterr().out
    assert "2026-08-02T07:20:00.000Z" in output   # +24h
    assert "2026-08-04T07:20:00.000Z" in output   # +72h
    assert "clock not started" in output


def test_deadlines_command_refuses_a_future_awareness(capsys):
    assert main(["deadlines", "--aware-at", "2030-01-01T00:00:00Z"]) == 2


def test_deadlines_command_handles_the_incident_clock(capsys):
    assert main(["deadlines", "--aware-at", "2026-08-01T07:20:00Z",
                 "--trigger", "severe_incident"]) == 0
    assert "one month from the" in capsys.readouterr().out


def test_scan_command_exits_non_zero_when_something_is_reportable(tmp_path, capsys):
    out = str(tmp_path / "run")
    main(["demo", "--out", out])
    capsys.readouterr()
    code = main([
        "scan",
        "--sbom", os.path.join(out, "sbom-2.3.0.cdx.json"),
        "--feed", os.path.join(out, "advisories.json"),
        "--fleet", os.path.join(out, "fleet.json"),
        "--vex", os.path.join(out, "vex.openvex.json"),
    ])
    assert code == 1                       # CI should fail on this
    assert "CVE-2026-31337" in capsys.readouterr().out


def test_scan_command_is_clean_on_the_patched_build(tmp_path, capsys):
    out = str(tmp_path / "run")
    main(["demo", "--out", out])
    capsys.readouterr()
    code = main([
        "scan",
        "--sbom", os.path.join(out, "sbom-2.3.1.cdx.json"),
        "--feed", os.path.join(out, "advisories.json"),
        "--fleet", os.path.join(out, "fleet.json"),
    ])
    assert code == 0


def test_sbom_coverage_command_fails_on_an_unmatchable_sbom(tmp_path, capsys):
    out = str(tmp_path / "run")
    main(["demo", "--out", out])
    capsys.readouterr()
    assert main(["sbom", "coverage", "--sbom",
                 os.path.join(out, "sbom-2.3.0.cdx.json")]) == 1
    assert "matchable_pct" in capsys.readouterr().out


def test_sbom_diff_command(tmp_path, capsys):
    out = str(tmp_path / "run")
    main(["demo", "--out", out])
    capsys.readouterr()
    assert main(["sbom", "diff",
                 "--old", os.path.join(out, "sbom-2.3.0.cdx.json"),
                 "--new", os.path.join(out, "sbom-2.3.1.cdx.json")]) == 0
    output = capsys.readouterr().out
    assert "3.0.11 → 3.0.15" in output
    assert "0 added" in output


def test_sbom_build_command(tmp_path, capsys):
    manifest = {
        "product_id": "P1",
        "product_name": "Product One",
        "manufacturer": "M",
        "firmware_version": "1.0.0",
        "components": [
            {"name": "zlib", "version": "1.3", "purl": "pkg:deb/debian/zlib@1.3",
             "licenses": ["Zlib"], "supplier": "zlib", "depth": 1},
            {"name": "blob", "version": "2", "supplier": "vendor", "depth": 1},
        ],
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    out = str(tmp_path / "sbom.json")
    assert main(["sbom", "build", "--manifest", str(manifest_path), "--out", out]) == 0
    output = capsys.readouterr().out
    assert "2 components" in output
    assert "no PURL" in output


def test_support_command(tmp_path, capsys):
    out = str(tmp_path / "run")
    main(["demo", "--out", out])
    capsys.readouterr()
    assert main(["support", "--fleet", os.path.join(out, "fleet.json")]) == 0
    output = capsys.readouterr().out
    assert "GEA-10" in output
    assert "device(s)" in output


def test_update_verify_command_refuses_a_rollback(tmp_path, capsys):
    from cra_in_a_box.canonical import SigningKey
    from cra_in_a_box.updates import build_update_manifest
    from datetime import datetime, timezone

    key = SigningKey.generate("k1")
    artifact = tmp_path / "fw.bin"
    artifact.write_bytes(b"image")
    manifest = build_update_manifest(
        product_id="P1", to_version="1.0.0", security_version=2,
        artifact_path=str(artifact),
        released_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        key=key, sbom_digest="sha256:" + "00" * 32,
        changelog="An older build, validly signed at the time.",
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    keys_path = tmp_path / "keys.json"
    keys_path.write_text(json.dumps({key.key_id: key.public_key_b64}), encoding="utf-8")

    code = main(["update", "verify", "--manifest", str(manifest_path),
                 "--keys", str(keys_path), "--product", "P1",
                 "--current-version", "2.0.0", "--current-security-version", "5",
                 "--artifact", str(artifact)])
    assert code == 1
    output = capsys.readouterr().out
    assert "REFUSED" in output
    assert "anti_rollback" in output
