"""Command line interface.

``crab deadlines`` is the one to reach for first. It answers the only question
that matters at the moment something is found — *when is this due?* — from a
single timestamp, with no project setup, in under a second. Everything else in
this repository exists to make the answer to that question survivable.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import timedelta
from typing import Any

from . import __version__
from .clock import SystemClock, iso, parse_iso
from .fleet import Fleet
from .reporting.article14 import (
    EARLY_WARNING_HOURS,
    FINAL_INCIDENT_MONTHS,
    FINAL_VULNERABILITY_DAYS,
    NOTIFICATION_HOURS,
    RECIPIENTS,
    TRIGGERS,
)
from .sbom import Component, build_sbom, coverage, diff_sboms, validate_sbom
from .updates import verify_update
from .vex import VexDocument
from .vuln import AdvisoryFeed, scan, triage_summary


class InputUnreadable(Exception):
    """A file this tool was pointed at cannot be read as the JSON it expects."""


def _load(path: str) -> Any:
    """Read a JSON input, turning every failure into a stated reason.

    A tool whose output is a compliance artefact must not answer a wrong path
    with a stack trace. The operator cannot tell, from a traceback, whether the
    scan found nothing or never ran — and those have opposite consequences on
    11 September 2026.
    """
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        raise InputUnreadable(f"file not found: {path}") from None
    except IsADirectoryError:
        raise InputUnreadable(f"path is a directory, not a file: {path}") from None
    except PermissionError:
        raise InputUnreadable(f"permission denied: {path}") from None
    except UnicodeDecodeError as exc:
        raise InputUnreadable(f"{path} is not UTF-8 text: {exc}") from None
    except json.JSONDecodeError as exc:
        raise InputUnreadable(f"{path} is not valid JSON: {exc}") from None
    except OSError as exc:
        raise InputUnreadable(f"cannot read {path}: {exc}") from None


def _dump(path: str, payload: Any) -> None:
    import os

    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
        handle.write("\n")


# ------------------------------------------------------------------- deadlines
def cmd_deadlines(args: argparse.Namespace) -> int:
    aware = parse_iso(args.aware_at)
    now = SystemClock().now()
    if aware > now:
        print("awareness timestamp is in the future", file=sys.stderr)
        return 2

    early = aware + timedelta(hours=EARLY_WARNING_HOURS)
    notification = aware + timedelta(hours=NOTIFICATION_HOURS)

    print(f"Article 14 clock — aware at {iso(aware)}")
    print(f"  recipients: {', '.join(RECIPIENTS)}, single reporting entry point")
    print()
    for label, due in (("early warning  (24h)", early),
                       ("notification   (72h)", notification)):
        remaining = due - now
        state = "OVERDUE" if remaining.total_seconds() < 0 else "due in"
        hours = abs(remaining.total_seconds()) / 3600
        print(f"  {label}  {iso(due)}   {state} {hours:.1f}h")

    print()
    if args.trigger == "actively_exploited_vulnerability":
        if args.corrective_measure_at:
            final = parse_iso(args.corrective_measure_at) + timedelta(
                days=FINAL_VULNERABILITY_DAYS
            )
            print(f"  final report  (14d)  {iso(final)}   "
                  f"from the corrective measure becoming available")
        else:
            print("  final report  (14d)  clock not started — it runs from the date "
                  "a corrective or mitigating measure becomes available")
    else:
        print(f"  final report  ({FINAL_INCIDENT_MONTHS}mo) runs one calendar "
              f"month from the 72-hour notification, once that is filed")
    return 0


# ------------------------------------------------------------------------ sbom
def cmd_sbom_build(args: argparse.Namespace) -> int:
    manifest = _load(args.manifest)
    document = build_sbom(
        product_id=manifest["product_id"],
        product_name=manifest["product_name"],
        manufacturer=manifest["manufacturer"],
        firmware_version=manifest["firmware_version"],
        components=[Component.from_dict(c) for c in manifest["components"]],
        generated_at=SystemClock().now(),
        firmware_sha256=manifest.get("firmware_sha256"),
    )
    _dump(args.out, document)
    report = coverage(document)
    print(f"SBOM written to {args.out}")
    print(f"  {report['components']} components, "
          f"{report['matchable_pct']}% matchable, max depth {report['max_depth']}")
    for finding in report["findings"]:
        print(f"  ! {finding}")
    return 0


def cmd_sbom_coverage(args: argparse.Namespace) -> int:
    report = coverage(validate_sbom(_load(args.sbom)))
    print(json.dumps(report, indent=2, ensure_ascii=False))
    # A non-zero exit when the SBOM cannot do its job: this belongs in CI.
    return 0 if not report["findings"] else 1


def cmd_sbom_diff(args: argparse.Namespace) -> int:
    result = diff_sboms(_load(args.old), _load(args.new))
    print(result["summary"])
    for row in result["changed"]:
        print(f"  ~ {row['component']}: {row['from']} → {row['to']}")
    for row in result["added"]:
        print(f"  + {row['component']} {row['version']}")
    for row in result["removed"]:
        print(f"  - {row['component']} {row['version']}")
    return 0


# ------------------------------------------------------------------------ scan
def cmd_scan(args: argparse.Namespace) -> int:
    sboms: dict[str, Any] = {}
    for path in args.sbom:
        document = validate_sbom(_load(path))
        component = document["metadata"]["component"]
        product_id = component["name"]
        for prop in document["metadata"].get("properties", []):
            if prop.get("name") == "cra:product_id":
                product_id = prop["value"]
        sboms[f"{product_id}@{component['version']}"] = document

    result = scan(
        sboms=sboms,
        feed=AdvisoryFeed.from_document(_load(args.feed)),
        fleet=Fleet.from_document(_load(args.fleet)) if args.fleet else None,
        vex=VexDocument.from_document(_load(args.vex)) if args.vex else None,
        now=SystemClock().now(),
    )
    print(triage_summary(result))
    print()
    for finding in result["reportable"]:
        print(f"  ⚠ {finding['advisory_id']}  {finding['component']} "
              f"{finding['component_version']}  ({finding['device_count']} device(s))")
        print(f"      {finding['summary']}")
    for finding in result["actionable"]:
        if finding["reportable"]:
            continue
        print(f"  · {finding['advisory_id']}  {finding['component']} "
              f"{finding['component_version']}  [{finding['severity']}]"
              f"{'  VEX: ' + finding['vex_status'] if finding['vex_status'] else ''}")
    if args.out:
        _dump(args.out, result)
        print(f"\nfull result written to {args.out}")
    return 1 if result["counts"]["reportable"] else 0


# --------------------------------------------------------------------- support
def cmd_support(args: argparse.Namespace) -> int:
    fleet = Fleet.from_document(_load(args.fleet))
    report = fleet.support_report(SystemClock().now(), horizon_days=args.horizon)
    print(f"support position as of {report['as_of']}  "
          f"(horizon {report['horizon_days']} days)")
    for row in report["expired"]:
        print(f"  ✗ {row['product_id']:<10} out of support since "
              f"{row['support_period_end'][:10]}  · {row['devices']} device(s)")
    for row in report["expiring"]:
        print(f"  ! {row['product_id']:<10} {row['days_remaining']:>5} days left "
              f"· {row['devices']} device(s) · retain techdoc until "
              f"{row['techdoc_retention_until'][:10]}")
    for row in report["supported"]:
        print(f"  ✓ {row['product_id']:<10} {row['days_remaining']:>5} days left "
              f"· {row['devices']} device(s)")
    print(f"\n  {report['devices_out_of_support']} device(s) out of support, "
          f"{report['devices_expiring']} expiring within the horizon")
    return 1 if report["expired"] else 0


# ---------------------------------------------------------------------- update
def cmd_update_verify(args: argparse.Namespace) -> int:
    keys = _load(args.keys)
    decision = verify_update(
        _load(args.manifest),
        public_keys=keys,
        current_version=args.current_version,
        current_security_version=args.current_security_version,
        product_id=args.product,
        artifact_path=args.artifact,
    )
    print("ACCEPTED" if decision.accepted else "REFUSED")
    for name, passed in decision.checks:
        print(f"  [{'ok' if passed else 'FAIL'}] {name}")
    for reason in decision.reasons:
        print(f"  - {reason}")
    return 0 if decision.accepted else 1


# ------------------------------------------------------------------------ demo
def cmd_demo(args: argparse.Namespace) -> int:
    from .demo import run, write_artifacts

    result = run(args.out)
    paths = write_artifacts(args.out, result)

    raw, triaged = result["scan_raw"]["counts"], result["scan_triaged"]["counts"]
    print(f"cra-in-a-box demonstration — artefacts in {args.out}\n")
    print("  SBOM      ", f"{result['sbom_coverage']['components']} components, "
                          f"{result['sbom_coverage']['matchable_pct']}% matchable")
    print("  scan      ", result["triage_line"])
    print("  VEX audit ",
          f"{len(result['vex_audit']['stale'])} stale 'under_investigation' "
          f"statement(s)")
    print()
    print("  Article 14 case", result["case"]["case_id"],
          f"— aware at {result['case']['aware_at']}")
    for stage in result["case"]["status"]["stages"]:
        print(f"    {stage['stage']:<14} due {stage['due_at']}  "
              f"{stage['state']}")
    print()
    print("  update 2.3.1 accepted:", result["update_accepted"]["accepted"])
    print("  rollback to 2.2.1    :", result["update_refused"]["accepted"],
          "←", result["update_refused"]["reasons"][0][:90])
    print()
    print(f"  Annex VII pack: {len(result['techdoc']['gaps'])} gap(s), "
          f"retain until {result['techdoc']['retention_until'][:10]}")
    print()
    for name in sorted(paths):
        print(f"    {paths[name]}")
    del raw, triaged
    return 0


# ------------------------------------------------------------------------ main
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crab",
        description="cra-in-a-box — the Cyber Resilience Act chain, offline.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    deadlines = sub.add_parser(
        "deadlines", help="compute the Article 14 deadlines from an awareness time"
    )
    deadlines.add_argument("--aware-at", required=True,
                           help="RFC 3339 timestamp, e.g. 2026-09-15T07:20:00Z")
    deadlines.add_argument("--trigger", choices=TRIGGERS,
                           default="actively_exploited_vulnerability")
    deadlines.add_argument("--corrective-measure-at", default=None)
    deadlines.set_defaults(func=cmd_deadlines)

    sbom = sub.add_parser("sbom", help="build and inspect SBOMs")
    sbom_sub = sbom.add_subparsers(dest="sbom_command", required=True)

    build = sbom_sub.add_parser("build", help="build a CycloneDX 1.6 SBOM")
    build.add_argument("--manifest", required=True)
    build.add_argument("--out", required=True)
    build.set_defaults(func=cmd_sbom_build)

    cov = sbom_sub.add_parser("coverage", help="score an SBOM's usability")
    cov.add_argument("--sbom", required=True)
    cov.set_defaults(func=cmd_sbom_coverage)

    diff = sbom_sub.add_parser("diff", help="what changed between two builds")
    diff.add_argument("--old", required=True)
    diff.add_argument("--new", required=True)
    diff.set_defaults(func=cmd_sbom_diff)

    scan_cmd = sub.add_parser("scan", help="SBOM × advisories × VEX")
    scan_cmd.add_argument("--sbom", action="append", required=True)
    scan_cmd.add_argument("--feed", required=True)
    scan_cmd.add_argument("--fleet", default=None)
    scan_cmd.add_argument("--vex", default=None)
    scan_cmd.add_argument("--out", default=None)
    scan_cmd.set_defaults(func=cmd_scan)

    support = sub.add_parser("support", help="Article 13(8) support position")
    support.add_argument("--fleet", required=True)
    support.add_argument("--horizon", type=int, default=365)
    support.set_defaults(func=cmd_support)

    update = sub.add_parser("update", help="update manifests")
    update_sub = update.add_subparsers(dest="update_command", required=True)
    verify = update_sub.add_parser("verify", help="device-side verification")
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--keys", required=True, help="JSON map key_id -> base64 key")
    verify.add_argument("--product", required=True)
    verify.add_argument("--current-version", required=True)
    verify.add_argument("--current-security-version", type=int, required=True)
    verify.add_argument("--artifact", default=None)
    verify.set_defaults(func=cmd_update_verify)

    demo = sub.add_parser("demo", help="run the whole chain end to end")
    demo.add_argument("--out", default="./run")
    demo.set_defaults(func=cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except InputUnreadable as exc:
        # Exit 2, deliberately distinct from the 1 that means "this tool ran and
        # found something you must act on". A CI job has to be able to tell a
        # reportable finding from a broken invocation.
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
