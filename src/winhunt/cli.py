# Module: command line
# Author: cagri-yalcin

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from winhunt import __version__
from winhunt.events import UnsafeXML, parse_file
from winhunt.report import build_report, format_console, write_html, write_json
from winhunt.rules import run_rules

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="winhunt", description="Hunt for attacks in Windows event logs (read-only).")
    p.add_argument("files", nargs="*", type=Path, help="XML exported with: wevtutil qe Security /f:xml > sec.xml")
    p.add_argument("--live", action="store_true", help="Read this Windows machine's logs (run as Administrator)")
    p.add_argument("--days", type=int, default=7, help="With --live: how many days back (1-90, default 7)")
    p.add_argument("--out", type=Path, help="Write report.json and report.html to this folder")
    p.add_argument("--only", help="Comma-separated rule IDs, e.g. WH-001,WH-006")
    p.add_argument("--fail-on", choices=("critical", "high", "medium", "low"),
                   help="Exit with code 1 if a finding of this severity or worse exists (for CI)")
    p.add_argument("--version", action="version", version=f"winhunt {__version__}")
    return p


def main(argv: list[str] | None = None, runner=None) -> int:
    args = build_parser().parse_args(argv)
    if not args.files and not args.live:
        build_parser().print_usage(sys.stderr)
        print("winhunt: give XML files or --live", file=sys.stderr)
        return EXIT_ERROR
    if not 1 <= args.days <= 90:
        print("winhunt: --days must be between 1 and 90", file=sys.stderr)
        return EXIT_ERROR

    events, sources, collection = [], [], {}
    for path in args.files:
        try:
            found = parse_file(path)
        except (OSError, ValueError, UnsafeXML) as exc:
            print(f"winhunt: {path}: {exc}", file=sys.stderr)
            return EXIT_ERROR
        except Exception as exc:  # malformed XML
            print(f"winhunt: {path}: not a valid event XML file ({type(exc).__name__}: {exc})", file=sys.stderr)
            return EXIT_ERROR
        events += found
        sources.append({"file": path.name, "events": len(found)})
    if args.live:
        from winhunt.collect import collect

        try:
            live, collection = collect(args.days, **({"runner": runner} if runner else {}))
        except RuntimeError as exc:
            print(f"winhunt: {exc}", file=sys.stderr)
            return EXIT_ERROR
        events += live
        sources.append({"live": True, "days": args.days, "events": len(live)})
    events.sort(key=lambda e: (e.time, e.record_id))

    only = {x.strip().lower() for x in args.only.split(",")} if args.only else None
    findings = run_rules(events, only)
    report = build_report(events, findings, sources, collection)
    print(format_console(report))
    if args.out:
        print(f"\n[report] {write_json(report, args.out / 'report.json')}")
        print(f"[report] {write_html(report, args.out / 'report.html')}")

    if args.fail_on:
        order = ["critical", "high", "medium", "low"]
        worst = order[: order.index(args.fail_on) + 1]
        if any(f.level in worst for f in findings):
            return EXIT_FINDINGS
    return EXIT_OK
