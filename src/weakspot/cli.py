"""Command line: scan, authorize, demo."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, report
from .client import Origin, TargetError
from .findings import KINDS, SEVERITIES
from .permission import VERIFY_PATH, token_for
from .scanner import PermissionRefused, Result, scan


def _number(low: float, high: float, kind=float):
    def read(text: str):
        value = kind(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return value
    return read


def _header(text: str) -> tuple[str, str]:
    name, sep, value = text.partition(":")
    if not sep or not name.strip() or "\n" in text or "\r" in text:
        raise argparse.ArgumentTypeError("write it as 'Name: value'")
    return name.strip(), value.strip()


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="weakspot", description="Find security weaknesses in websites you are allowed to test.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan one website")
    s.add_argument("url")
    s.add_argument("--active", action="store_true", help="also send harmless test input (needs the permission file)")
    s.add_argument("--include-post-forms", action="store_true",
                   help="with --active, also submit forms; this can store test entries, so use a test copy of the site")
    s.add_argument("--rate", type=_number(0.1, 20), default=5.0, help="most requests per second, up to 20 (default 5)")
    s.add_argument("--max-pages", type=_number(1, 500, int), default=40)
    s.add_argument("--max-requests", type=_number(1, 5000, int), default=600)
    s.add_argument("--header", action="append", type=_header, default=[], metavar="'Name: value'",
                   help="send this header too, for example a test account's cookie")
    s.add_argument("--out", type=Path, default=Path("weakspot-report"), help="folder for the report")
    s.add_argument("--fail-on", choices=SEVERITIES, help="exit with 1 if anything this serious is found")
    s.add_argument("--login-url", help="with --active, sign in by posting to this URL first")
    s.add_argument("--login-data", metavar="'user=a&pass=b'", help="form fields for --login-url")

    a = sub.add_parser("authorize", help="get the permission file for a site you control")
    a.add_argument("url")

    d = sub.add_parser("demo", help="scan a bundled, deliberately vulnerable shop on this computer")
    d.add_argument("--out", type=Path, default=Path("weakspot-demo"))
    d.add_argument("--serve", action="store_true", help="only run the vulnerable shop, so you can look around it")
    return p


def _summary(result: Result) -> str:
    lines = [""]
    for f in result.findings:
        place = f.path + (f" [{f.param}]" if f.param else "")
        sure = "" if f.confidence == "confirmed" else " (likely)"
        lines.append(f"{f.severity.upper():<9}{KINDS[f.kind].title}{sure}\n{'':9}{f.method} {place}")
    counts = ", ".join(f"{n} {s}" for s, n in result.counts().items() if n) or "nothing found"
    lines.append(f"\nGrade {result.grade} ({result.score}/100). {result.headline}")
    lines.append(f"{len(result.findings)} weaknesses: {counts}. "
                 f"{len(result.requests)} requests in {result.seconds:.1f} s.")
    lines += [f"Note: {n}" for n in result.notes]
    return "\n".join(lines)


def _demo(args) -> int:
    from .demo_shop import Shop
    if args.serve:
        with Shop() as shop:
            print(f"The vulnerable shop is at {shop.url} (this computer only). Press Ctrl+C to stop.")
            try:
                while True:
                    input()
            except (KeyboardInterrupt, EOFError):
                return 0
    results = []
    for label, repaired in (("As built", False), ("Repaired", True)):
        with Shop(repaired=repaired) as shop:
            print(f"\n=== {label}: {shop.url}")
            result = scan(shop.url, run_active=True, include_post=True, rate=1000, on_event=print)
            print(_summary(result))
            results.append((label, result))
    print(f"\nReport: {report.write(args.out, results)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "demo":
            return _demo(args)
        origin = Origin.parse(args.url)
        if args.command == "authorize":
            print(f"Put this one line in a file at {origin}{VERIFY_PATH}\n\n{token_for(origin)}\n\n"
                  f"Then run: weakspot scan {origin}/ --active\n"
                  "Only do this for a site you own or have written permission to test.")
            return 0
        if args.include_post_forms and not args.active:
            print("--include-post-forms only works together with --active", file=sys.stderr)
            return 2
        login = None
        if args.login_url:
            from urllib.parse import parse_qsl
            if not args.active:
                print("--login-url only works together with --active", file=sys.stderr)
                return 2
            if Origin.parse(args.login_url) != origin:
                print("--login-url must be on the same site as the scan target", file=sys.stderr)
                return 2
            login = (args.login_url, dict(parse_qsl(args.login_data or "", keep_blank_values=True)))
        result = scan(args.url, run_active=args.active, include_post=args.include_post_forms, rate=args.rate,
                      max_pages=args.max_pages, max_requests=args.max_requests,
                      headers=dict(args.header), login=login, on_event=print)
    except PermissionRefused as exc:
        print(f"Active checks refused. {exc}.\nRun: weakspot authorize {origin}\n"
              "Without --active, the scan only reads pages the way a visitor would.", file=sys.stderr)
        return 2
    except TargetError as exc:
        print(f"Cannot scan: {exc}", file=sys.stderr)
        return 2
    print(_summary(result))
    print(f"Report: {report.write(args.out, [(origin.host, result)])}")
    if args.fail_on and any(f.rank >= SEVERITIES.index(args.fail_on) for f in result.findings):
        return 1
    return 0 if result.complete else 3
