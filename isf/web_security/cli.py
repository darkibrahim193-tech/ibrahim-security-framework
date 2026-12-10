"""Command line interface for ISF Advanced Web Security."""

import argparse
import os
import sys

from . import VERSION
from .core.config import ScanConfig
from .core.report import render_console, write_html, write_json
from .menu import banner, web_security_menu
from .runner import ALL_MODULE_NAMES, run_scan


def build_parser():
    parser = argparse.ArgumentParser(
        prog="isf-web-security",
        description="ISF Advanced Web Security v{0} by DARK IBRAHIM "
                    "(GitHub: darkibrahim193-tech, Telegram: @Hunter_1B4H14). "
                    "Authorized security testing only.".format(VERSION),
    )
    parser.add_argument("target", nargs="?", default="",
                        help="target URL, e.g. https://example.com")
    parser.add_argument("--modules", default="",
                        help="comma-separated modules (default: all). "
                             "Available: {0}".format(",".join(ALL_MODULE_NAMES)))
    parser.add_argument("--cookie", default=None,
                        help="session cookie (or set ISF_COOKIE)")
    parser.add_argument("--second-cookie", default=None,
                        help="second account cookie for access-control checks "
                             "(or set ISF_SECOND_COOKIE)")
    parser.add_argument("--header", action="append", default=[], metavar="'K: V'",
                        help="extra request header, repeatable")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="request timeout in seconds (default: 10)")
    parser.add_argument("--delay", type=float, default=0.0,
                        help="delay between requests in seconds (default: 0)")
    parser.add_argument("--max-pages", type=int, default=20,
                        help="maximum pages to crawl (default: 20)")
    parser.add_argument("--insecure", action="store_true",
                        help="do not verify TLS certificates")
    parser.add_argument("--allow-private", action="store_true",
                        help="allow a private/loopback target you own "
                             "(local testing only)")
    parser.add_argument("--output-dir", default="reports",
                        help="report directory (default: reports)")
    parser.add_argument("--format", choices=("console", "json", "html", "all"),
                        default="all", help="report format (default: all)")
    parser.add_argument("--i-have-permission", action="store_true",
                        help="confirm you are authorized to test the target")
    parser.add_argument("--oob-callback", default="",
                        help="out-of-band callback URL for SSRF checks")
    parser.add_argument("--stored-submit-url", default="",
                        help="URL that accepts stored content submissions")
    parser.add_argument("--stored-view-url", default="",
                        help="URL where stored content is displayed")
    parser.add_argument("--stored-param", default="comment",
                        help="stored content parameter name (default: comment)")
    parser.add_argument("--idor-ids", default="",
                        help="comma-separated object IDs for IDOR checks")
    parser.add_argument("--menu", action="store_true",
                        help="open the interactive menu")
    parser.add_argument("--no-color", action="store_true",
                        help="disable colored output")
    parser.add_argument("--verbose", action="store_true",
                        help="show module progress")
    parser.add_argument("--version", action="version",
                        version="ISF Advanced Web Security v{0}".format(VERSION))
    return parser


def _parse_headers(raw_headers):
    headers = {}
    for raw in raw_headers or []:
        if ":" not in raw:
            raise ValueError("Header must look like 'Name: value': {0!r}".format(raw))
        name, value = raw.split(":", 1)
        name = name.strip()
        if not name:
            raise ValueError("Header name is empty: {0!r}".format(raw))
        headers[name] = value.strip()
    return headers


def main(argv=None):
    # type: (object) -> int
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.menu:
        try:
            return web_security_menu() or 0
        except KeyboardInterrupt:
            print("\nInterrupted.", file=sys.stderr)
            return 130
    if not args.target:
        parser.print_usage(sys.stderr)
        print("error: a target URL is required (or use --menu)", file=sys.stderr)
        return 2

    target = args.target.strip()
    if "://" not in target:
        target = "https://" + target

    modules = None
    if args.modules.strip():
        modules = [m.strip().lower() for m in args.modules.split(",") if m.strip()]
        unknown = [m for m in modules if m not in ALL_MODULE_NAMES]
        if unknown:
            print("error: unknown module(s): {0}. Available: {1}".format(
                ", ".join(unknown), ", ".join(ALL_MODULE_NAMES)), file=sys.stderr)
            return 2

    try:
        headers = _parse_headers(args.header)
    except ValueError as exc:
        print("error: {0}".format(exc), file=sys.stderr)
        return 2

    color = (not args.no_color) and sys.stdout.isatty()
    print(banner(color=color))
    print("")

    permission = bool(args.i_have_permission)
    if not permission:
        if sys.stdin.isatty():
            print("Authorized security testing only.")
            try:
                answer = input(
                    "Do you have permission to test {0}? [y/N]: ".format(target)
                ).strip().lower()
            except (EOFError, KeyboardInterrupt):
                answer = ""
            permission = answer in ("y", "yes")
        if not permission:
            print("error: permission not confirmed. Re-run with "
                  "--i-have-permission once you are authorized to test "
                  "this target. No requests were sent.", file=sys.stderr)
            return 2

    config = ScanConfig(
        target=target,
        modules=modules,
        cookie=args.cookie if args.cookie is not None else os.environ.get("ISF_COOKIE", ""),
        second_cookie=(args.second_cookie if args.second_cookie is not None
                       else os.environ.get("ISF_SECOND_COOKIE", "")),
        headers=headers,
        timeout=args.timeout,
        delay=args.delay,
        max_pages=args.max_pages,
        insecure=args.insecure,
        allow_private=args.allow_private,
        output_dir=args.output_dir,
        format=args.format,
        permission=permission,
        oob_callback=args.oob_callback,
        stored_submit_url=args.stored_submit_url,
        stored_view_url=args.stored_view_url,
        stored_param=args.stored_param,
        idor_ids=[i.strip() for i in args.idor_ids.split(",") if i.strip()],
        verbose=args.verbose,
    )

    print("[*] Scanning {0} ...".format(target))
    try:
        findings = run_scan(config)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    except PermissionError as exc:
        print("error: {0}".format(exc), file=sys.stderr)
        return 2
    except ValueError as exc:
        print("error: {0}".format(exc), file=sys.stderr)
        return 2

    secrets = config.secrets()
    try:
        if args.format in ("console", "all"):
            print("")
            print(render_console(findings, color=color, secrets=secrets))
        if args.format in ("json", "all"):
            json_path = os.path.join(args.output_dir, "report.json")
            write_json(findings, json_path, secrets=secrets)
            print("JSON report: {0}".format(json_path))
        if args.format in ("html", "all"):
            html_path = os.path.join(args.output_dir, "report.html")
            write_html(findings, html_path, secrets=secrets)
            print("HTML report: {0}".format(html_path))
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    except OSError as exc:
        print("error: could not write report: {0}".format(exc),
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
