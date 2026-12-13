"""Command line: parse arguments, run the engine, write the one HTML report
a run is allowed to produce -- or say plainly that nothing was confirmed."""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import List, Optional

from . import __version__, engine, htmlreport, tester


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="apihunt",
        description="Crawl a target, mine its JavaScript for API endpoints, prove which "
                     "ones are live, and report only those that demonstrably leak data or "
                     "secrets.",
    )
    target = p.add_mutually_exclusive_group(required=True)
    target.add_argument("-u", "--url", help="a single target: a domain or a full URL")
    target.add_argument("-l", "--list", help="a file with one target per line")
    target.add_argument("-j", "--js-list",
                        help="a file with one JavaScript URL per line. No crawl: exactly these "
                             "files are fetched and mined, then every endpoint they define goes "
                             "through the same live + impact checks. URLs are grouped into one "
                             "run per registrable domain.")
    p.add_argument("--base", default="",
                    help="with --js-list: the app origin relative endpoints ('/api/x') resolve "
                         "against, e.g. https://app.example.com. Default: each JS file's own "
                         "origin -- set this when the files sit on a CDN/static host. Must be "
                         "in the same registrable domain as the files.")

    p.add_argument("--include-subdomains", dest="include_subdomains",
                    action="store_true", default=True,
                    help="allow *.target as well as target (default: on)")
    p.add_argument("--no-subdomains", dest="include_subdomains", action="store_false",
                    help="only the exact host given, no subdomains")

    p.add_argument("--max-pages", type=int, default=40, help="pages to crawl per target (default: 40)")
    p.add_argument("--max-depth", type=int, default=3, help="link-follow depth (default: 3)")
    p.add_argument("--max-js", type=int, default=60, help="JS sources to mine per target (default: 60)")

    p.add_argument("--methods", default="GET,HEAD",
                    help="comma-separated methods to actually send when extracted "
                         "(default: GET,HEAD -- the safe, idempotent ones)")
    p.add_argument("--unsafe-methods", action="store_true",
                    help="also send POST, PUT, PATCH, DELETE calls the JavaScript defines. "
                         "These can change state on the target -- only pass this on a target "
                         "you are authorised to test that way.")
    p.add_argument("--dry-run", action="store_true",
                    help="extract and list candidate endpoints; send no requests at all")

    # --- impact / identity --------------------------------------------------
    p.add_argument("--me", action="append", default=[], metavar="MARKER",
                    help="a marker that identifies YOUR own account: your email, username, "
                         "or numeric id. Repeatable. Lets apihunt tell your own data apart from "
                         "a leak, and is required for --idor. Without it, an exposure must carry "
                         "3+ person records (one could be yours) before it is reported.")
    p.add_argument("--idor", action="store_true",
                    help="for every live GET whose URL carries an id, confirm your own object "
                         "first, then request a neighbouring id and report only if it returns "
                         "someone else's record. Needs a session (--cookie) and --me.")
    p.add_argument("--no-sourcemaps", dest="sourcemaps", action="store_false", default=True,
                    help="do not fetch .map files or read sourceMappingURL (on by default)")
    p.add_argument("--no-string-endpoints", dest="string_endpoints", action="store_false",
                    default=True, help="do not treat API-looking string literals as GET leads")
    p.add_argument("--browser", action="store_true",
                    help="open each page in a real headless browser (Playwright) and record the "
                         "requests the app actually makes, plus the chunks it loads. Most reliable "
                         "for SPAs. Requires: pip install playwright && python -m playwright install chromium")

    p.add_argument("--cookie2", default="",
                    help="Cookie header of a SECOND, unrelated account. Every URL that returned "
                         "your own private data is re-requested as this account; reported "
                         "(cross-account-idor) only if it gets your data back. Needs --me. "
                         "Also required for excessive-data-exposure: other people's records "
                         "count only when this account gets them too.")
    p.add_argument("--header2", action="append", default=[], metavar="'Name: value'",
                    help="a header of the second account (e.g. 'Authorization: Bearer ...'). "
                         "Repeatable; use with or instead of --cookie2.")
    p.add_argument("--no-verify", dest="verify_secrets", action="store_false", default=True,
                    help="do not ask providers whether a found secret is live. By default "
                         "apihunt makes one read-only identity call per secret (Stripe "
                         "/v1/account, GitHub /user, Slack auth.test, AWS GetCallerIdentity, ...) "
                         "and only a key the provider accepts is ever a finding. Pass this when "
                         "the program forbids using discovered credentials; no secret is then "
                         "reported at all (findings about personal data are unaffected).")
    p.add_argument("--no-wellknown", dest="wellknown", action="store_false", default=True,
                    help="do not probe well-known OpenAPI/Swagger/actuator locations")
    p.add_argument("--no-collections", dest="collections", action="store_false", default=True,
                    help="do not request the collection above a live object URL "
                         "(/api/users/42 -> /api/users)")

    p.add_argument("--no-cloud", dest="cloud", action="store_false", default=True,
                    help="do not contact cloud data stores the JavaScript names (Firebase, "
                         "Supabase, S3/GCS/Azure buckets, Algolia). By default each one named in "
                         "first-party JS gets a few anonymous read-only GETs, and is reported "
                         "only if it hands over sensitive data")
    p.add_argument("--low-priv", action="store_true",
                    help="declare that the --cookie account is an ordinary (non-admin) one, so "
                         "admin data it is handed is reported as vertical-privesc. Without it, "
                         "apihunt needs your own record (--me) to say role=user / is_admin=false")

    p.add_argument("--pii-scan", action="store_true",
                    help=argparse.SUPPRESS)  # removed; warns and is otherwise ignored

    p.add_argument("--max-requests", type=int, default=3000,
                    help="hard stop on total HTTP requests for the whole run (default: 3000, 0 = unlimited)")
    p.add_argument("--threads", type=int, default=1, help="reserved; requests are sequential per target today")
    p.add_argument("--rps", type=float, default=6.0, help="requests per second cap (default: 6)")
    p.add_argument("--timeout", type=float, default=12.0, help="socket timeout in seconds (default: 12)")
    p.add_argument("--retries", type=int, default=1, help="retries per request (default: 1)")

    p.add_argument("--cookie", default="", help="Cookie header value for every request (your session)")
    p.add_argument("--headers-file", default="", help="extra headers, one 'Name: value' per line")
    p.add_argument("--user-agent", default=f"apihunt/{__version__}")
    p.add_argument("--proxy", default=None, help="http(s) proxy, e.g. http://127.0.0.1:8080")
    p.add_argument("--verify-tls", dest="verify_tls", action="store_true", default=True)
    p.add_argument("--no-verify-tls", dest="verify_tls", action="store_false",
                    help="skip TLS verification (common when routing through Burp)")

    p.add_argument("-o", "--output", default="reports", help="output directory (default: reports)")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=f"apihunt {__version__}")
    return p


def load_targets(args) -> List[str]:
    if args.url:
        return [args.url.strip()]
    targets = []
    path = getattr(args, "js_list", None) or args.list
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.split("#", 1)[0].strip()
            if line:
                targets.append(line)
    return targets


def parse_header_lines(lines) -> dict:
    out = {}
    for line in lines or []:
        name, sep, value = str(line).partition(":")
        if sep and name.strip():
            out[name.strip()] = value.strip()
    return out


def load_headers_file(path: str) -> dict:
    out = {}
    if not path:
        return out
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or ":" not in line:
                continue
            name, _, value = line.partition(":")
            out[name.strip()] = value.strip()
    return out


def methods_from_args(args) -> set:
    methods = {m.strip().upper() for m in args.methods.split(",") if m.strip()}
    methods &= tester.ALL_METHODS
    if args.unsafe_methods:
        methods |= tester.STATE_CHANGING_METHODS
    else:
        rejected = methods & tester.STATE_CHANGING_METHODS
        if rejected:
            methods -= rejected
    return methods or set(tester.DEFAULT_SAFE_METHODS)


def build_options(args) -> engine.Options:
    return engine.Options(
        include_subdomains=args.include_subdomains,
        max_pages=args.max_pages,
        max_depth=args.max_depth,
        max_js=args.max_js,
        rps=args.rps,
        timeout=args.timeout,
        retries=args.retries,
        methods=methods_from_args(args),
        max_requests=args.max_requests,
        user_agent=args.user_agent,
        headers=load_headers_file(args.headers_file),
        cookie=args.cookie,
        proxy=args.proxy,
        # Routing through a proxy (Burp and friends) almost always means a
        # self-signed CA the system trust store doesn't have -- verified TLS
        # against a proxy just breaks every request, so a proxy forces it off.
        verify_tls=False if args.proxy else args.verify_tls,
        dry_run=args.dry_run,
        sourcemaps=getattr(args, "sourcemaps", True),
        string_endpoints=getattr(args, "string_endpoints", True),
        browser=getattr(args, "browser", False),
        me=list(getattr(args, "me", []) or []),
        idor=getattr(args, "idor", False),
        cookie2=getattr(args, "cookie2", "") or "",
        headers2=parse_header_lines(getattr(args, "header2", []) or []),
        verify_secrets=getattr(args, "verify_secrets", True),
        wellknown=getattr(args, "wellknown", True),
        collections=getattr(args, "collections", True),
        cloud=getattr(args, "cloud", True),
        low_priv=getattr(args, "low_priv", False),
    )


def default_report_path(args, out_dir: str) -> str:
    stamp = time.strftime("%Y%m%d-%H%M")
    listed = getattr(args, "js_list", None) or args.list
    if listed:
        stem = os.path.splitext(os.path.basename(listed))[0]
        name = f"{stem}_report.html"
    else:
        host = args.url.split("://", 1)[-1].split("/", 1)[0]
        host = "".join(c if c.isalnum() or c in "-." else "_" for c in host)
        name = f"apihunt-{host}-{stamp}.html"
    return os.path.join(out_dir, name)


def run(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    targets = load_targets(args)
    if not targets:
        print("no targets to scan", file=sys.stderr)
        return 2

    options = build_options(args)
    if args.dry_run:
        print("[*] dry run -- extracting only, no requests will be sent")
    if tester.STATE_CHANGING_METHODS & options.methods:
        print(f"[!] state-changing methods enabled: "
              f"{', '.join(sorted(tester.STATE_CHANGING_METHODS & options.methods))} "
              f"-- only use this against a target you are authorised to test that way")
    if options.idor and not (options.cookie and options.me):
        print("[!] --idor needs both a session (--cookie) and your identity (--me); "
              "IDOR checks will be skipped")
    if (options.cookie2 or options.headers2) and not ((options.cookie or options.headers)
                                                      and options.me):
        print("[!] --cookie2/--header2 needs your own session (--cookie) and identity (--me) "
              "to know which data is yours; cross-account checks will find nothing")
    if args.pii_scan:
        print("[!] --pii-scan has been removed: personal-data and secret analysis now runs on "
              "every live endpoint by default; the flag is ignored")
    if not options.verify_secrets:
        print("[*] --no-verify: no provider will be contacted, so no secret can be proven "
              "live and none will be reported; personal-data findings are unaffected")

    def log(line: str) -> None:
        if args.verbose or line.startswith(("[CONFIRMED]", "    [CONFIRMED]",
                                             "[!]", "[x]", "===")):
            print(line)

    if getattr(args, "js_list", None):
        if not engine.group_js_urls(targets):
            print("no usable http(s) JavaScript URLs in the list", file=sys.stderr)
            return 2
        results = engine.run_js_list(targets, options, log=log, base_url=args.base.strip())
    else:
        if getattr(args, "base", ""):
            print("[!] --base only applies to --js-list; ignored")
        results = engine.run_all(targets, options, log=log)

    total_confirmed = sum(len(r.findings) for r in results)
    for r in results:
        if not r.ok:
            print(f"[x] {r.target}: {r.error}")
            continue
        print(f"[*] {r.target}: {r.pages_crawled} pages, {r.js_files} JS sources, "
              f"{r.chunks_fetched} chunks, {r.maps_read} source maps, "
              f"{r.candidates_found} calls extracted, {r.derived_requests} derived requests, "
              f"{r.ids_substituted} real ids substituted, {r.cloud_resources} cloud resources, "
              f"{r.live_endpoints} live endpoints, "
              f"{len(r.findings)} confirmed impact ({r.requests_sent} HTTP requests sent, "
              f"{r.provider_checks} provider checks)")

    if args.dry_run:
        print("[*] dry run complete -- no report written (no requests were sent to confirm anything)")
        return 0

    if total_confirmed == 0:
        print("[*] no demonstrated impact -- no report written "
              "(live endpoints alone are inventory, not findings)")
        return 0

    os.makedirs(args.output, exist_ok=True)
    report_path = default_report_path(args, args.output)
    html = htmlreport.render_html(results)
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(html)
    print(f"[*] {total_confirmed} confirmed finding(s) -- report written to {report_path}")
    return 0


def main() -> int:
    return run()


if __name__ == "__main__":
    raise SystemExit(main())
