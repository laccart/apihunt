"""
bridge.py -- the Burp Suite side-car: one scan per process, NDJSON on stdout.

The Burp extension is a JVM process and apihunt is Python, so the extension
launches this module as a child process, writes one job on stdin and reads
events off stdout, exactly like every other Python tool in this workspace's
Burp integration. That boundary means the engine is untouched -- this file
builds the same `engine.Options` the command line builds and calls the same
`engine.run_all` -- and a scan that crashes takes down one child process,
not Burp.

Protocol, line-delimited JSON in UTF-8.

  stdin   first line   the job object (below)
          then         one command per line, {"cmd": "stop"}

  stdout  {"t":"ready",    "tool","version","pid"}
          {"t":"log",      "line"}
          {"t":"progress", "requests","targets_done","targets_total"}
          {"t":"finding",  "data":{...}}                 live, as each is made
          {"t":"result",   "findings":[...],"meta":{...},"report":"<html>"|null}
          {"t":"error",    "message"}
          {"t":"done"}

The job:

  {"url": "https://host/path",     either this
   "urls": ["host-a", "host-b"],   or these (several targets, one scan)
   "js_urls": ["https://h/a.js"],  or these (--js-list: no crawl, exactly
                                   these files, one run per registrable domain)
   "base": "https://app.host",     optional, js_urls only (--base)
   "options": {...},                whitelisted below
   "watch_stdin": false}

`report` is the HTML the command line would have written, handed over in
memory and never to disk: one scan writes one report file, only when
something was CONFIRMED, and the operator picks where it goes. A scan that
proved nothing sends `null`.

`watch_stdin` defaults off. Only a parent that holds the child's stdin open
for the whole scan (the Burp extension) should set it true; a shell running
this by hand closes stdin the moment the job line is read, and a bridge that
took that as "stop" would end every scan before it started.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import types
from typing import Dict, List

from . import __version__, engine, htmlreport
from .cli import build_options, default_report_path

NAME = "apihunt"

VALUE_DEFAULTS = dict(
    include_subdomains=True, max_pages=40, max_depth=3, max_js=60,
    methods="GET,HEAD", unsafe_methods=False, max_requests=3000,
    rps=6.0, timeout=12.0, retries=1, cookie="", headers_file="",
    user_agent=f"apihunt/{__version__}", proxy=None, verify_tls=True,
    dry_run=False, sourcemaps=True, string_endpoints=True, browser=False,
    idor=False, cookie2="", verify_secrets=True, wellknown=True, collections=True,
    cloud=True, low_priv=False,
)


def _namespace_from(options_json: Dict) -> types.SimpleNamespace:
    values = dict(VALUE_DEFAULTS)
    for key in VALUE_DEFAULTS:
        if key in options_json:
            values[key] = options_json[key]
    values["threads"] = 1
    values["pii_scan"] = False
    h2 = options_json.get("header2") or []
    if isinstance(h2, str):
        h2 = h2.splitlines()
    values["header2"] = [str(h) for h in h2 if str(h).strip()]
    values["me"] = [str(m) for m in (options_json.get("me") or []) if str(m).strip()]
    if options_json.get("proxy"):
        values["verify_tls"] = False
    return types.SimpleNamespace(**values)


def _targets_from(job: Dict) -> List[str]:
    if job.get("urls"):
        return [str(u) for u in job["urls"]]
    if job.get("url"):
        return [str(job["url"])]
    return []


class Bridge:
    def __init__(self, out=sys.stdout):
        self.out = out
        self.stop_event = threading.Event()
        self.lock = threading.Lock()

    def emit(self, obj: Dict) -> None:
        with self.lock:
            self.out.write(json.dumps(obj, default=str))
            self.out.write("\n")
            self.out.flush()

    def log(self, line: str) -> None:
        self.emit({"t": "log", "line": line})

    def on_finding(self, finding) -> None:
        self.emit({"t": "finding", "data": _finding_json(finding)})

    def stdin_watcher(self) -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                cmd = json.loads(line)
            except json.JSONDecodeError:
                continue
            if cmd.get("cmd") == "stop":
                self.stop_event.set()
                self.log("[!] stop requested")

    def run(self, job: Dict) -> int:
        self.emit({"t": "ready", "tool": NAME, "version": __version__, "pid": os.getpid()})
        js_urls = [str(u).strip() for u in (job.get("js_urls") or []) if str(u).strip()]
        if js_urls:
            if not engine.group_js_urls(js_urls):
                self.emit({"t": "error", "message": "no usable http(s) JavaScript URLs in js_urls"})
                return 1
            targets = js_urls
        else:
            targets = _targets_from(job)
        if not targets:
            self.emit({"t": "error", "message": "job carried no url/urls/js_urls"})
            return 1

        options_json = job.get("options") or {}
        ns = _namespace_from(options_json)
        try:
            options = build_options(ns)          # loads ns.headers_file itself
        except OSError as exc:
            self.emit({"t": "error", "message": f"could not read headers file: {exc}"})
            return 1

        if job.get("watch_stdin"):
            watcher = threading.Thread(target=self.stdin_watcher, daemon=True,
                                        name="apihunt-stdin")
            watcher.start()

        try:
            if js_urls:
                results = engine.run_js_list(js_urls, options, log=self.log,
                                             base_url=str(job.get("base") or "").strip(),
                                             on_finding=self.on_finding,
                                             stop_event=self.stop_event)
            else:
                results = engine.run_all(targets, options, log=self.log,
                                          on_finding=self.on_finding,
                                          stop_event=self.stop_event)
        except Exception as exc:  # a scan crashing must still report what it found
            self.emit({"t": "error", "message": f"{exc.__class__.__name__}: {exc}"})
            return 1

        total_confirmed = sum(len(r.findings) for r in results)
        report_html = htmlreport.render_html(results) if total_confirmed else None
        suggested_name = "js-list_report.html" if js_urls else _suggested_name(targets)

        self.emit({
            "t": "result",
            "findings": [_finding_json(f) for r in results for f in r.findings],
            "meta": {
                "requests": sum(r.requests_sent for r in results),
                "confirmed": total_confirmed,
                "targets": [_target_json(r) for r in results],
                "interrupted": self.stop_event.is_set(),
            },
            "report": report_html,
            "suggested_name": suggested_name,
        })
        self.emit({"t": "done"})
        return 0


def _suggested_name(targets: List[str]) -> str:
    ns = types.SimpleNamespace(list=None, url=targets[0]) if len(targets) == 1 else \
        types.SimpleNamespace(list="multi-target", url=None)
    try:
        return os.path.basename(default_report_path(ns, "."))
    except Exception:
        return "apihunt-report.html"


def _target_json(r: engine.TargetResult) -> Dict:
    return {
        "target": r.target, "start_url": r.start_url, "ok": r.ok, "error": r.error,
        "pages_crawled": r.pages_crawled, "js_files": r.js_files,
        "chunks_fetched": r.chunks_fetched, "maps_read": r.maps_read,
        "candidates_found": r.candidates_found, "requests_planned": r.requests_planned,
        "requests_sent": r.requests_sent, "stopped_reason": r.stopped_reason,
        "live_endpoints": r.live_endpoints, "confirmed": len(r.findings),
        "provider_checks": r.provider_checks, "derived_requests": r.derived_requests,
        "ids_substituted": r.ids_substituted,
    }


def _exchange_json(ex) -> Dict:
    return {
        "label": ex.label, "method": ex.method, "url": ex.url, "headers": ex.headers,
        "with_session": ex.with_session, "second_account": ex.alt, "status": ex.status,
        "content_type": ex.content_type, "body_len": ex.body_len,
        "excerpt": ex.excerpt, "curl": ex.curl(),
    }


def _finding_json(f) -> Dict:
    """An ImpactFinding, flattened. Only what demonstrates impact crosses
    the bridge -- the live endpoint underneath is summarised, not dumped."""
    return {
        "kind": f.kind, "title": f.title, "summary": f.summary,
        "method": f.method, "url": f.url,
        "source": f.source, "line": f.line, "pattern": f.pattern,
        "snippet": f.snippet, "timestamp": f.timestamp,
        "evidence": [{"where": w, "kind": k, "value": v} for w, k, v in f.evidence],
        "exchanges": [_exchange_json(e) for e in f.exchanges],
        "notes": list(f.notes),
    }


def main() -> int:
    line = sys.stdin.readline()
    if not line.strip():
        sys.stdout.write(json.dumps({"t": "error", "message": "no job on stdin"}) + "\n")
        return 1
    try:
        job = json.loads(line)
    except json.JSONDecodeError as exc:
        sys.stdout.write(json.dumps({"t": "error", "message": f"bad job JSON: {exc}"}) + "\n")
        return 1
    return Bridge().run(job)


if __name__ == "__main__":
    raise SystemExit(main())
