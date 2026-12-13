"""Render a single, self-contained HTML report -- demonstrated-impact
findings only.

apihunt writes exactly one output file per run and it is always this one:
no JSON, no Markdown, no findings.csv. [[report-only-confirmed-findings]]:
a run that confirmed no *impact* writes no file at all, which `cli.py`
enforces by never calling this module in that case. A live endpoint that
demonstrated nothing is inventory, not a finding, and never appears here.
"""

from __future__ import annotations

import html as _html
import time
from typing import List

from . import __version__
from .engine import TargetResult
from .impact import ImpactFinding

_CSS = """
:root{color-scheme:dark;--bg:#0f1115;--panel:#161a21;--border:#262b35;
--text:#e6e8ec;--muted:#9aa3b2;--accent:#5fb3ff;--ok:#3ecf8e;--bad:#ff6b6b;
--warn:#f0c674;--code-bg:#0b0d11;}
*{box-sizing:border-box}
body{margin:0;padding:32px;background:var(--bg);color:var(--text);
font:14px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;}
h1{font-size:22px;margin:0 0 4px}
h2{font-size:17px;margin:28px 0 10px;border-bottom:1px solid var(--border);padding-bottom:6px}
.sub{color:var(--muted);font-size:13px;margin-bottom:20px}
.meta{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0 24px}
.pill{background:var(--panel);border:1px solid var(--border);border-radius:20px;
padding:5px 12px;font-size:12.5px;color:var(--muted)}
.pill b{color:var(--text)}
table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--border);
font-size:12.5px;vertical-align:top}
th{color:var(--muted);font-weight:600}
pre{background:var(--code-bg);border:1px solid var(--border);border-radius:6px;
padding:10px 12px;overflow-x:auto;font:12px/1.5 ui-monospace,Consolas,Menlo,monospace;
white-space:pre-wrap;word-break:break-word;margin:6px 0}
code{font-family:ui-monospace,Consolas,Menlo,monospace}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;
padding:16px 18px;margin:14px 0;border-left:4px solid var(--bad)}
.badge{display:inline-block;padding:2px 9px;border-radius:5px;font-size:11.5px;
font-weight:700;letter-spacing:.03em}
.b-get{background:#1d3a52;color:#8fd0ff}.b-post{background:#233a1f;color:#a5e27a}
.b-put{background:#3a2f1a;color:#f0c674}.b-patch{background:#3a2f1a;color:#f0c674}
.b-delete{background:#3a1a1a;color:#ff9b9b}.b-head,.b-options{background:#26263a;color:#c5b9ff}
.kind{display:inline-block;background:#3a1a1a;color:#ff9b9b;border:1px solid #5a2323;
border-radius:5px;padding:2px 9px;font-size:11px;font-weight:700;text-transform:uppercase;
letter-spacing:.05em;margin-left:8px}
.title{font-size:15px;font-weight:700;margin:10px 0 2px}
.url{font-size:13px;font-weight:600;margin-left:8px;word-break:break-all}
.summary{color:var(--ok);margin:6px 0;font-size:13px}
.note{color:var(--muted);font-size:12.5px;margin:2px 0}
.note.warn{color:var(--warn)}
.section-title{font-size:12px;text-transform:uppercase;letter-spacing:.05em;
color:var(--muted);margin:14px 0 4px}
.ev{background:#0b0d11;border:1px solid var(--border);border-radius:8px;padding:8px 12px;margin:6px 0}
.ex{border:1px solid var(--border);border-radius:8px;padding:8px 12px;margin:8px 0;background:#12151b}
.ex .st{font-weight:700}
.empty{color:var(--muted);font-style:italic}
.foot{color:var(--muted);font-size:12px;margin-top:30px;border-top:1px solid var(--border);padding-top:14px}
"""

_METHOD_CLASS = {"GET": "b-get", "POST": "b-post", "PUT": "b-put", "PATCH": "b-patch",
                 "DELETE": "b-delete", "HEAD": "b-head", "OPTIONS": "b-options"}


def _e(text) -> str:
    return _html.escape(str(text), quote=True)


def _exchange(ex) -> str:
    body = ""
    if ex.body:
        try:
            body = f'<div class="note">body: <code>{_e(ex.body.decode("utf-8", "replace")[:300])}</code></div>'
        except Exception:
            body = ""
    hdrs = ""
    if ex.headers:
        hdrs = "<br>".join(f"<code>{_e(k)}: {_e(v)}</code>" for k, v in list(ex.headers.items())[:12])
        hdrs = f'<div class="note">headers: {hdrs}</div>'
    sess = ("as the second account" if getattr(ex, "alt", False)
            else "with your session" if ex.with_session else "no session")
    return f"""<div class="ex">
  <div><span class="badge {_METHOD_CLASS.get(ex.method, 'b-get')}">{_e(ex.method)}</span>
  <span class="url">{_e(ex.url)}</span></div>
  <div class="note">{_e(ex.label)} &middot; {sess} &rarr;
  <span class="st">{_e(ex.status)}</span> {_e(ex.content_type or '')}, {_e(ex.body_len)} bytes</div>
  {hdrs}{body}
  <div class="section-title">response (redacted excerpt)</div>
  <pre>{_e(ex.excerpt)}</pre>
  <div class="section-title">reproduce</div>
  <pre><code>{_e(ex.curl())}</code></pre>
</div>"""


def _finding_card(f: ImpactFinding) -> str:
    cls = _METHOD_CLASS.get(f.method, "b-get")
    ev = ""
    if f.evidence:
        rows = "".join(f"<tr><td><code>{_e(w)}</code></td><td>{_e(k)}</td><td><code>{_e(v)}</code></td></tr>"
                       for w, k, v in f.evidence)
        ev = (f'<div class="section-title">What came back that should not have '
              f'(values redacted)</div><div class="ev"><table>'
              f'<tr><th>where</th><th>kind</th><th>value</th></tr>{rows}</table></div>')
    notes = "".join(f'<p class="note warn">note: {_e(n)}</p>' for n in f.notes)
    exchanges = "".join(_exchange(e) for e in f.exchanges)
    return f"""
<div class="card">
  <div><span class="badge {cls}">{_e(f.method)}</span><span class="url">{_e(f.url)}</span>
  <span class="kind">{_e(f.kind)}</span></div>
  <div class="title">{_e(f.title)}</div>
  <p class="summary">CONFIRMED &mdash; {_e(f.summary)}</p>
  <div class="section-title">Source</div>
  <p class="note">{_e(f.source)} (line {_e(f.line)}, pattern: {_e(f.pattern)})</p>
  <pre>{_e(f.snippet)}</pre>
  {ev}
  <div class="section-title">Evidence &mdash; the requests, replayable</div>
  {exchanges}
  {notes}
  <p class="note">observed {_e(time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(f.timestamp)))}</p>
</div>"""


def _target_section(r: TargetResult) -> str:
    if not r.ok:
        return f'<h2>{_e(r.target)}</h2><p class="note warn">not scanned &mdash; {_e(r.error)}</p>'
    stopped = (f'<span class="pill">stopped early: <b>{_e(r.stopped_reason)}</b></span>'
               if r.stopped_reason else "")
    meta = f"""
<div class="meta">
  <span class="pill">start <b>{_e(r.start_url)}</b></span>
  <span class="pill">pages <b>{r.pages_crawled}</b></span>
  <span class="pill">JS sources <b>{r.js_files}</b></span>
  <span class="pill">chunks <b>{r.chunks_fetched}</b></span>
  <span class="pill">source maps <b>{r.maps_read}</b></span>
  <span class="pill">calls extracted <b>{r.candidates_found}</b></span>
  <span class="pill">derived requests <b>{r.derived_requests}</b></span>
  <span class="pill">real ids substituted <b>{r.ids_substituted}</b></span>
  <span class="pill">live endpoints <b>{r.live_endpoints}</b></span>
  <span class="pill">provider checks <b>{r.provider_checks}</b></span>
  <span class="pill">HTTP requests <b>{r.requests_sent}</b></span>
  <span class="pill">confirmed impact <b>{len(r.findings)}</b></span>
  {stopped}
</div>"""
    if not r.findings:
        body = '<p class="empty">no demonstrated impact on this target.</p>'
    else:
        body = "\n".join(_finding_card(f) for f in r.findings)
    return f"<h2>{_e(r.target)}</h2>{meta}{body}"


def render_html(results: List[TargetResult], generated_at: float = None) -> str:
    generated_at = generated_at or time.time()
    total = sum(len(r.findings) for r in results)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(generated_at))
    sections = "\n".join(_target_section(r) for r in results)
    return f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>apihunt report</title>
<style>{_CSS}</style>
</head>
<body>
<h1>apihunt report</h1>
<p class="sub">API endpoints mined from JavaScript (chunks and source maps followed),
confirmed live against a negative control, and reported only where real impact was
demonstrated. Generated {_e(stamp)} by apihunt {_e(__version__)}.</p>
<div class="meta">
  <span class="pill">targets <b>{len(results)}</b></span>
  <span class="pill">confirmed impact <b>{total}</b></span>
</div>
{sections}
<p class="foot">Each finding below was proven with requests this report reproduces: a
response that returned other people's personal data or a secret its provider confirmed is
live &mdash; reachable without a session, only because of a hardcoded credential, by changing
an id, from a second account, or out of a shared cache &mdash; or a secret in public
JavaScript that its provider confirmed is live. A merely live endpoint
&mdash; one that answered differently from a control but exposed nothing &mdash;
is not reported. Secret values are redacted throughout.</p>
</body></html>"""
