"""
Resolve extracted call sites into real requests, and decide which of them
are CONFIRMED -- a live endpoint that answered differently from a
same-host, same-method negative control.

The control is the whole point. Most sites answer *any* path with the same
200 (an SPA shell) or the same 404 (a catch-all error page), and without a
control every such response would read as "the endpoint responded" -- which
is true and worthless.

One control probe is not enough. A great many real error pages *echo the
requested path* ("Cannot GET /api/__apihunt_a1b2c3d4__"), carry a fresh
CSRF token or request-id on every response, or rotate promotional content --
none of which has anything to do with whether the candidate path exists, and
all of which would make a single random-path probe differ from the real
candidate's response on every single request, reporting every candidate as
CONFIRMED regardless of truth. So the control is two probes, each to its own
independently-random guaranteed-nonexistent path in the same directory, same
method. Before trusting a signal (status / content-type / body) to decide
CONFIRMED, that signal must first agree between the two control probes --
if the directory's 404 page already varies on its own between two requests
that both mean "does not exist", that signal is noise here and is not used.
Only a candidate that differs from the control on a signal proven *stable*
across both probes is CONFIRMED; everything else -- including a directory
too noisy for any signal to be trusted -- is discarded, not downgraded.
[[report-only-confirmed-findings]] applies to this tool's own output too.
"""

from __future__ import annotations

import hashlib
import posixpath
import re
import secrets
import shlex
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from . import scope as scope_mod
from .crawler import Fetcher
from .extractor import Candidate

DEFAULT_SAFE_METHODS = {"GET", "HEAD"}
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
ALL_METHODS = DEFAULT_SAFE_METHODS | STATE_CHANGING_METHODS | {"OPTIONS"}

MAX_FINGERPRINT_BYTES = 20000
MAX_BODY_TEXT = 2_000_000   # what impact.py reads; the hash still covers the first 20k
BODY_DIFF_THRESHOLD = 8   # bytes; below this, a length difference is noise

# a header or query parameter that carries a credential when the
# JavaScript hardcodes it (the impact layer re-sends without it)
CRED_HEADER_RE = re.compile(
    r"(?i)^(?:authorization|x-[\w-]*(?:api-?key|token|secret|auth)[\w-]*|api-?key|apikey|"
    r"[\w-]*-key|token|access-token|client-secret|ocp-apim-subscription-key|"
    r"x-functions-key|subscription-key)$")
CRED_PARAM_RE = re.compile(
    r"(?i)^(?:api[_-]?key|apikey|key|access[_-]?token|token|auth|auth[_-]?token|"
    r"client[_-]?secret|secret|subscription-key|code|sig|signature|app[_-]?key)$")


@dataclass
class ResolvedRequest:
    candidate: Candidate
    method: str
    url: str
    headers: Dict[str, str]
    body: Optional[bytes]
    content_type: Optional[str]
    source: str
    line: int
    snippet: str
    pattern: str
    dedup_key: Tuple
    dynamic_url: bool = False
    cred_headers: List[str] = field(default_factory=list)   # JS-hardcoded credential headers
    cred_params: List[str] = field(default_factory=list)    # ...and query parameters
    observed: bool = False        # captured from the live app in --browser mode
    hole_segments: List[int] = field(default_factory=list)   # placeholder slots, see Candidate
    hole_params: List[str] = field(default_factory=list)
    # set when a placeholder id was replaced by a real one seen elsewhere
    id_note: str = ""
    derived: str = ""             # why this request exists if no JS wrote it (surface.py)

    @property
    def has_placeholder(self) -> bool:
        return bool(self.hole_segments or self.hole_params) and not self.id_note


def resolve(candidate: Candidate, origin_page_url: str, source_label: str) -> Optional[ResolvedRequest]:
    raw = candidate.raw_url
    if not raw:
        return None
    if raw.startswith("//"):
        raw = urlsplit(origin_page_url).scheme + ":" + raw
    try:
        url = urljoin(origin_page_url, raw)
    except ValueError:
        return None
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    headers = dict(candidate.headers)
    if candidate.content_type and not any(k.lower() == "content-type" for k in headers):
        headers["Content-Type"] = candidate.content_type
    method = candidate.method.upper()
    body = candidate.body if method not in ("GET", "HEAD") else None
    key = (method, url, hashlib.sha256(body or b"").hexdigest())
    observed = candidate.pattern == "browser"
    cred_headers = [] if observed else [k for k, v in headers.items()
                                        if CRED_HEADER_RE.match(k) and len(str(v)) >= 8]
    cred_params = [] if observed else [k for k, v in parse_qsl(parsed.query, keep_blank_values=False)
                                       if CRED_PARAM_RE.match(k) and len(v) >= 8]
    return ResolvedRequest(
        candidate=candidate, method=method, url=url, headers=headers, body=body,
        content_type=candidate.content_type, source=source_label, line=candidate.line,
        snippet=candidate.snippet, pattern=candidate.pattern, dedup_key=key,
        dynamic_url=candidate.dynamic_url, cred_headers=cred_headers,
        cred_params=cred_params, observed=observed,
        hole_segments=list(getattr(candidate, "hole_segments", []) or []),
        hole_params=list(getattr(candidate, "hole_params", []) or []),
    )


def dedup(requests_: List[ResolvedRequest]) -> List[ResolvedRequest]:
    seen: Set[Tuple] = set()
    out = []
    for r in requests_:
        if r.dedup_key in seen:
            continue
        seen.add(r.dedup_key)
        out.append(r)
    return out


def _ctype_family(ctype: str) -> str:
    return ctype.split(";", 1)[0].strip().lower()


@dataclass
class Fingerprint:
    status: int
    content_type: str
    body_len: int
    body_hash: str
    body_snippet: str
    headers: Dict[str, str] = field(default_factory=dict)
    reachable: bool = True
    text: str = ""            # the decoded body, capped at MAX_BODY_TEXT


def _fingerprint(resp) -> Fingerprint:
    if resp is None:
        return Fingerprint(status=-1, content_type="", body_len=0, body_hash="",
                            body_snippet="", reachable=False)
    content = resp.content[:MAX_FINGERPRINT_BYTES]
    try:
        text = resp.text[:MAX_BODY_TEXT]
    except Exception:
        text = ""
    return Fingerprint(
        status=resp.status_code,
        content_type=_ctype_family(resp.headers.get("Content-Type", "")),
        body_len=len(resp.content),
        body_hash=hashlib.sha256(content).hexdigest(),
        body_snippet=text[:800],
        headers=dict(resp.headers),
        text=text,
    )


def fingerprint(resp) -> Fingerprint:
    return _fingerprint(resp)


@dataclass
class Baseline:
    """Two independent control probes to the same directory. A signal is
    only usable for comparison once it agrees between them -- see the
    module docstring for why a single probe is not enough."""
    a: Fingerprint
    b: Fingerprint

    @property
    def reachable(self) -> bool:
        return self.a.reachable and self.b.reachable

    @property
    def status_stable(self) -> bool:
        return self.a.status == self.b.status

    @property
    def content_type_stable(self) -> bool:
        return self.a.content_type == self.b.content_type

    @property
    def body_stable(self) -> bool:
        return self.a.body_hash == self.b.body_hash

    @property
    def fully_stable(self) -> bool:
        return self.status_stable and self.content_type_stable and self.body_stable

    # Convenience accessors for report rendering -- probe A stands in for
    # "the control" wherever only one representative value is shown.
    @property
    def status(self) -> int:
        return self.a.status

    @property
    def content_type(self) -> str:
        return self.a.content_type

    @property
    def body_len(self) -> int:
        return self.a.body_len


def _compare(baseline: Baseline, actual: Fingerprint) -> Tuple[bool, str]:
    if not actual.reachable or not baseline.reachable:
        return False, ""
    if baseline.status_stable and actual.status != baseline.a.status:
        return True, f"status {actual.status} differs from the control's {baseline.a.status}"
    if baseline.content_type_stable and actual.content_type != baseline.a.content_type:
        return True, (f"content-type '{actual.content_type or '(none)'}' differs from the "
                       f"control's '{baseline.a.content_type or '(none)'}'")
    if baseline.body_stable and actual.body_hash != baseline.a.body_hash:
        delta = abs(actual.body_len - baseline.a.body_len)
        if delta > BODY_DIFF_THRESHOLD or (actual.body_len > 0 and baseline.a.body_len == 0):
            return True, (f"body differs from the control ({actual.body_len} bytes vs "
                           f"{baseline.a.body_len} bytes, same status/content-type)")
    return False, ""


@dataclass
class Finding:
    method: str
    url: str
    source: str
    line: int
    snippet: str
    pattern: str
    request_headers: Dict[str, str]
    request_body: Optional[bytes]
    header_notes: List[str]
    body_notes: List[str]
    baseline: Baseline
    actual: Fingerprint
    reason: str
    control_url: str
    dynamic_url: bool = False
    timestamp: float = field(default_factory=time.time)
    request: Optional[ResolvedRequest] = None

    def curl(self) -> str:
        parts = ["curl", "-sS", "-i", "-X", self.method]
        for k, v in self.request_headers.items():
            parts += ["-H", f"{k}: {v}"]
        if self.request_body:
            try:
                body_text = self.request_body.decode("utf-8")
            except UnicodeDecodeError:
                body_text = self.request_body.decode("latin-1")
            parts += ["--data-raw", body_text]
        parts.append(self.url)
        return " ".join(shlex.quote(p) for p in parts)


class Tester:
    """One tester per run: owns the baseline cache so every candidate under
    the same directory is compared against the same control, and the
    request budget so a run stops cleanly rather than mid-response."""

    def __init__(self, fetcher: Fetcher, sc: scope_mod.Scope, methods_allowed: Set[str],
                 max_requests: int = 0, on_request=None, log=None):
        self.fetcher = fetcher
        self.scope = sc
        self.methods_allowed = {m.upper() for m in methods_allowed}
        self.max_requests = max_requests
        self.on_request = on_request
        self.log = log or (lambda line: None)
        self._baseline_cache: Dict[Tuple[str, str, str, str], Baseline] = {}
        self.skipped_unsafe_method = 0
        self.skipped_off_scope = 0
        self.tested_count = 0
        self.stopped_reason: Optional[str] = None

    def _budget_ok(self) -> bool:
        if self.max_requests and self.fetcher.count >= self.max_requests:
            if not self.stopped_reason:
                self.stopped_reason = f"request budget ({self.max_requests}) reached"
            return False
        return True

    def _probe_control(self, parsed, dirname: str, method: str) -> Fingerprint:
        if not self._budget_ok():
            return Fingerprint(status=-1, content_type="", body_len=0, body_hash="",
                                body_snippet="", reachable=False)
        probe_path = (dirname.rstrip("/") or "") + "/__apihunt_" + secrets.token_hex(4) + "__"
        probe_url = urlunsplit((parsed.scheme, parsed.netloc, probe_path, "", ""))
        return _fingerprint(self.fetcher.request(method, probe_url))

    def _baseline_for(self, method: str, url: str) -> Baseline:
        parsed = urlsplit(url)
        dirname = posixpath.dirname(parsed.path) or "/"
        key = (method, parsed.scheme, parsed.netloc, dirname)
        cached = self._baseline_cache.get(key)
        if cached is not None:
            return cached
        fp_a = self._probe_control(parsed, dirname, method)
        fp_b = self._probe_control(parsed, dirname, method)
        baseline = Baseline(a=fp_a, b=fp_b)
        self._baseline_cache[key] = baseline
        if baseline.reachable and not baseline.fully_stable:
            noisy = [name for name, stable in (
                ("status", baseline.status_stable),
                ("content-type", baseline.content_type_stable),
                ("body", baseline.body_stable),
            ) if not stable]
            self.log(f"    [i] {method} {dirname}: control is not stable ({', '.join(noisy)} "
                      f"vary between two nonexistent paths) -- comparisons there are limited "
                      f"to whatever signal stayed stable")
        return baseline

    def test(self, req: ResolvedRequest) -> Optional[Finding]:
        host = scope_mod.host_of(req.url)
        if not self.scope.allows(host):
            self.skipped_off_scope += 1
            return None
        if req.method not in self.methods_allowed:
            self.skipped_unsafe_method += 1
            return None
        if not self._budget_ok():
            return None

        parsed = urlsplit(req.url)
        dirname = posixpath.dirname(parsed.path) or "/"
        baseline = self._baseline_for(req.method, req.url)
        control_url = urlunsplit((parsed.scheme, parsed.netloc, dirname, "", ""))
        if not baseline.reachable:
            return None

        if not self._budget_ok():
            return None
        resp = self.fetcher.request(req.method, req.url, headers=req.headers, data=req.body)
        self.tested_count += 1
        if self.on_request:
            self.on_request(req, resp)
        actual = _fingerprint(resp)
        if not actual.reachable:
            return None

        confirmed, reason = _compare(baseline, actual)
        if not confirmed:
            return None
        return Finding(
            method=req.method, url=req.url, source=req.source, line=req.line,
            snippet=req.snippet, pattern=req.pattern, request_headers=req.headers,
            request_body=req.body, header_notes=list(req.candidate.header_notes),
            body_notes=list(req.candidate.body_notes), baseline=baseline, actual=actual,
            reason=reason, control_url=control_url, dynamic_url=req.dynamic_url,
            request=req,
        )
