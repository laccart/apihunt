"""
Run-level knowledge mined from every JavaScript source (and every inline
JSON config blob) before a single call site is extracted.

Two things the per-file extractor cannot see on its own:

* **What a name holds.**  ``fetch(`${API_BASE}/v1/customers`)`` lives in
  one chunk and ``API_BASE = "https://api.target.com"`` in another; a
  hardcoded key is ``const KEY = "..."`` in a config module and
  ``headers: {"x-api-key": KEY}`` somewhere else. ``Knowledge`` records
  every ``NAME = "literal"`` / ``NAME: "literal"`` it sees, across files,
  and answers a lookup only when the answer is *unambiguous*: a name bound
  to one literal value. Minified one- and two-letter names are only ever
  resolved inside the file that bound them, never across files, where
  ``n`` means something different in every chunk.

* **Endpoints that are never called in a recognisable way.**  Real bundles
  keep their API surface in route tables, string constants and generated
  clients (``"/api/v2/admin/users"`` sitting in an array), not only in
  ``fetch()`` calls. ``string_endpoints`` lifts quoted strings that look
  like API paths (an ``/api/``-style segment or a server-side extension)
  or in-scope absolute URLs, and hands them over as GET leads -- the same
  control gate and impact checks decide whether any of them matter.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit, urlunsplit

from . import scope as scope_mod

MAX_VALUE_LEN = 400
MAX_NAMES = 80_000
SHORT_NAME = 3          # names shorter than this resolve only within their own file

_ASSIGN_RE = re.compile(
    r"""(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(["'`])((?:(?!\2)[^\\\n]|\\.){1,400})\2(?=\s*(?:[,;)\n}]|$))""")
_PROP_RE = re.compile(
    r"""(?:(?<=[{,\s])|^)(?:["']([A-Za-z_$][\w$-]*)["']|([A-Za-z_$][\w$]*))\s*:\s*(["'`])((?:(?!\3)[^\\\n]|\\.){1,400})\3(?=\s*(?:[,}\n]|$))""", re.M)
_STRING_RE = re.compile(r""""((?:[^"\\\n]|\\.){2,300})"|'((?:[^'\\\n]|\\.){2,300})'|`((?:[^`\\]|\\.){2,300})`""")
_HOLE_RE = re.compile(r"\$\{[^{}]*\}")
_ABS_URL_RE = re.compile(r"""https?://[A-Za-z0-9.-]+(?::\d+)?(?:/[^\s"'`<>()\\]*)?""")

# a path segment that marks an API rather than a page or an asset
API_SEGMENTS = {
    "api", "apis", "rest", "graphql", "gql", "rpc", "jsonrpc", "ajax", "json",
    "internal", "private", "admin", "administrator", "backoffice", "services",
    "service", "svc", "ws", "bff", "gateway", "backend", "data", "v1", "v2",
    "v3", "v4", "v5", "v6", "oauth", "oauth2", "auth", "sso", "account",
    "accounts", "user", "users", "customer", "customers", "profile", "profiles",
    "me", "orders", "order", "debug", "actuator", "management", "manage",
    "config", "settings", "export", "exports", "download", "reports", "report",
    "members", "member", "employees", "staff", "invoices", "payments", "wallet",
    "cart", "checkout", "loyalty", "tokens", "token", "session", "sessions",
    "upload", "uploads", "files", "documents", "search", "_api", "_next",
    "wp-json", "odata", "soap", "xmlrpc", "webhook", "webhooks", "hooks",
}
_SERVER_EXT = (".json", ".php", ".do", ".action", ".aspx", ".asmx", ".ashx",
               ".jsp", ".cfm", ".cgi", ".pl", ".xml", ".svc")
_STATIC_EXT = (".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif",
               ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".mp4",
               ".mp3", ".webm", ".pdf", ".zip", ".avif", ".html", ".htm", ".txt", ".md")
_PATH_OK_RE = re.compile(r"^/[A-Za-z0-9._~%!$&'()*+,;=:@/\x00?-]*$")
_BAD_PATH_PARTS = ("//", "/*", "**", "/:", "${")


def _last_name(expr: str) -> Optional[str]:
    """``e.apiUrl`` -> ``apiUrl``, ``process.env.REACT_APP_API`` ->
    ``REACT_APP_API``, ``API_BASE`` -> ``API_BASE``, ``config["baseUrl"]``
    -> ``baseUrl``. Anything with a call, operator or space -> None."""
    e = expr.strip()
    m = re.fullmatch(r"""([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*|\s*\[\s*["'][\w$-]+["']\s*\])*)""", e)
    if not m:
        return None
    parts = re.findall(r"""[A-Za-z_$][\w$-]*""", e)
    return parts[-1] if parts else None


def _unescape(value: str) -> str:
    if "\\" not in value:
        return value
    return (value.replace("\\/", "/").replace('\\"', '"').replace("\\'", "'")
            .replace("\\u002F", "/").replace("\\u002f", "/"))


@dataclass
class Knowledge:
    """Name -> literal bindings, per file and across the run."""
    per_file: Dict[str, Dict[str, Set[str]]] = field(default_factory=dict)
    global_: Dict[str, Set[str]] = field(default_factory=lambda: defaultdict(set))
    api_bases: List[str] = field(default_factory=list)       # in-scope origins / prefixes
    _bases_seen: Set[str] = field(default_factory=set)
    _count: int = 0

    # -- building ------------------------------------------------------------
    def learn(self, label: str, text: str, sc: Optional[scope_mod.Scope] = None) -> None:
        local = self.per_file.setdefault(label, defaultdict(set))
        for m in _ASSIGN_RE.finditer(text):
            self._bind(local, m.group(1), m.group(3))
        for m in _PROP_RE.finditer(text):
            name = m.group(1) or m.group(2)
            self._bind(local, name, m.group(4))
        if sc is not None:
            for m in _ABS_URL_RE.finditer(text):
                self._note_base(m.group(0), sc)

    def _bind(self, local, name: str, value: str) -> None:
        if self._count >= MAX_NAMES or "${" in value or len(value) > MAX_VALUE_LEN:
            return
        value = _unescape(value)
        local[name].add(value)
        if len(name) >= SHORT_NAME:
            self.global_[name].add(value)
        self._count += 1

    def _note_base(self, url: str, sc: scope_mod.Scope) -> None:
        try:
            parts = urlsplit(url)
        except ValueError:
            return
        host = parts.hostname or ""
        if not host or not sc.allows(host) or parts.scheme not in ("http", "https"):
            return
        segs = [s for s in parts.path.split("/") if s]
        prefix = ""
        for i, seg in enumerate(segs):
            if seg.lower() in API_SEGMENTS:
                prefix = "/" + "/".join(segs[:i + 1])
                # keep a following version segment with its API root
                if i + 1 < len(segs) and re.fullmatch(r"v\d+(?:\.\d+)?", segs[i + 1], re.I):
                    prefix += "/" + segs[i + 1]
                break
        for candidate in {urlunsplit((parts.scheme, parts.netloc, "", "", "")),
                          urlunsplit((parts.scheme, parts.netloc, prefix, "", "")) if prefix else ""}:
            if candidate and candidate not in self._bases_seen:
                self._bases_seen.add(candidate)
                self.api_bases.append(candidate)

    # -- lookups -------------------------------------------------------------
    def values(self, expr: str, label: Optional[str] = None) -> List[str]:
        name = _last_name(expr)
        if not name:
            return []
        if label is not None:
            local = self.per_file.get(label, {}).get(name)
            if local:
                return sorted(local)
        if len(name) < SHORT_NAME:
            return []
        return sorted(self.global_.get(name, ()))

    def resolve(self, expr: str, label: Optional[str] = None) -> Optional[str]:
        """The one literal ``expr`` is bound to, or None if unbound or ambiguous."""
        vals = self.values(expr, label)
        return vals[0] if len(vals) == 1 else None

    def bases_for(self, expr: str, label: Optional[str], sc: scope_mod.Scope,
                  limit: int = 3) -> List[str]:
        """Base-URL candidates for a leading ``${expr}`` hole: every
        in-scope absolute URL the name is bound to (several are fine here
        -- a dev and a prod base are both worth a request when both are in
        scope), else nothing."""
        out = []
        for v in self.values(expr, label):
            if re.match(r"^https?://", v) and sc.allows(scope_mod.host_of(v)):
                out.append(v.rstrip("/"))
            elif v.startswith("/") and not v.startswith("//"):
                out.append(v.rstrip("/"))
        return out[:limit]


def build(sources: Iterable[Tuple[str, str]], sc: scope_mod.Scope) -> Knowledge:
    k = Knowledge()
    for label, text in sources:
        try:
            k.learn(label, text, sc)
        except Exception:
            continue  # one pathological file must not cost the rest
    return k


# ---------------------------------------------------------------------------
# string-literal endpoint mining
# ---------------------------------------------------------------------------

def _looks_like_api_path(path: str) -> bool:
    if not _PATH_OK_RE.match(path) or len(path) < 3:
        return False
    if any(b in path for b in _BAD_PATH_PARTS):
        return False
    bare = path.split("?", 1)[0].replace("\x00", "1")
    low = bare.lower()
    if low.endswith(_STATIC_EXT):
        return False
    segs = [s for s in low.split("/") if s]
    if not segs:
        return False
    if low.endswith(_SERVER_EXT):
        return True
    return any(s in API_SEGMENTS for s in segs)


@dataclass
class StringLead:
    raw_url: str           # may contain "\x00" holes
    dynamic: bool
    offset: int
    line: int
    snippet: str


def string_endpoints(text: str, sc: scope_mod.Scope, limit: int = 300) -> List[StringLead]:
    out: List[StringLead] = []
    seen: Set[str] = set()
    for m in _STRING_RE.finditer(text):
        raw = m.group(1) or m.group(2) or m.group(3) or ""
        dynamic = False
        if m.group(3) is not None and "${" in raw:
            raw = _HOLE_RE.sub("\x00", raw)
            dynamic = "\x00" in raw
        raw = _unescape(raw.strip())
        if not raw:
            continue
        candidate = None
        if raw.startswith("/") and not raw.startswith("//"):
            if _looks_like_api_path(raw):
                candidate = raw
        elif re.match(r"^https?://", raw):
            host = scope_mod.host_of(raw.replace("\x00", "1"))
            path = urlsplit(raw.replace("\x00", "1")).path
            if host and sc.allows(host) and path not in ("", "/") \
                    and _looks_like_api_path(urlsplit(raw).path or "/"):
                candidate = raw
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        start = m.start()
        out.append(StringLead(raw_url=candidate, dynamic=dynamic, offset=start,
                              line=text.count("\n", 0, start) + 1,
                              snippet=text[max(0, start - 60):m.end() + 60].strip()[:300]))
        if len(out) >= limit:
            break
    return out
