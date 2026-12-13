"""
Mine JavaScript source for HTTP call sites: ``fetch``, ``axios``, jQuery's
``$.ajax``/``$.get``/``$.post``, raw ``XMLHttpRequest``, and the
object-literal endpoint tables config-driven API wrappers build (a
``method:``/``type:`` key holding an HTTP verb string next to a
``url:``/``endpoint:``/``path:`` key).

Every extraction is honest about what it could not read: a value that is a
variable reference, a function call, or any other non-literal expression is
never guessed at. It is recorded as *dynamic* and either dropped (a header
whose value is a token nobody can invent) or substituted with a documented,
visibly-fake placeholder (an ``${id}`` path segment becomes ``1``) so the
report can say exactly what was inferred and what was read verbatim.
"""

from __future__ import annotations

import contextvars
import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import jsparse

# (Knowledge, source label) for the extract() call in progress -- lets the
# value readers deep in the parse fill a name from run-level knowledge
# without threading it through every helper. None outside extract().
_CTX: contextvars.ContextVar = contextvars.ContextVar("apihunt_extract_ctx", default=None)
_BASE_OPEN, _BASE_CLOSE = "\x01", "\x02"

HTTP_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
_VERB_RE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)$", re.I)
_NUMBER_RE = re.compile(r"^-?\d+(\.\d+)?([eE][+-]?\d+)?$")
_IDENT_RE = re.compile(r"^[A-Za-z_$][\w$]*$")

MAX_BRACES = 8000          # safety floor: a minified bundle can be huge
MAX_CANDIDATES = 400        # per JS source
WINDOW_AFTER_XHR_OPEN = 2000  # chars searched for setRequestHeader/send


class Dynamic:
    """A value that was not a literal -- a variable, a call, a ternary.
    ``holes`` carries the ${...} expressions of a template literal."""
    __slots__ = ("raw", "holes")

    def __init__(self, raw: str, holes=None):
        self.raw = raw.strip()
        self.holes = list(holes or [])

    def __repr__(self) -> str:
        return f"Dynamic({self.raw!r})"

    def __eq__(self, other):
        return isinstance(other, Dynamic) and other.raw == self.raw


@dataclass
class Candidate:
    pattern: str                       # fetch | axios | axios.verb | jquery | xhr | object-literal
    method: str
    raw_url: str                       # "\x00" marks a ${...} interpolation hole
    dynamic_url: bool
    headers: Dict[str, str] = field(default_factory=dict)
    header_notes: List[str] = field(default_factory=list)
    body: Optional[bytes] = None
    content_type: Optional[str] = None
    body_notes: List[str] = field(default_factory=list)
    snippet: str = ""
    offset: int = 0
    line: int = 1
    # set when the URL starts with a hole nothing could fill: the engine
    # tries it against in-scope bases (see engine._expand_bases), never
    # against a host the target does not own
    base_expr: Optional[str] = None
    # which parts of the URL were a ${...} hole filled with the placeholder
    # "1": whole path segments (negative indices, so they survive a base
    # being prepended) and query parameters -- the engine swaps a real id
    # seen in another response into exactly these slots
    hole_segments: List[int] = field(default_factory=list)
    hole_params: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# loose "JS object literal" -> Python value
# ---------------------------------------------------------------------------

def _literal_of(token: str):
    """A bare (unquoted) token: number, boolean, null/undefined, or Dynamic."""
    t = token.strip()
    if t == "":
        return Dynamic("")
    if t in ("true", "false"):
        return t == "true"
    if t in ("null", "undefined"):
        return None
    if _NUMBER_RE.match(t):
        return float(t) if ("." in t or "e" in t or "E" in t) else int(t)
    return Dynamic(t)


def parse_js_value(text: str):
    """Parse one value: a string/template literal, an object, an array, a
    number/boolean/null literal, or (falling through) a ``Dynamic``."""
    s = text.strip()
    if not s:
        return Dynamic("")
    c = s[0]
    if c in ("'", '"', "`"):
        top = jsparse.read_top_string(s, 0)
        if top is None:
            return Dynamic(s)
        if s[top.end:].strip():
            # something follows the closing quote -- a `+ token`
            # concatenation or similar. The literal text alone would be a
            # silent lie about what the expression actually evaluates to.
            return Dynamic(s)
        if top.dynamic:
            return Dynamic(top.text.replace("\x00", "${?}"), holes=top.holes)
        return top.text
    if c == "{":
        return parse_js_object(s)
    if c == "[":
        return parse_js_array(s)
    return _literal_of(s)


def parse_js_object(text: str) -> Dict[str, object]:
    """``text`` starts with ``{``. Best-effort key/value extraction; a key
    or value this cannot read is skipped or wrapped in ``Dynamic`` rather
    than raising -- the caller is reading real-world minified JavaScript,
    not a JSON payload."""
    out: Dict[str, object] = {}
    s = text.strip()
    if not s.startswith("{"):
        return out
    close = jsparse.find_matching(s, 0)
    if close < 0:
        close = len(s)
    inner = s[1:close - 1] if close <= len(s) else s[1:]
    for part in jsparse.split_top_level(inner, ","):
        part = part.strip()
        if not part or part.startswith("..."):
            continue
        colon = _first_top_level(part, ":")
        if colon < 0:
            # ES6 shorthand property (`{method, headers}` for
            # `{method: method, headers: headers}`) -- extremely common in
            # real code. The key is the identifier; the value is a
            # reference to a same-named variable, which is Dynamic unless a
            # later pass (a local function wrapper's own parameter, say)
            # can resolve it.
            if _IDENT_RE.match(part):
                out[part] = Dynamic(part)
            continue
        key_text = part[:colon].strip()
        value_text = part[colon + 1:].strip()
        key = _parse_key(key_text)
        if key is None:
            continue
        out[key] = parse_js_value(value_text)
    return out


def parse_js_array(text: str) -> List[object]:
    out: List[object] = []
    s = text.strip()
    if not s.startswith("["):
        return out
    close = jsparse.find_matching(s, 0)
    if close < 0:
        close = len(s)
    inner = s[1:close - 1] if close <= len(s) else s[1:]
    for part in jsparse.split_top_level(inner, ","):
        part = part.strip()
        if part:
            out.append(parse_js_value(part))
    return out


def _parse_key(text: str) -> Optional[str]:
    t = text.strip()
    if not t:
        return None
    if t[0] in ("'", '"', "`"):
        top = jsparse.read_top_string(t, 0)
        return top.text if top else None
    if t.startswith("["):
        return "<computed>"
    return t  # bare identifier / numeric key


def _first_top_level(text: str, sep: str) -> int:
    depth = 0
    i, n = 0, len(text)
    while i < n:
        j = jsparse.skip_token(text, i)
        if j != i:
            i = j
            continue
        c = text[i]
        if c in jsparse.OPEN_TO_CLOSE:
            depth += 1
        elif c in jsparse.CLOSE_CHARS:
            depth -= 1
        elif c == sep and depth == 0:
            return i
        i += 1
    return -1


# ---------------------------------------------------------------------------
# headers / body normalisation shared by every call-site parser
# ---------------------------------------------------------------------------

def _headers_from(value) -> Tuple[Dict[str, str], List[str]]:
    headers: Dict[str, str] = {}
    notes: List[str] = []
    if not isinstance(value, dict):
        return headers, notes
    for k, v in value.items():
        name = str(k).strip()
        if not name or "\n" in name or "\r" in name:
            continue
        if isinstance(v, Dynamic):
            filled = _fill_dynamic_string(v)
            if filled is None:
                notes.append(f"{name} header omitted (value is not a literal: {v.raw[:60]})")
                continue
            notes.append(f"{name} header value read from a constant elsewhere in the bundle "
                         f"({v.raw[:60]})")
            v = filled
        if isinstance(v, (dict, list)):
            continue
        text = "" if v is None else str(v)
        if "\n" in text or "\r" in text:
            continue
        headers[name] = text
    return headers, notes


def _json_default(value):
    if isinstance(value, Dynamic):
        filled = _fill_dynamic_string(value)
        if filled is not None:
            return filled
        # A visible, documented placeholder -- never a guessed real value.
        return "__apihunt_dynamic__"
    return str(value)


def _body_from(value, existing_headers: Dict[str, str]):
    """Returns (body_bytes, content_type, notes)."""
    notes: List[str] = []
    if value is None:
        return None, None, notes
    ctype_header = next((v for k, v in existing_headers.items()
                          if k.lower() == "content-type"), None)
    if isinstance(value, Dynamic):
        raw = value.raw
        m = re.match(r"^JSON\.stringify\s*\((.*)\)$", raw, re.S)
        if m:
            inner = m.group(1).strip()
            inner_value = parse_js_value(inner)
            return _body_from(inner_value, existing_headers)
        notes.append(f"body omitted (value is not a literal: {raw[:80]})")
        return None, None, notes
    if isinstance(value, str):
        return value.encode("utf-8", "replace"), (ctype_header or "text/plain"), notes
    if isinstance(value, (dict, list)):
        had_dynamic = _contains_dynamic(value)
        if had_dynamic:
            notes.append("body contains one or more non-literal fields; "
                          "placeholder value \"__apihunt_dynamic__\" substituted")
        text = json.dumps(value, default=_json_default, ensure_ascii=False)
        return text.encode("utf-8"), (ctype_header or "application/json"), notes
    if isinstance(value, bool):
        return (b"true" if value else b"false"), (ctype_header or "text/plain"), notes
    if isinstance(value, (int, float)):
        return str(value).encode("ascii"), (ctype_header or "text/plain"), notes
    return None, None, notes


def _contains_dynamic(value) -> bool:
    if isinstance(value, Dynamic):
        return True
    if isinstance(value, dict):
        return any(_contains_dynamic(v) for v in value.values())
    if isinstance(value, list):
        return any(_contains_dynamic(v) for v in value)
    return False


_NAME_EXPR_RE = re.compile(r"""^[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*|\s*\[\s*["'][\w$-]+["']\s*\])*$""")


def _lookup(expr: str) -> Optional[str]:
    ctx = _CTX.get()
    if ctx is None or not _NAME_EXPR_RE.match(expr.strip()):
        return None
    knowledge, label = ctx
    return knowledge.resolve(expr, label)


def _fill_dynamic_string(value: "Dynamic") -> Optional[str]:
    """A non-literal that is nonetheless fully knowable: a bare name bound
    to one literal (``API_KEY``), a template whose every hole is such a
    name, or a ``+`` chain of literals and such names. Anything with a
    piece nobody can read stays unknown -- None."""
    url = _url_of(value, allow_bare=True)[0]
    if url is None or "\x00" in url or _BASE_OPEN in url:
        return None
    return url


def _fill_template(text: str, holes: List[str]) -> str:
    """Fill each \\x00 hole whose expression Knowledge can resolve; a
    leading hole nobody can fill is encoded as \\x01expr\\x02 so add()
    can hand it to the engine's in-scope base expansion."""
    out = []
    hole_i = 0
    for idx, ch in enumerate(text):
        if ch != "\x00":
            out.append(ch)
            continue
        expr = holes[hole_i] if hole_i < len(holes) else ""
        hole_i += 1
        filled = _lookup(expr) if expr else None
        if filled is not None:
            out.append(filled)
        elif idx == 0 and expr:
            out.append(_BASE_OPEN + expr + _BASE_CLOSE)
        else:
            out.append("\x00")
    return "".join(out)


def _url_of(value, allow_bare: bool = False) -> Tuple[Optional[str], bool]:
    """Returns (raw_url_with_holes, dynamic) or (None, False) if unreadable.

    Beyond plain literals this reads a template literal (each hole filled
    from Knowledge where the name is unambiguous) and a ``+`` chain of
    literals and names. A chain needs at least one literal piece, so a
    bare variable is never mistaken for a URL unless ``allow_bare`` (a
    header or body value, where a bare constant *is* the whole value)."""
    if isinstance(value, str):
        return value, "\x00" in value
    if not isinstance(value, Dynamic):
        return None, False
    raw = value.raw
    parts = jsparse.split_top_level(raw, "+")
    parts = [p.strip() for p in parts] if len(parts) >= 2 else None
    if parts is None:
        if "${?}" in raw:
            text = _fill_template(raw.replace("${?}", "\x00"), value.holes)
            return text, ("\x00" in text or _BASE_OPEN in text)
        if allow_bare:
            filled = _lookup(raw)
            if filled is not None:
                return filled, False
        return None, False
    out = []
    saw_literal = False
    for i, part in enumerate(parts):
        v = parse_js_value(part)
        if isinstance(v, str):
            out.append(v)
            saw_literal = True
            continue
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            out.append(str(v))
            continue
        if isinstance(v, Dynamic) and "${?}" in v.raw and "+" not in v.raw:
            out.append(_fill_template(v.raw.replace("${?}", "\x00"), v.holes))
            saw_literal = True
            continue
        if isinstance(v, Dynamic):
            filled = _lookup(v.raw)
            if filled is not None:
                out.append(filled)
                saw_literal = saw_literal or allow_bare
                continue
            if not _NAME_EXPR_RE.match(v.raw):
                return None, False  # a call or an operator: nothing honest to put here
            out.append(_BASE_OPEN + v.raw + _BASE_CLOSE if i == 0 else "\x00")
            continue
        return None, False
    if not saw_literal:
        return None, False
    text = "".join(out)
    return text, ("\x00" in text or _BASE_OPEN in text)


def _method_of(value, default: str) -> str:
    if isinstance(value, str) and _VERB_RE.match(value.strip()):
        return value.strip().upper()
    return default


# ---------------------------------------------------------------------------
# call-site anchors
# ---------------------------------------------------------------------------

_FETCH_RE = re.compile(r"\bfetch\s*\(")
_AXIOS_BARE_RE = re.compile(r"\baxios\s*\(")
_AXIOS_VERB_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|delete|patch|head|options)\s*\(", re.I)
_AXIOS_CREATE_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*axios\s*\.\s*create\s*\(")
_JQ_AJAX_RE = re.compile(r"\$\s*\.\s*ajax\s*\(")
_JQ_VERB_RE = re.compile(r"\$\s*\.\s*(get|post)\s*\(", re.I)
_XHR_OPEN_RE = re.compile(r"\.\s*open\s*\(")
_SET_HEADER_RE = re.compile(r"\.\s*setRequestHeader\s*\(")
_SEND_RE = re.compile(r"\.\s*send\s*\(")
_CONST_STR_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(['\"`])((?:[^'\"\\`]|\\.)*)\2")


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _snippet(original: str, start: int, end: int, pad: int = 0) -> str:
    s = max(0, start - pad)
    e = min(len(original), end)
    text = original[s:e].strip()
    return text[:400] + ("..." if len(text) > 400 else "")


def _resolve_holes(raw_url: str) -> Tuple[Optional[str], bool, Optional[str]]:
    """Replace ``\\x00`` interpolation holes with a visible, documented
    placeholder (``1``) for a path segment. Returns (resolved, dynamic). A
    string that starts with a hole nothing could fill (``${BASE}/users``)
    comes back with the hole stripped and ``base_expr`` set: the engine
    tries the remaining path against in-scope bases only -- what Knowledge
    says the name holds, the page's own origin, and the in-scope API
    origins the bundle itself names -- never against a host the target
    does not own (the reason this used to be dropped outright). A leading
    hole followed by anything but a path is dropped: nothing anchors it."""
    base_expr = None
    if raw_url.startswith(_BASE_OPEN):
        close = raw_url.find(_BASE_CLOSE)
        if close < 0:
            return None, True, None
        base_expr = raw_url[1:close]
        raw_url = raw_url[close + 1:]
        if not raw_url.startswith("/") or raw_url.startswith("//"):
            return None, True, None
    elif raw_url.startswith("\x00"):
        rest = raw_url[1:]
        if not rest.startswith("/") or rest.startswith("//"):
            return None, True, None
        base_expr, raw_url = "?", rest
    if "\x00" not in raw_url:
        return raw_url, base_expr is not None, base_expr
    resolved = raw_url.replace("\x00", "1")  # generic path-segment placeholder
    return resolved, True, base_expr


def hole_slots(raw_url: str) -> Tuple[List[int], List[str]]:
    """Whole-segment holes as negative path indices, and the query
    parameters whose whole value is a hole. A hole inside a segment
    (``user-${id}``) is not a slot: nothing says what shape it takes."""
    s = raw_url
    if s.startswith(_BASE_OPEN):
        close = s.find(_BASE_CLOSE)
        s = s[close + 1:] if close >= 0 else s
    elif s.startswith("\x00"):
        s = s[1:]
    path, _, query = s.partition("?")
    path = path.split("#", 1)[0]
    segs = path.split("/")
    n = len(segs)
    seg_idx = [i - n for i, seg in enumerate(segs) if seg == "\x00"]
    params = []
    for part in query.split("&"):
        k, _, v = part.partition("=")
        if k and v == "\x00":
            params.append(k)
    return seg_idx, params


class BaseVars:
    """``const NAME = "literal"`` and ``axios.create({baseURL: "..."})``
    assignments collected from one JS file, used to fill simple template
    holes such as ``${API_BASE}/users``."""

    def __init__(self, text: str):
        self.simple: Dict[str, str] = {}
        self.axios_instances: Dict[str, str] = {}
        for m in _CONST_STR_RE.finditer(text):
            name, _, value = m.group(1), m.group(2), m.group(3)
            self.simple[name] = value
        for m in _AXIOS_CREATE_RE.finditer(text):
            name = m.group(1)
            result = _call_args(text, m.end() - 1)
            if not result:
                continue
            args, _close = result
            if not args or not args[0].strip().startswith("{"):
                continue
            cfg = parse_js_object(args[0].strip())
            base = cfg.get("baseURL") or cfg.get("baseUrl")
            if isinstance(base, str):
                self.axios_instances[name] = base
                self.simple.setdefault(name, base)


def extract(js_text: str, base_hint: Optional[BaseVars] = None, knowledge=None,
            label: Optional[str] = None) -> List[Candidate]:
    if not js_text:
        return []
    token = _CTX.set((knowledge, label) if knowledge is not None else None)
    try:
        return _extract(js_text, base_hint)
    finally:
        _CTX.reset(token)


def _extract(js_text: str, base_hint: Optional[BaseVars]) -> List[Candidate]:
    text = jsparse.strip_comments(js_text)
    base = base_hint or BaseVars(text)
    candidates: List[Candidate] = []
    consumed: List[Tuple[int, int]] = []

    def add(pattern, method, raw_url, headers, header_notes, body, ctype,
             body_notes, start, end):
        if raw_url is None:
            return
        resolved, dynamic, base_expr = _resolve_holes(raw_url)
        if resolved is None:
            return
        segs, params = hole_slots(raw_url)
        candidates.append(Candidate(
            pattern=pattern, method=method or "GET", raw_url=resolved,
            dynamic_url=dynamic, headers=headers, header_notes=header_notes,
            body=body, content_type=ctype, body_notes=body_notes,
            snippet=_snippet(js_text, start, end), offset=start,
            line=_line_of(js_text, start), base_expr=base_expr,
            hole_segments=segs, hole_params=params,
        ))
        consumed.append((start, end))
        if len(candidates) >= MAX_CANDIDATES:
            raise _CandidateBudgetExceeded()

    try:
        _scan_fetch(text, add)
        _scan_axios_bare(text, add)
        _scan_axios_verb(text, add, base)
        _scan_jquery_ajax(text, add)
        _scan_jquery_verb(text, add)
        _scan_xhr(text, add)
        _scan_object_literals(text, add, consumed)
        _scan_function_wrapped_fetch(text, add)
    except _CandidateBudgetExceeded:
        pass
    return candidates


class _CandidateBudgetExceeded(Exception):
    pass


def _call_args(text: str, open_idx: int) -> Optional[Tuple[List[str], int]]:
    close = jsparse.find_matching(text, open_idx)
    if close < 0:
        return None
    inner = text[open_idx + 1:close - 1]
    return jsparse.split_top_level(inner, ","), close


def _scan_fetch(text: str, add) -> None:
    for m in _FETCH_RE.finditer(text):
        open_idx = m.end() - 1
        result = _call_args(text, open_idx)
        if not result:
            continue
        args, close = result
        if not args or not args[0].strip():
            continue
        raw_url, _ = _url_of(parse_js_value(args[0]))
        options = parse_js_object(args[1].strip()) if len(args) > 1 else {}
        method = _method_of(options.get("method"), "GET")
        headers, hnotes = _headers_from(options.get("headers"))
        body, ctype, bnotes = _body_from(options.get("body"), headers)
        add("fetch", method, raw_url, headers, hnotes, body, ctype, bnotes,
            m.start(), close)


def _scan_axios_bare(text: str, add) -> None:
    for m in _AXIOS_BARE_RE.finditer(text):
        open_idx = m.end() - 1
        result = _call_args(text, open_idx)
        if not result:
            continue
        args, close = result
        if not args or not args[0].strip().startswith("{"):
            continue
        cfg = parse_js_object(args[0].strip())
        raw_url, _ = _url_of(cfg.get("url"))
        method = _method_of(cfg.get("method"), "GET")
        headers, hnotes = _headers_from(cfg.get("headers"))
        body, ctype, bnotes = _body_from(cfg.get("data"), headers)
        add("axios", method, raw_url, headers, hnotes, body, ctype, bnotes,
            m.start(), close)


def _scan_axios_verb(text: str, add, base: BaseVars) -> None:
    for m in _AXIOS_VERB_RE.finditer(text):
        receiver, verb = m.group(1), m.group(2).upper()
        if receiver != "axios" and receiver not in base.axios_instances:
            continue
        open_idx = m.end() - 1
        result = _call_args(text, open_idx)
        if not result:
            continue
        args, close = result
        if not args or not args[0].strip():
            continue
        raw_url, _ = _url_of(parse_js_value(args[0]))
        if raw_url is not None and receiver in base.axios_instances \
                and not re.match(r"^https?://", raw_url or ""):
            raw_url = base.axios_instances[receiver].rstrip("/") + "/" + raw_url.lstrip("/")
        body_val = None
        cfg = {}
        if verb in ("GET", "DELETE", "HEAD", "OPTIONS"):
            if len(args) > 1 and args[1].strip().startswith("{"):
                cfg = parse_js_object(args[1].strip())
        else:
            if len(args) > 1:
                body_val = parse_js_value(args[1].strip())
            if len(args) > 2 and args[2].strip().startswith("{"):
                cfg = parse_js_object(args[2].strip())
        headers, hnotes = _headers_from(cfg.get("headers"))
        body, ctype, bnotes = _body_from(body_val, headers)
        add("axios.verb", verb, raw_url, headers, hnotes, body, ctype, bnotes,
            m.start(), close)


def _scan_jquery_ajax(text: str, add) -> None:
    for m in _JQ_AJAX_RE.finditer(text):
        open_idx = m.end() - 1
        result = _call_args(text, open_idx)
        if not result:
            continue
        args, close = result
        if not args or not args[0].strip().startswith("{"):
            continue
        cfg = parse_js_object(args[0].strip())
        raw_url, _ = _url_of(cfg.get("url"))
        method = _method_of(cfg.get("type") or cfg.get("method"), "GET")
        headers, hnotes = _headers_from(cfg.get("headers"))
        body, ctype, bnotes = _body_from(cfg.get("data"), headers)
        add("jquery", method, raw_url, headers, hnotes, body, ctype, bnotes,
            m.start(), close)


def _scan_jquery_verb(text: str, add) -> None:
    for m in _JQ_VERB_RE.finditer(text):
        method = m.group(1).upper()
        open_idx = m.end() - 1
        result = _call_args(text, open_idx)
        if not result:
            continue
        args, close = result
        if not args or not args[0].strip():
            continue
        raw_url, _ = _url_of(parse_js_value(args[0]))
        body_val = parse_js_value(args[1].strip()) if len(args) > 1 and method == "POST" \
            and args[1].strip() and not args[1].strip().startswith("function") else None
        body, ctype, bnotes = _body_from(body_val, {})
        add("jquery", method, raw_url, {}, [], body, ctype, bnotes,
            m.start(), close)


def _scan_xhr(text: str, add) -> None:
    for m in _XHR_OPEN_RE.finditer(text):
        open_idx = m.end() - 1
        result = _call_args(text, open_idx)
        if not result:
            continue
        args, close = result
        if len(args) < 2:
            continue
        method = _method_of(parse_js_value(args[0].strip()), "GET")
        raw_url, _ = _url_of(parse_js_value(args[1].strip()))
        if raw_url is None:
            continue
        window_end = min(len(text), close + WINDOW_AFTER_XHR_OPEN)
        window = text[close:window_end]
        headers: Dict[str, str] = {}
        hnotes: List[str] = []
        last_end = 0
        for hm in _SET_HEADER_RE.finditer(window):
            h_open = hm.end() - 1
            h_result = _call_args(window, h_open)
            if not h_result:
                continue
            h_args, h_close = h_result
            last_end = max(last_end, h_close)
            if len(h_args) < 2:
                continue
            name_val = parse_js_value(h_args[0].strip())
            value_val = parse_js_value(h_args[1].strip())
            if isinstance(name_val, str):
                if isinstance(value_val, str):
                    headers[name_val] = value_val
                else:
                    hnotes.append(f"{name_val} header omitted (value is not a literal)")
        body_val = None
        send_match = _SEND_RE.search(window)
        end_offset = close
        if send_match:
            s_open = send_match.end() - 1
            s_result = _call_args(window, s_open)
            if s_result:
                s_args, s_close = s_result
                end_offset = window_end if s_close >= len(window) else close + s_close
                if s_args and s_args[0].strip():
                    body_val = parse_js_value(s_args[0].strip())
        body, ctype, bnotes = _body_from(body_val, headers)
        add("xhr", method, raw_url, headers, hnotes, body, ctype, bnotes,
            m.start(), max(close, end_offset))


_METHOD_KEYS = ("method", "type")
_URL_KEYS = ("url", "endpoint", "path")


def _shallow_has_endpoint_shape(inner: str) -> bool:
    has_verb = False
    has_url = False
    for part in jsparse.split_top_level(inner, ","):
        colon = _first_top_level(part, ":")
        if colon < 0:
            continue
        key = _parse_key(part[:colon].strip())
        value_text = part[colon + 1:].strip()
        if key in _METHOD_KEYS:
            v = parse_js_value(value_text)
            if isinstance(v, str) and _VERB_RE.match(v.strip()):
                has_verb = True
        elif key in _URL_KEYS:
            v = parse_js_value(value_text)
            if isinstance(v, str) or (isinstance(v, Dynamic) and "${?}" in v.raw):
                has_url = True
        if has_verb and has_url:
            return True
    return False


def _scan_object_literals(text: str, add, consumed: List[Tuple[int, int]]) -> None:
    braces = []
    i, n = 0, len(text)
    while i < n and len(braces) < MAX_BRACES:
        j = jsparse.skip_token(text, i)
        if j != i:
            i = j
            continue
        if text[i] == "{":
            braces.append(i)
        i += 1

    def in_consumed(pos: int) -> bool:
        return any(s <= pos < e for s, e in consumed)

    for start in braces:
        if in_consumed(start):
            continue
        close = jsparse.find_matching(text, start)
        if close < 0:
            continue
        inner = text[start + 1:close - 1]
        if len(inner) > 20000:
            continue  # not a small config entry; skip rather than re-parse it
        if not _shallow_has_endpoint_shape(inner):
            continue
        obj = parse_js_object(text[start:close])
        raw_url, _ = _url_of(obj.get("url") or obj.get("endpoint") or obj.get("path"))
        method = _method_of(obj.get("method") or obj.get("type"), "GET")
        headers, hnotes = _headers_from(obj.get("headers"))
        body, ctype, bnotes = _body_from(obj.get("data") or obj.get("body"), headers)
        add("object-literal", method, raw_url, headers, hnotes, body, ctype, bnotes,
            start, close)


# ---------------------------------------------------------------------------
# local helper functions that wrap fetch() -- `function go(url, opts) {
# return fetch(url, opts) }`, called elsewhere as `go('/api/x', {...})`
# ---------------------------------------------------------------------------
#
# Real code very rarely calls fetch() with a literal URL inline; it is
# almost always behind a one-line wrapper (`apiGet(path)`, `checkStock(method,
# path, data)`, `logQuery(url, params)`). The URL a browser actually uses is
# still a literal -- it is just a function argument one hop away from the
# fetch() call rather than sitting inside it. This resolves exactly that one
# hop: a bare identifier used as fetch()'s url/method argument, where that
# identifier is one of the enclosing function's own parameters, filled in
# from a literal argument at a call site of that function elsewhere in the
# same file. Nothing beyond one hop, and nothing but a literal argument is
# ever accepted -- nested wrappers and non-literal call-site arguments are
# left unresolved rather than guessed at.

_FUNC_DECL_RES = [
    re.compile(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{"),
    re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?"
               r"function\s*\(([^)]*)\)\s*\{"),
    re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?"
               r"\(([^)]*)\)\s*=>\s*\{"),
]


def _simple_params(params_text: str) -> Optional[List[str]]:
    """A plain, comma-separated parameter list with no destructuring and no
    default values -- ``(method, path, data)``, not ``({method, path})`` or
    ``(url = "/x")``. Anything else returns None: fine to skip, since the
    normal scanners already handle a literal default value directly."""
    if not params_text.strip():
        return []
    if "{" in params_text or "[" in params_text or "=" in params_text:
        return None
    names = [p.strip() for p in params_text.split(",")]
    return [n for n in names if _IDENT_RE.match(n)] or None


def _find_wrapped_fetch(body: str, params: List[str]) -> Optional[dict]:
    """One `fetch(...)` call inside a function body, with its url and/or
    method argument resolved either to a literal or to one of ``params``
    (by name) -- or None if this body has no recognisable fetch() call."""
    m = _FETCH_RE.search(body)
    if not m:
        return None
    result = _call_args(body, m.end() - 1)
    if not result:
        return None
    args, _close = result
    if not args or not args[0].strip():
        return None

    url_value = parse_js_value(args[0].strip())
    url_param = url_value.raw if isinstance(url_value, Dynamic) and url_value.raw in params else None
    if url_param is None and not isinstance(url_value, str):
        return None  # url is neither a literal nor one of this function's own params

    options = parse_js_object(args[1].strip()) if len(args) > 1 else {}
    method_value = options.get("method", "GET")
    method_param = (method_value.raw if isinstance(method_value, Dynamic)
                     and method_value.raw in params else None)
    method_literal = (method_value.strip().upper()
                       if isinstance(method_value, str) and _VERB_RE.match(method_value.strip())
                       else "GET")

    headers, hnotes = _headers_from(options.get("headers"))
    body_val = options.get("body")
    body_param = (body_val.raw if isinstance(body_val, Dynamic) and body_val.raw in params
                  else None)

    return {
        "url_literal": url_value if isinstance(url_value, str) else None,
        "url_param": url_param,
        "method_literal": method_literal,
        "method_param": method_param,
        "headers": headers, "header_notes": hnotes,
        "body_val": None if body_param else body_val,  # a body param is filled per call site
        "body_param": body_param,
    }


def _scan_function_wrapped_fetch(text: str, add) -> None:
    seen_spans: List[Tuple[int, int]] = []
    for pattern in _FUNC_DECL_RES:
        for m in pattern.finditer(text):
            if any(s <= m.start() < e for s, e in seen_spans):
                continue
            name, params_text = m.group(1), m.group(2)
            body_start = m.end() - 1
            body_end = jsparse.find_matching(text, body_start)
            if body_end < 0:
                continue
            seen_spans.append((m.start(), body_end))
            params = _simple_params(params_text)
            if not params:
                continue
            template = _find_wrapped_fetch(text[body_start:body_end], params)
            if template is None or (template["url_param"] is None
                                     and template["method_param"] is None
                                     and template["body_param"] is None):
                continue  # nothing here actually depends on this function's own params
            _resolve_wrapper_call_sites(text, name, params, template, add, body_end)


def _resolve_wrapper_call_sites(text: str, name: str, params: List[str], template: dict,
                                 add, skip_before: int) -> None:
    call_re = re.compile(r"\b" + re.escape(name) + r"\s*\(")
    for m in call_re.finditer(text):
        if m.start() < skip_before:
            continue  # the function's own declaration/body, not a call site
        result = _call_args(text, m.end() - 1)
        if not result:
            continue
        args, close = result
        if len(args) < len(params):
            continue

        def literal_at(index: int) -> Optional[str]:
            if index is None or index >= len(args):
                return None
            value = parse_js_value(args[index].strip())
            return value if isinstance(value, str) else None

        url = template["url_literal"]
        if template["url_param"] is not None:
            url = literal_at(params.index(template["url_param"]))
        if url is None:
            continue

        method = template["method_literal"]
        if template["method_param"] is not None:
            resolved_method = literal_at(params.index(template["method_param"]))
            if resolved_method is not None and _VERB_RE.match(resolved_method.strip()):
                method = resolved_method.strip().upper()
            elif template["method_param"] is not None:
                continue  # method is param-driven and the call site didn't give a literal verb

        body_source = template["body_val"]
        if template["body_param"] is not None:
            idx = params.index(template["body_param"])
            body_source = parse_js_value(args[idx].strip()) if idx < len(args) else None
        body, ctype, bnotes = _body_from(body_source, template["headers"])
        add("fetch-wrapper", method, url, dict(template["headers"]),
            list(template["header_notes"]), body, ctype, bnotes, m.start(), close)
