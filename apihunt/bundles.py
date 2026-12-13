"""
Follow a modern bundle to the JavaScript the first page never loads.

A single-page app ships a small entry script and fetches the rest on
demand: webpack/CRA/Angular build their chunk filenames at runtime from a
``{id: "hash"}`` map, Vite and Rollup import ``./Page-a1b2c3.js`` by
string, Next.js lists every page chunk in ``_buildManifest.js``. The
account page, the order history, the admin panel -- the endpoints worth
having -- live in exactly those chunks, and a crawler that only reads
``<script src>`` never sees them.

And a production bundle often carries its own source: a
``//# sourceMappingURL=`` comment, a ``SourceMap`` header, or simply a
``.js.map`` next to the file. ``sourcesContent`` is the original,
unminified code, with readable constant names (``API_BASE``,
``ADMIN_ENDPOINT``) that Knowledge can resolve and that a minified
``n+"/x"`` never could.

Everything here obeys the crawler's scope rules: a chunk or map URL on a
host outside scope is never fetched.
"""

from __future__ import annotations

import base64
import json
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlsplit, unquote

from . import scope as scope_mod

MAX_MAP_BYTES = 40_000_000
MAX_SOURCE_BYTES = 1_500_000
BLIND_MAP_PROBES = 8          # .map guesses tried before giving up on a target

_JS_PATH_RE = re.compile(r"""["'`]((?:\.{1,2}/|/)?[A-Za-z0-9_@~.\-/]{1,180}\.m?js)["'`]""")
# a ``{3:"a1b2",7:"deadbeef"}`` id->hash map, optionally indexed and ``||e``'d:
# ``{...}[e]`` or ``({...}[e]||e)``.
_MAP_LOOKUP_RE = re.compile(
    r"""\(?\s*(\{[^{}]{2,400000}?\})\s*\[\s*[\w$.]+\s*\](?:\s*\|\|\s*[\w$.]+\s*)?\)?""")
_STR_LIT_RE = re.compile(r"""["']([^"'\n]{0,80})["']""")
_MAP_ENTRY_RE = re.compile(r"""(?:"([^"]+)"|'([^']+)'|([\w$]+))\s*:\s*["']([^"']*)["']""")
_PUBLIC_PATH_RE = re.compile(r"""\.p\s*=\s*["']([^"']*)["']""")
_SOURCEMAP_COMMENT_RE = re.compile(r"""[#@]\s*sourceMappingURL\s*=\s*(\S+)\s*$""", re.M)
_SKIP_SOURCES = ("node_modules/", "webpack/bootstrap", "webpack/runtime", "(webpack)",
                 "/~/", "external ")


@dataclass
class FetchedJs:
    url: str
    text: str
    headers: Dict[str, str] = field(default_factory=dict)
    origin_page: str = ""


@dataclass
class Expansion:
    chunks: List[FetchedJs] = field(default_factory=list)
    map_sources: List[Tuple[str, str, str]] = field(default_factory=list)  # (label, text, origin_page)
    maps_found: List[str] = field(default_factory=list)


def chunk_urls(js_url: str, text: str) -> List[str]:
    """Every JS filename this file can load: runtime chunk maps rebuilt
    into full names, plus literal ``.js`` paths (Vite/Rollup imports, the
    Next.js build manifest)."""
    out: List[str] = []
    seen: Set[str] = set()

    def push(path: str) -> None:
        if path and path not in seen:
            seen.add(path)
            out.append(path)

    # Reconstruct ``"prefix" + {id:...}[e] + "mid" + {id:...}[e] + "suffix"``
    # chunk-filename templates. Each ``+``-joined segment is either a string
    # literal or an id-indexed map; the full filename for a chunk id is the
    # segments concatenated, maps resolved by that id.
    for seg in _concat_segments(text):
        maps = [s for s in seg if isinstance(s, dict)]
        if not maps:
            continue
        ids = set()
        for mp in maps:
            ids |= set(mp)
        for cid in ids:
            parts = []
            ok = True
            for s in seg:
                if isinstance(s, dict):
                    val = s.get(cid)
                    if val is None:
                        # ``||e`` fallback: an unmapped id is its own name
                        val = cid
                    parts.append(val)
                else:
                    parts.append(s)
            name = "".join(parts)
            if ok and name.endswith((".js", ".mjs")) and "undefined" not in name:
                push(name)
    for m in _JS_PATH_RE.finditer(text):
        path = m.group(1)
        if "//" in path.lstrip("/") or path.count("/") > 12:
            continue
        # a leading-dot fragment that is not a real relative path (".chunk.js",
        # ".min.js") is a concatenation tail, not a file -- skip the probe
        if path.startswith(".") and not path.startswith(("./", "../")):
            continue
        push(path)
    return out


def _concat_segments(text: str) -> List[List]:
    """Every ``+``-joined run that contains at least one id->string map
    lookup, as a list of segments (a ``str`` for a literal, a ``dict`` for
    a resolved map).

    Done by tokenizing the text into string literals and map lookups with
    their spans, then grouping tokens that are adjacent save for whitespace
    and a single ``+`` -- no hand-rolled bracket matching to get wrong."""
    tokens = []  # (start, end, kind, value)
    for m in _MAP_LOOKUP_RE.finditer(text):
        tokens.append((m.start(), m.end(), "map", _parse_map(m.group(1))))
    for m in _STR_LIT_RE.finditer(text):
        s, e = m.start(), m.end()
        if any(ts <= s < te for ts, te, _, _ in tokens):  # inside a map literal
            continue
        tokens.append((s, e, "str", m.group(1)))
    tokens.sort()

    runs: List[List] = []
    cur: List = []
    cur_end = None
    for start, end, kind, value in tokens:
        joined = cur_end is not None and re.fullmatch(r"\s*\+\s*", text[cur_end:start])
        if joined:
            cur.append(value)
        else:
            if cur and any(isinstance(s, dict) for s in cur):
                runs.append(cur)
            cur = [value]
        cur_end = end
    if cur and any(isinstance(s, dict) for s in cur):
        runs.append(cur)
    return runs


def _parse_map(text: str) -> Dict[str, str]:
    out = {}
    for m in _MAP_ENTRY_RE.finditer(text or ""):
        key = m.group(1) or m.group(2) or m.group(3)
        out[key] = m.group(4)
    return out


def public_path(text: str) -> Optional[str]:
    m = _PUBLIC_PATH_RE.search(text)
    if not m or m.group(1) in ("", "auto"):
        return None
    return m.group(1)


def candidate_locations(path: str, js_url: str, origin: str, publics: List[str]) -> List[str]:
    """Where a chunk path can live, most likely first. ``./x.js`` and
    ``../x.js`` are relative to the importing file (ES modules); ``/x.js``
    is the origin; a bare ``static/js/x.js`` is relative to the webpack
    public path, Next.js's ``/_next/``, the importing file's directory, or
    the origin root -- tried in that order."""
    if re.match(r"^https?://", path):
        return [path]
    if path.startswith(("./", "../")):
        return [urljoin(js_url, path)]
    if path.startswith("/"):
        return [urljoin(origin, path)]
    out = []
    if path.startswith("static/") and "/_next/" in js_url:
        out.append(urljoin(origin + "/", "_next/" + path))
    for pp in publics:
        out.append(urljoin(urljoin(origin + "/", pp), path))
    out.append(urljoin(js_url, path))
    out.append(urljoin(origin + "/", path))
    dedup = []
    for u in out:
        if u not in dedup:
            dedup.append(u)
    return dedup


def sourcemap_url(js_url: str, text: str, headers: Dict[str, str]) -> Tuple[Optional[str], bool]:
    """(map URL, declared). ``declared`` is False for the blind ``.map``
    guess -- that one costs a request with no promise behind it."""
    for name in ("SourceMap", "X-SourceMap"):
        for k, v in (headers or {}).items():
            if k.lower() == name.lower() and v.strip():
                return urljoin(js_url, v.strip()), True
    tail = text[-2000:] if text else ""
    m = None
    for m in _SOURCEMAP_COMMENT_RE.finditer(tail):
        pass
    if m:
        return (m.group(1) if m.group(1).startswith("data:") else urljoin(js_url, m.group(1))), True
    if urlsplit(js_url).path.endswith((".js", ".mjs")):
        return js_url.split("?", 1)[0] + ".map", False
    return None, False


def parse_sourcemap(raw: str) -> List[Tuple[str, str]]:
    """(original path, original source) for every first-party source the
    map embeds; vendored and bundler-runtime files are skipped -- they are
    the same everywhere and hold nobody's endpoints."""
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return []
    sections = data.get("sections") if isinstance(data, dict) else None
    maps = [s.get("map") for s in sections if isinstance(s, dict)] if sections else [data]
    out = []
    for mp in maps:
        if not isinstance(mp, dict):
            continue
        sources = mp.get("sources") or []
        contents = mp.get("sourcesContent") or []
        for name, content in zip(sources, contents):
            if not isinstance(content, str) or not content.strip():
                continue
            if any(s in str(name) for s in _SKIP_SOURCES):
                continue
            if len(content) > MAX_SOURCE_BYTES:
                continue
            out.append((str(name), content))
    return out


def _decode_data_url(url: str) -> Optional[str]:
    head, _, payload = url.partition(",")
    try:
        if ";base64" in head:
            return base64.b64decode(payload).decode("utf-8", "replace")
        return unquote(payload)
    except Exception:
        return None


def _looks_like_js(resp) -> bool:
    if resp is None or resp.status_code >= 400:
        return False
    ctype = resp.headers.get("Content-Type", "").lower()
    if "html" in ctype:
        return False
    head = (resp.text[:200] if resp.content else "").lstrip().lower()
    return bool(resp.content) and not head.startswith(("<!doctype", "<html"))


def expand(initial: List[FetchedJs], sc: scope_mod.Scope, fetcher, already: Set[str],
           max_js: int, max_map_sources: int = 600, sourcemaps: bool = True,
           log: Callable[[str], None] = lambda s: None, stop_event=None) -> Expansion:
    """Breadth-first over ``initial``: find each file's chunks and source
    map, fetch what is in scope, and repeat on the chunks found."""
    result = Expansion()
    queue: deque = deque(initial)
    seen = set(already)
    publics: List[str] = []
    for js in initial:
        pp = public_path(js.text)
        if pp and pp not in publics:
            publics.append(pp)
    working_prefix: Dict[str, str] = {}     # first path segment -> base that worked
    blind_left = BLIND_MAP_PROBES
    blind_hits = 0
    map_sources = 0
    fetched = 0
    # a literal "x.js" string is not always a chunk; misses cost requests,
    # so they come out of a budget of their own
    probes_left = max(20, max_js * 3)

    while queue:
        if stop_event is not None and stop_event.is_set():
            break
        js = queue.popleft()
        origin = "{0.scheme}://{0.netloc}".format(urlsplit(js.url))
        pp = public_path(js.text)
        if pp and pp not in publics:
            publics.append(pp)

        # -- source map ------------------------------------------------------
        if sourcemaps and map_sources < max_map_sources:
            map_url, declared = sourcemap_url(js.url, js.text, js.headers)
            text = None
            if map_url and map_url.startswith("data:"):
                text = _decode_data_url(map_url)
            elif map_url and map_url not in seen and sc.allows(scope_mod.host_of(map_url)) \
                    and (declared or blind_left > 0 or blind_hits > 0):
                seen.add(map_url)
                if not declared:
                    blind_left -= 1
                resp = fetcher.get(map_url)
                if resp is not None and resp.status_code < 400 \
                        and len(resp.content) <= MAX_MAP_BYTES and resp.content[:1] in (b"{", b")"):
                    text = resp.text
                    if text.startswith(")]}"):
                        text = text.split("\n", 1)[-1]
                    if not declared:
                        blind_hits += 1
            if text:
                files = parse_sourcemap(text)
                if files:
                    label_base = map_url if not map_url.startswith("data:") else js.url + " (inline map)"
                    result.maps_found.append(label_base)
                    log(f"    [map] {label_base}: {len(files)} original source file(s)")
                    for name, content in files:
                        if map_sources >= max_map_sources:
                            break
                        result.map_sources.append((f"{label_base} :: {name}", content,
                                                   js.origin_page or js.url))
                        map_sources += 1

        # -- chunks ----------------------------------------------------------
        for path in chunk_urls(js.url, js.text):
            if fetched + len(already) >= max_js:
                break
            first = path.lstrip("./").split("/", 1)[0]
            locations = candidate_locations(path, js.url, origin, publics)
            if first in working_prefix:
                preferred = urljoin(working_prefix[first], path)
                locations = [preferred] + [u for u in locations if u != preferred]
            for url in locations:
                url = url.split("#", 1)[0]
                if url in seen or not sc.allows(scope_mod.host_of(url)):
                    continue
                if probes_left <= 0:
                    break
                seen.add(url)
                probes_left -= 1
                resp = fetcher.get(url)
                if not _looks_like_js(resp):
                    continue
                if not path.startswith(("./", "../", "/")) and not re.match(r"^https?://", path):
                    working_prefix[first] = url[: len(url) - len(path)]
                fetched += 1
                chunk = FetchedJs(url=url, text=resp.text, headers=dict(resp.headers),
                                  origin_page=js.origin_page or js.url)
                result.chunks.append(chunk)
                queue.append(chunk)
                break
    if result.chunks:
        log(f"    [chunks] {len(result.chunks)} lazily-loaded JS file(s) fetched")
    return result
