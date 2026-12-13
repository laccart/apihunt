"""
More requests worth sending, found from what the run already knows rather
than guessed: every one of them goes through the same negative-control gate
and the same impact checks as a call site mined from the JavaScript, and
carries a note saying it was not in the JavaScript.

* **API descriptions.**  An OpenAPI / Swagger document lists every
  operation the backend implements, including the ones the front-end never
  calls. A handful of well-known locations are probed at the page origin
  and at the in-scope API bases the bundle names; a live, parseable
  document becomes one GET candidate per operation whose parameters can be
  filled honestly (``example`` / ``default`` / ``enum``, or the documented
  ``1`` placeholder for an integer id). Spring Boot actuator ``env`` /
  ``configprops`` are probed too: the classifier decides whether what they
  return is a secret (masked ``******`` values never are).

* **The collection above an object.**  ``/api/users/42`` is live, so
  ``/api/users`` is asked whether it lists everyone.

* **Real ids instead of the placeholder.**  ``/api/users/${id}`` was
  resolved to ``/api/users/1`` because the id is a runtime value. Every
  live response is read for ids (``{"users":[{"id":7}]}``, ``"userId": 7``)
  and a placeholder slot whose resource has a real id seen elsewhere is
  sent with that id instead -- the report then says exactly where it came
  from.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from . import exposure, extractor
from . import scope as scope_mod
from .extractor import Candidate

SPEC_PATHS = (
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api-docs",
    "/swagger/v1/swagger.json", "/swagger/doc.json", "/api/swagger.json",
    "/api/openapi.json", "/api/v1/swagger.json", "/api/v1/openapi.json",
    "/api/docs/swagger.json", "/.well-known/openapi.json",
)
ACTUATOR_PATHS = ("/actuator/env", "/actuator/configprops", "/env", "/management/env")
MAX_SPEC_OPERATIONS = 300
MAX_PROBE_BASES = 3
MAX_COLLECTIONS = 60

_ID_VALUE_RE = re.compile(r"^(?:\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$",
                          re.I)
_ID_SEGMENT_RE = _ID_VALUE_RE
_SPEC_NOTE = ("this URL was not in the JavaScript: it is an operation listed in the API "
              "description at {src}")
_PROBE_NOTE = ("this URL was not in the JavaScript: apihunt probes a few well-known "
               "API-description, actuator and configuration-file locations")
_COLLECTION_NOTE = ("this URL was not in the JavaScript: it is the collection above {src}, "
                    "derived by dropping the id")


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def probe_candidates(page_origin: str, api_bases: List[str], sc: scope_mod.Scope) -> List[Tuple[Candidate, str]]:
    """(candidate, note) for every well-known location worth one GET."""
    bases: List[str] = [page_origin.rstrip("/")]
    for b in api_bases:
        b = b.rstrip("/")
        if b and b not in bases and sc.allows(scope_mod.host_of(b)):
            bases.append(b)
        if len(bases) >= MAX_PROBE_BASES:
            break
    out: List[Tuple[Candidate, str]] = []
    seen = set()
    for base in bases:
        roots = [base]
        if urlsplit(base).path.strip("/"):
            roots.append(_origin(base))
        for root in roots:
            paths = SPEC_PATHS + ACTUATOR_PATHS
            if root == _origin(root):
                # served config artefacts live at the web root
                paths += exposure.DOTENV_PATHS + exposure.PHPINFO_PATHS
            for path in paths:
                url = root + path
                if url in seen:
                    continue
                seen.add(url)
                out.append((Candidate(pattern="well-known", method="GET", raw_url=url,
                                      dynamic_url=False, snippet=f"apihunt probe: {path}"),
                            _PROBE_NOTE))
    return out


def is_spec_url(url: str) -> bool:
    return urlsplit(url).path.endswith(SPEC_PATHS)


# -- OpenAPI / Swagger ------------------------------------------------------------

def _deref(node, root: dict, depth: int = 0):
    if depth > 5 or not isinstance(node, dict) or "$ref" not in node:
        return node
    ref = node["$ref"]
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return {}
    cur = root
    for part in ref[2:].split("/"):
        if not isinstance(cur, dict):
            return {}
        cur = cur.get(part.replace("~1", "/").replace("~0", "~"))
    return _deref(cur, root, depth + 1) if isinstance(cur, dict) else {}


def _param_value(p: dict, root: dict) -> Tuple[Optional[str], bool]:
    """(value, placeholder). A documented example/default/enum is used as
    is; an undocumented integer id gets the placeholder '1'; anything else
    has no honest value -> (None, False)."""
    schema = _deref(p.get("schema") or {}, root) or {}
    for src in (p, schema):
        for key in ("example", "default"):
            v = src.get(key)
            if isinstance(v, (str, int, float)) and not isinstance(v, bool) and str(v) != "":
                return str(v), False
        enum = src.get("enum")
        if isinstance(enum, list) and enum and isinstance(enum[0], (str, int)):
            return str(enum[0]), False
    examples = p.get("examples")
    if isinstance(examples, dict):
        for ex in examples.values():
            ex = _deref(ex, root)
            if isinstance(ex, dict) and isinstance(ex.get("value"), (str, int)):
                return str(ex["value"]), False
    typ = p.get("type") or schema.get("type")
    if typ in ("integer", "number"):
        return "1", True
    return None, False


def _spec_base(data: dict, spec_url: str, sc: scope_mod.Scope) -> str:
    candidates: List[str] = []
    if "openapi" in data:
        for s in data.get("servers") or []:
            if not isinstance(s, dict) or not isinstance(s.get("url"), str):
                continue
            url = s["url"]
            for name, var in (s.get("variables") or {}).items():
                if isinstance(var, dict) and var.get("default") is not None:
                    url = url.replace("{" + name + "}", str(var["default"]))
            if "{" in url:
                continue
            candidates.append(urljoin(spec_url, url))
    else:
        host = data.get("host") or urlsplit(spec_url).netloc
        schemes = data.get("schemes") or [urlsplit(spec_url).scheme]
        scheme = schemes[0] if schemes and schemes[0] in ("http", "https") else urlsplit(spec_url).scheme
        candidates.append(f"{scheme}://{host}{data.get('basePath') or ''}")
    for c in candidates:
        if sc.allows(scope_mod.host_of(c)):
            return c.rstrip("/")
    return _origin(spec_url)


def parse_spec(text: str, spec_url: str, sc: scope_mod.Scope) -> List[Tuple[Candidate, str]]:
    """One GET candidate per operation whose parameters can be filled."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, dict) or not ("swagger" in data or "openapi" in data) \
            or not isinstance(data.get("paths"), dict):
        return []
    base = _spec_base(data, spec_url, sc)
    note = _SPEC_NOTE.format(src=spec_url)
    out: List[Tuple[Candidate, str]] = []
    for path, item in data["paths"].items():
        if len(out) >= MAX_SPEC_OPERATIONS:
            break
        if not isinstance(path, str) or not isinstance(item, dict):
            continue
        op = item.get("get")
        if not isinstance(op, dict):
            continue
        params = [_deref(p, data) for p in (item.get("parameters") or []) + (op.get("parameters") or [])]
        params = [p for p in params if isinstance(p, dict) and p.get("name")]
        filled = path
        ok = True
        query: List[Tuple[str, str]] = []
        hole_params: List[str] = []
        for p in params:
            where = p.get("in")
            if where == "path":
                value, placeholder = _param_value(p, data)
                if value is None:
                    ok = False
                    break
                filled = filled.replace("{" + p["name"] + "}", "\x00" if placeholder else value)
            elif where == "query" and p.get("required"):
                value, placeholder = _param_value(p, data)
                if value is None:
                    ok = False
                    break
                query.append((p["name"], "1" if placeholder else value))
                if placeholder:
                    hole_params.append(p["name"])
        if not ok or "{" in filled:
            continue
        segs, _ = extractor.hole_slots(filled)
        url = base + filled.replace("\x00", "1")
        if query:
            url += "?" + urlencode(query)
        if not sc.allows(scope_mod.host_of(url)):
            continue
        out.append((Candidate(pattern="openapi", method="GET", raw_url=url,
                              dynamic_url=bool(segs or hole_params),
                              snippet=f"GET {path} (from {spec_url})",
                              hole_segments=segs, hole_params=hole_params), note))
    return out


# -- the collection above an object ---------------------------------------------------

def collection_of(url: str) -> Optional[str]:
    """``/api/users/42`` -> ``/api/users``; ``/api/user?id=42`` ->
    ``/api/user``. None when nothing id-shaped ends the URL."""
    p = urlsplit(url)
    segs = p.path.rstrip("/").split("/")
    if len(segs) >= 3 and _ID_SEGMENT_RE.match(segs[-1]):
        return urlunsplit((p.scheme, p.netloc, "/".join(segs[:-1]), "", ""))
    if p.query:
        q = parse_qsl(p.query, keep_blank_values=True)
        kept = [(k, v) for k, v in q if not (re.match(r"(?i)^(?:id|\w+_?id)$", k)
                                             and _ID_VALUE_RE.match(v))]
        if len(kept) < len(q):
            return urlunsplit((p.scheme, p.netloc, p.path, urlencode(kept), ""))
    return None


def collection_candidate(url: str) -> Optional[Tuple[Candidate, str]]:
    target = collection_of(url)
    if not target or target == url:
        return None
    return (Candidate(pattern="derived-collection", method="GET", raw_url=target,
                      dynamic_url=False, snippet=f"collection above {url}"),
            _COLLECTION_NOTE.format(src=url))


# -- real ids ------------------------------------------------------------------------

def _norm_resource(name: str) -> str:
    n = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    if n.endswith("ies") and len(n) > 4:
        return n[:-3] + "y"
    if n.endswith("ses") and len(n) > 4:
        return n[:-2]
    if n.endswith("s") and not n.endswith("ss") and len(n) > 2:
        return n[:-1]
    return n


class IdPool:
    """Ids seen in live responses, by the resource they belong to."""

    def __init__(self):
        self.by_resource: Dict[str, List[Tuple[str, str]]] = defaultdict(list)

    def learn(self, url: str, text: str) -> int:
        s = (text or "").lstrip()
        if s[:1] not in ("{", "["):
            return 0
        try:
            data = json.loads(s[:2_000_000])
        except (ValueError, RecursionError):
            return 0
        segs = [x for x in urlsplit(url).path.split("/") if x and not _ID_SEGMENT_RE.match(x)]
        url_resource = segs[-1] if segs else ""
        found: List[Tuple[str, str]] = []
        self._walk(data, url_resource, found, [5000])
        added = 0
        for res, val in found:
            key = _norm_resource(res)
            if not key:
                continue
            bucket = self.by_resource[key]
            if all(v != val for v, _ in bucket) and len(bucket) < 20:
                bucket.append((val, url))
                added += 1
        return added

    def _walk(self, node, parent: str, out: List[Tuple[str, str]], budget: List[int]) -> None:
        if budget[0] <= 0:
            return
        budget[0] -= 1
        if isinstance(node, dict):
            for k, v in node.items():
                nk = re.sub(r"[^a-z0-9_]", "", str(k).lower())
                if isinstance(v, bool) or v is None:
                    continue
                if isinstance(v, (int, str)):
                    sv = str(v).strip()
                    if not _ID_VALUE_RE.match(sv) or sv == "0":
                        continue
                    if nk in ("id", "_id", "uuid"):
                        out.append((parent, sv))
                    elif nk.endswith("id") and len(nk) > 3:
                        out.append((nk[:-2].rstrip("_"), sv))
                elif isinstance(v, (dict, list)):
                    self._walk(v, str(k), out, budget)
        elif isinstance(node, list):
            for x in node[:200]:
                self._walk(x, parent, out, budget)

    def lookup(self, resource: str, avoid: Tuple[str, ...] = ()) -> Optional[Tuple[str, str]]:
        hits = self.ids_for(resource, avoid, limit=1)
        return hits[0] if hits else None

    def ids_for(self, resource: str, avoid: Tuple[str, ...] = (),
                limit: int = 2) -> List[Tuple[str, str]]:
        out = []
        for val, src in self.by_resource.get(_norm_resource(resource), []):
            if val not in avoid:
                out.append((val, src))
                if len(out) >= limit:
                    break
        return out


def substitute_ids(url: str, hole_segments: List[int], hole_params: List[str], pool: IdPool,
                   avoid: Tuple[str, ...] = ()) -> Optional[Tuple[str, str]]:
    """(new url, note) with every placeholder slot filled from the pool,
    or None when any slot has no real id to offer."""
    p = urlsplit(url)
    segs = p.path.split("/")
    used: List[str] = []
    for idx in hole_segments:
        if -idx + 1 > len(segs):
            return None
        resource = segs[idx - 1]
        hit = pool.lookup(resource, avoid)
        if hit is None:
            return None
        segs[idx] = hit[0]
        used.append(f"{hit[0]} (from {hit[1]})")
    q = parse_qsl(p.query, keep_blank_values=True)
    for name in hole_params:
        resource = re.sub(r"(?i)_?id$", "", name) or (segs[-1] if segs else "")
        hit = pool.lookup(resource, avoid)
        if hit is None:
            return None
        q = [(k, hit[0] if k == name else v) for k, v in q]
        used.append(f"{hit[0]} (from {hit[1]})")
    if not used:
        return None
    new = urlunsplit((p.scheme, p.netloc, "/".join(segs), urlencode(q), ""))
    note = ("the JavaScript builds the id in this URL at runtime; apihunt used a real id seen in "
            "another response instead of a placeholder: " + ", ".join(used))
    return new, note
