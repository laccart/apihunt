"""
Cloud data stores the application's own JavaScript names -- read once,
read-only, and reported only when what comes back is sensitive.

A front-end bundle routinely carries the address of the backend's data
store: a Firebase config, a Supabase URL with its public anon key, an S3 /
GCS / Azure bucket the app uploads to, an Algolia app id and key. Each of
these is meant to be locked down by rules on the provider's side, and each
is a classic place for those rules to be missing. apihunt asks the store
exactly what an anonymous visitor could ask it:

* Firebase Realtime Database  ``GET {db}/.json?shallow=true`` then 25 rows
  of each top-level node
* Cloud Firestore             25 documents of every collection the bundle
  names (``collection(db, "users")``)
* Firebase Storage / S3 / GCS / Azure Blob
                              the object listing, then the first megabyte of
                              up to six data-looking objects (csv, json, sql,
                              env, ...)
* Supabase                    the PostgREST table list with the anon key the
                              bundle ships, then 25 rows of each table (the
                              row-level-security check); a ``service_role``
                              key in the bundle is verified with one admin
                              read
* Algolia                     whether the shipped key can manage the app
                              (``GET /1/keys`` only answers an admin key;
                              ``GET /1/keys/{key}`` states its ACL)

The scope exception is deliberate and narrow: only a resource *literally
named in first-party, in-scope JavaScript* is contacted, never a guessed
bucket name, and every request is an anonymous GET -- no target cookie or
operator header ever leaves for a cloud host, and nothing is written.

CONFIRMED (``cloud-data-exposure``) needs the data itself: other people's
person records, a provider-verified secret, five or more personal email
addresses in a data file, or a served config file with real secrets. A
listable bucket full of product images is logged, not reported.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit

from . import exposure, sensitive
from .tester import fingerprint

MAX_OBJECTS = 6
MAX_OBJECT_BYTES = 1_000_000
MAX_TABLES = 15
MAX_NODES = 6
MAX_COLLECTIONS = 10
COMMON_COLLECTIONS = ("users", "customers", "profiles", "accounts", "orders")
_DATA_EXT = (".json", ".csv", ".tsv", ".sql", ".txt", ".ndjson", ".jsonl", ".xml", ".env",
             ".log", ".yml", ".yaml", ".conf", ".ini", ".bak", ".dump", ".xls")
_HOT_WORDS = ("user", "customer", "export", "backup", "dump", "member", "account", "order",
              "client", "email", "contact", ".env", "config", "secret", "credential", "employee",
              "patient", "invoice", "lead", "subscriber")

_RTDB_RE = re.compile(r"https://[a-z0-9-]{3,64}\.firebaseio\.com|"
                      r"https://[a-z0-9-]{3,64}\.[a-z0-9-]{3,30}\.firebasedatabase\.app")
_FB_PROJECT_RE = re.compile(r"""projectId["']?\s*[:=]\s*["']([a-z0-9][a-z0-9-]{3,38}[a-z0-9])["']""")
_FB_BUCKET_RE = re.compile(r"""storageBucket["']?\s*[:=]\s*["']([a-z0-9][a-z0-9._-]{2,100}"""
                           r"""\.(?:appspot\.com|firebasestorage\.app))["']""")
_FB_KEY_RE = re.compile(r"AIza[0-9A-Za-z_-]{35}")
_FS_COLL_RE = re.compile(r"""\bcollection(?:Group)?\(\s*(?:[A-Za-z_$][\w$.]*\s*,\s*)?["'`]"""
                         r"""([A-Za-z0-9_-]{1,60})["'`]""")
_BUCKET = r"([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])"
_END = r"""(?=[/"'?\s`\\)]|$)"""
_S3_RES = (re.compile(r"\b" + _BUCKET + r"\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com"),
           re.compile(r"\bs3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/" + _BUCKET + _END),
           re.compile(r"\bs3://" + _BUCKET + _END))
_GCS_RES = (re.compile(r"\bstorage\.googleapis\.com/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])" + _END),
            re.compile(r"\b([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\.storage\.googleapis\.com"),
            re.compile(r"\bgs://([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])" + _END))
_GCS_NOT_BUCKETS = {"storage", "download", "upload", "batch"}
_AZURE_RE = re.compile(r"\b([a-z0-9]{3,24})\.blob\.core\.windows\.net/"
                       r"([a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?)" + _END)
_SUPA_RE = re.compile(r"\b([a-z0-9]{20})\.supabase\.co\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
_SB_NEW_RE = re.compile(r"\bsb_(publishable|secret)_[A-Za-z0-9_-]{20,}")
_ALGOLIA_PAIR_RE = re.compile(r"""algoliasearch\(\s*["']([A-Z0-9]{10})["']\s*,\s*["']([a-f0-9]{32})["']""")
_ALGOLIA_APP_RE = re.compile(r"""(?i)(?:app(?:lication)?_?id|algolia_?app_?id)["']?\s*[:=]\s*["']([A-Z0-9]{10})["']""")
_ALGOLIA_KEY_RE = re.compile(r"""(?i)(?:api_?key|search_?key|admin_?key|algolia\w*key)["']?\s*[:=]\s*["']([a-f0-9]{32})["']""")
_HEX32_RE = re.compile(r"\b[a-f0-9]{32}\b")   # an Algolia key in a snippet
_ALGOLIA_WRITE_ACL ={"addObject", "deleteObject", "deleteIndex", "editSettings"}


@dataclass
class Resource:
    service: str          # firebase-rtdb | firestore | firebase-storage | s3 | gcs | azure-blob | supabase | algolia
    ident: str            # what identifies it (db url, project, bucket, ...)
    source: str           # the JS label it was found in
    url: str              # where a reader fetches that JS
    line: int
    snippet: str
    extra: Dict[str, object] = field(default_factory=dict)


def _line_snip(text: str, off: int) -> Tuple[int, str]:
    a, b = max(0, off - 80), off + 120
    snip = text[a:b].replace("\r", " ").replace("\n", " ").strip()
    for item in sensitive.text_secrets(snip):
        snip = snip.replace(item.raw, sensitive.redact(item.raw))
    for rx in (_JWT_RE, _SB_NEW_RE, _HEX32_RE):
        for m in rx.finditer(snip):
            snip = snip.replace(m.group(0), sensitive.redact(m.group(0)))
    return text.count("\n", 0, off) + 1, snip


def _jwt_claims(token: str) -> dict:
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        data = json.loads(base64.urlsafe_b64decode(part.encode()).decode("utf-8", "replace"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def discover(sources) -> List[Resource]:
    """Every cloud resource named in the run's JavaScript (``impact.JsText``
    list), one entry per resource."""
    found: Dict[Tuple[str, str], Resource] = {}

    def add(service, ident, src, off, **extra):
        key = (service, ident)
        if key in found:
            for k, v in extra.items():
                if isinstance(v, list):
                    cur = found[key].extra.setdefault(k, [])
                    cur.extend(x for x in v if x not in cur)
                elif v and not found[key].extra.get(k):
                    found[key].extra[k] = v
            return
        line, snip = _line_snip(src.text, off)
        found[key] = Resource(service, ident, src.label, src.url, line, snip, dict(extra))

    for src in sources:
        t = src.text or ""
        low = t.lower()
        fb_key = _FB_KEY_RE.search(t)
        api_key = fb_key.group(0) if fb_key else ""
        for m in _RTDB_RE.finditer(t):
            add("firebase-rtdb", m.group(0), src, m.start())
        if "firebase" in low or "authdomain" in low:
            colls = list(dict.fromkeys(_FS_COLL_RE.findall(t)))[:MAX_COLLECTIONS]
            for m in _FB_PROJECT_RE.finditer(t):
                add("firestore", m.group(1), src, m.start(), api_key=api_key, collections=colls)
            for m in _FB_BUCKET_RE.finditer(t):
                add("firebase-storage", m.group(1), src, m.start())
        for rx in _S3_RES:
            for m in rx.finditer(t):
                b = m.group(1)
                if ".." not in b and not b.startswith(("s3", "www.")):
                    add("s3", b, src, m.start())
        for rx in _GCS_RES:
            for m in rx.finditer(t):
                b = m.group(1)
                if b not in _GCS_NOT_BUCKETS and "firebasestorage" not in b:
                    add("gcs", b, src, m.start())
        for m in _AZURE_RE.finditer(t):
            add("azure-blob", f"{m.group(1)}/{m.group(2)}", src, m.start())
        refs = list(dict.fromkeys(_SUPA_RE.findall(t)))
        if refs:
            keys = []
            for m in _JWT_RE.finditer(t):
                c = _jwt_claims(m.group(0))
                if c.get("iss") == "supabase" and c.get("role") in ("anon", "service_role"):
                    keys.append((c["role"], m.group(0), c.get("ref", "")))
            for m in _SB_NEW_RE.finditer(t):
                keys.append(("anon" if m.group(1) == "publishable" else "service_role",
                             m.group(0), ""))
            for ref in refs:
                mine = [(r, k) for r, k, kref in keys if not kref or kref == ref]
                if mine:
                    add("supabase", ref, src, t.find(ref), keys=mine)
        if "algolia" in low:
            pairs = [(a, k) for a, k in _ALGOLIA_PAIR_RE.findall(t)]
            apps = list(dict.fromkeys(_ALGOLIA_APP_RE.findall(t)))[:3]
            keys = list(dict.fromkeys(_ALGOLIA_KEY_RE.findall(t)))[:3]
            pairs += [(a, k) for a in apps for k in keys]
            for app, key in dict.fromkeys(pairs):
                add("algolia", f"{app}:{key[:6]}", src, max(0, t.find(key)), app=app, key=key)
    return list(found.values())


def _fs_value(v):
    if not isinstance(v, dict):
        return v
    for k in ("stringValue", "booleanValue", "doubleValue", "timestampValue", "referenceValue",
              "bytesValue"):
        if k in v:
            return v[k]
    if "integerValue" in v:
        return v["integerValue"]
    if "nullValue" in v:
        return None
    if "mapValue" in v:
        return {k: _fs_value(x) for k, x in (v["mapValue"].get("fields") or {}).items()}
    if "arrayValue" in v:
        return [_fs_value(x) for x in (v["arrayValue"].get("values") or [])]
    if "geoPointValue" in v:
        return v["geoPointValue"]
    return v


def firestore_plain(text: str) -> Optional[str]:
    """Firestore REST's typed documents as plain JSON objects, so the
    classifier reads ``{"email": "..."}`` rather than ``{"email":
    {"stringValue": "..."}}``. None when the body is not a document list."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    docs = data.get("documents") if isinstance(data, dict) else None
    if not isinstance(docs, list):
        return None
    rows = []
    for d in docs:
        if isinstance(d, dict):
            row = {"id": str(d.get("name", "")).rsplit("/", 1)[-1]}
            row.update({k: _fs_value(v) for k, v in (d.get("fields") or {}).items()})
            rows.append(row)
    return json.dumps(rows)


def _xml_blocks(text: str, block: str, fields: Tuple[str, ...]) -> List[Dict[str, str]]:
    out = []
    for m in re.finditer(rf"<{block}>(.*?)</{block}>", text or "", re.S):
        row = {}
        for f in fields:
            fm = re.search(rf"<{f}>(.*?)</{f}>", m.group(1), re.S)
            if fm:
                row[f] = fm.group(1)
        out.append(row)
    return out


def _pick_objects(objs: List[Tuple[str, int]]) -> List[str]:
    """Data-looking objects worth reading, the likeliest-sensitive first."""
    data = [(n, s) for n, s in objs if n.lower().endswith(_DATA_EXT) and not n.endswith("/")
            and (s < 0 or s <= 50_000_000)]
    data.sort(key=lambda ns: (not any(w in ns[0].lower() for w in _HOT_WORDS),
                              ns[1] if ns[1] >= 0 else 10**9))
    return [n for n, _ in data[:MAX_OBJECTS]]


class CloudChecker:
    def __init__(self, fetcher, identity: sensitive.Identity, verifier=None,
                 log: Callable[[str], None] = lambda s: None,
                 budget_ok: Callable[[], bool] = lambda: True,
                 redirect: Optional[Dict[str, str]] = None):
        self.fetcher = fetcher
        self.identity = identity
        self.verifier = verifier
        self.log = log
        self.budget_ok = budget_ok
        # tests only: host suffix -> lab base; https://b.s3.amazonaws.com/x
        # becomes {base}/b.s3.amazonaws.com/x
        self.redirect = dict(redirect or {})
        self.checked = 0

    # -- plumbing ----------------------------------------------------------------
    def _u(self, url: str) -> str:
        p = urlsplit(url)
        host = p.hostname or ""
        for suffix, base in self.redirect.items():
            if host == suffix or host.endswith("." + suffix) or host.endswith(suffix):
                rest = url.split(p.netloc, 1)[1]
                return base.rstrip("/") + "/" + host + rest
        return url

    def _ex(self, label, url, headers, status, ctype, text, n=None):
        from .impact import Exchange, _excerpt
        shown = {k: (sensitive.redact(v) if k.lower() in ("apikey", "authorization",
                                                          "x-algolia-api-key") else v)
                 for k, v in (headers or {}).items()}
        return Exchange(label=label, method="GET", url=url, headers=shown, body=None,
                        with_session=False, status=status, content_type=ctype or "",
                        body_len=n if n is not None else len(text or ""),
                        excerpt=_excerpt(text or ""))

    def _get(self, label: str, url: str, headers: Optional[Dict[str, str]] = None):
        """(status, content-type, text, exchange) for one anonymous GET, or None."""
        if not self.budget_ok():
            return None
        resp = self.fetcher.request("GET", self._u(url), headers=headers or {}, anonymous=True)
        fp = fingerprint(resp)
        if not fp.reachable:
            return None
        return fp.status, fp.content_type, fp.text, self._ex(label, url, headers, fp.status,
                                                             fp.content_type, fp.text,
                                                             fp.body_len)

    def _object(self, label: str, url: str):
        if not self.budget_ok():
            return None
        res = self.fetcher.peek(self._u(url), MAX_OBJECT_BYTES, headers={"Range": f"bytes=0-{MAX_OBJECT_BYTES - 1}"})
        if res is None:
            return None
        status, hdrs, body = res
        text = body.decode("utf-8", "replace")
        ctype = next((v for k, v in hdrs.items() if k.lower() == "content-type"), "")
        return status, ctype, text, self._ex(label, url, {}, status, ctype, text, len(body))

    def _worthy(self, text: str):
        """(summary, evidence, raws) when the data is sensitive, else None."""
        cfg = exposure.config_secrets(text)
        if cfg:
            return (f"a configuration file with {len(cfg)} unmasked secret(s)",
                    [(f"{s.artefact}: {s.name}", "unmasked secret setting", s.shown) for s in cfg[:25]],
                    [s.raw for s in cfg])
        a = sensitive.analyze(text, self.identity)
        keep = []
        for i in a.strong_secrets():
            if self.verifier is None or not self.verifier.enabled \
                    or i.kind not in sensitive.VERIFIABLE_KINDS:
                continue
            res = self.verifier.check(i, text)
            if res.status == "verified":
                i.verify, i.verify_detail, i.verify_repro = res.status, res.detail, res.repro
                keep.append(i)
        a.drop_items([i for i in a.strong_secrets() if i not in keep])
        foreign = a.foreign_people()
        if keep or len(foreign) >= 2 or any(p.rich for p in foreign):
            from .impact import _evidence
            return a.summary(), _evidence(a), [i.raw for i in keep]
        if len(a.text_emails) >= 5:
            return (f"{len(a.text_emails)} personal email address(es)",
                    [("text", "personal emails", f"{len(a.text_emails)} distinct addresses")], [])
        return None

    def _finding(self, res: Resource, what: str, summary: str, exchanges, evidence, raws,
                 notes=()):
        from .impact import standalone, _redact_raws
        for ex in exchanges:
            if ex is not None:
                ex.excerpt = _redact_raws(ex.excerpt, raws)
        self.log(f"    [CONFIRMED] cloud-data-exposure: {what} -- {summary}")
        return standalone(
            "cloud-data-exposure", f"{what} is readable by anyone: {summary}",
            exchanges[-1].url if exchanges else res.ident, exchanges, evidence,
            [f"the resource is named in the target's own JavaScript ({res.source}, line "
             f"{res.line}); every request was an anonymous GET with no target cookie",
             "confirm with the program that this resource is theirs before reporting "
             "(the bundle names it, the provider account is not visible)"] + list(notes),
            source=res.source, line=res.line, snippet=res.snippet, pattern=f"cloud:{res.service}")

    # -- per service ---------------------------------------------------------------
    def check(self, res: Resource) -> list:
        self.checked += 1
        fn = getattr(self, "_" + res.service.replace("-", "_"), None)
        try:
            return fn(res) if fn else []
        except Exception as exc:
            self.log(f"    [!] cloud check {res.service} {res.ident} failed: {exc}")
            return []

    def _readable_rows(self, res, what, list_ex, reads) -> list:
        """reads: (label, status, ctype, text, ex) per row read; the first
        sensitive one confirms."""
        for label, status, _ct, text, ex in reads:
            if not 200 <= status < 300:
                continue
            got = self._worthy(text)
            if got is not None:
                summary, ev, raws = got
                return [self._finding(res, f"{what} ({label})", summary,
                                      [e for e in (list_ex, ex) if e is not None], ev, raws)]
        return []

    def _firebase_rtdb(self, res: Resource) -> list:
        db = res.ident.rstrip("/")
        r = self._get("shallow listing of the database root", f"{db}/.json?shallow=true")
        if r is None or not 200 <= r[0] < 300:
            return []
        try:
            root = json.loads(r[2])
        except ValueError:
            return []
        if not isinstance(root, dict) or not root:
            return []
        reads = []
        for key in list(root)[:MAX_NODES]:
            url = f"{db}/{quote(str(key))}.json?orderBy=%22%24key%22&limitToFirst=25"
            g = self._get(f"25 rows of /{key}", url)
            if g is not None:
                reads.append((f"node /{key}",) + g)
        found = self._readable_rows(res, f"Firebase Realtime Database {db}", r[3], reads)
        if not found:
            self.log(f"    [i] Firebase RTDB {db} is readable ({len(root)} top-level nodes) but no "
                     f"node read proved sensitive -- not confirmed")
        return found

    def _firestore(self, res: Resource) -> list:
        pid = res.ident
        key = res.extra.get("api_key") or ""
        colls = list(res.extra.get("collections") or [])
        colls += [c for c in COMMON_COLLECTIONS if c not in colls]
        reads = []
        for c in colls[:MAX_COLLECTIONS]:
            url = (f"https://firestore.googleapis.com/v1/projects/{pid}/databases/(default)/"
                   f"documents/{quote(c)}?pageSize=25" + (f"&key={key}" if key else ""))
            g = self._get(f"25 documents of collection {c}", url)
            if g is None or not 200 <= g[0] < 300:
                continue
            plain = firestore_plain(g[2])
            if plain is None or plain == "[]":
                continue
            reads.append((f"collection {c}", g[0], g[1], plain, g[3]))
        return self._readable_rows(res, f"Cloud Firestore of project {pid}", None, reads)

    def _bucket(self, res, what, list_url, objects_from, object_url) -> list:
        r = self._get("object listing", list_url)
        if r is None or not 200 <= r[0] < 300:
            return []
        objs = objects_from(r[2])
        if not objs:
            return []
        reads = []
        for name in _pick_objects(objs):
            g = self._object(f"first megabyte of {name}", object_url(name))
            if g is not None:
                reads.append((name,) + g)
        found = self._readable_rows(res, what, r[3], reads)
        if not found:
            self.log(f"    [i] {what} is listable ({len(objs)} objects) but no object read proved "
                     f"sensitive -- not confirmed")
        return found

    def _firebase_storage(self, res: Resource) -> list:
        b = res.ident
        base = f"https://firebasestorage.googleapis.com/v0/b/{b}/o"

        def objs(text):
            try:
                d = json.loads(text)
            except ValueError:
                return []
            return [(i.get("name", ""), int(i.get("size", -1) or -1))
                    for i in (d.get("items") or []) if isinstance(i, dict) and i.get("name")]
        return self._bucket(res, f"Firebase Storage bucket {b}", f"{base}?maxResults=200", objs,
                            lambda n: f"{base}/{quote(n, safe='')}?alt=media")

    def _s3(self, res: Resource) -> list:
        b = res.ident
        root = f"https://s3.amazonaws.com/{b}" if "." in b else f"https://{b}.s3.amazonaws.com"

        def objs(text):
            return [(row.get("Key", ""), int(row.get("Size", "-1") or -1))
                    for row in _xml_blocks(text, "Contents", ("Key", "Size")) if row.get("Key")]
        return self._bucket(res, f"S3 bucket {b}", f"{root}/?list-type=2&max-keys=200", objs,
                            lambda n: f"{root}/{quote(n)}")

    def _gcs(self, res: Resource) -> list:
        b = res.ident

        def objs(text):
            try:
                d = json.loads(text)
            except ValueError:
                return []
            return [(i.get("name", ""), int(i.get("size", -1) or -1))
                    for i in (d.get("items") or []) if isinstance(i, dict) and i.get("name")]
        return self._bucket(res, f"Google Cloud Storage bucket {b}",
                            f"https://storage.googleapis.com/storage/v1/b/{b}/o?maxResults=200",
                            objs, lambda n: f"https://storage.googleapis.com/{b}/{quote(n)}")

    def _azure_blob(self, res: Resource) -> list:
        acct, cont = res.ident.split("/", 1)
        root = f"https://{acct}.blob.core.windows.net/{cont}"

        def objs(text):
            out = []
            for blob in re.findall(r"<Blob>(.*?)</Blob>", text or "", re.S):
                n = re.search(r"<Name>(.*?)</Name>", blob, re.S)
                s = re.search(r"<Content-Length>(\d+)</Content-Length>", blob)
                if n:
                    out.append((n.group(1), int(s.group(1)) if s else -1))
            return out
        return self._bucket(res, f"Azure Blob container {acct}/{cont}",
                            f"{root}?restype=container&comp=list&maxresults=200", objs,
                            lambda n: f"{root}/{quote(n)}")

    def _supabase(self, res: Resource) -> list:
        from .impact import standalone
        base = f"https://{res.ident}.supabase.co"
        out = []
        for role, key in res.extra.get("keys") or []:
            hdrs = {"apikey": key}
            if key.startswith("eyJ"):
                hdrs["Authorization"] = f"Bearer {key}"
            if role == "service_role":
                g = self._get("one admin read with the shipped service key",
                              f"{base}/auth/v1/admin/users?page=1&per_page=1", hdrs)
                if g is not None and g[0] == 200 and '"users"' in g[2]:
                    self.log(f"    [CONFIRMED] bundle-secret: Supabase service_role key for {base}")
                    out.append(standalone(
                        "bundle-secret",
                        f"supabase_service_role_key ({sensitive.redact(key)}) verified live: the "
                        f"admin API of {base} accepts it -- full database access, row-level "
                        f"security bypassed", f"{base}/auth/v1/admin/users", [g[3]],
                        [(f"{res.source} line {res.line}", "supabase_service_role_key -- verified "
                          "live", sensitive.redact(key))],
                        ["the key is in a file every visitor downloads -- anyone can use it",
                         "only one user record was requested (per_page=1); the response is "
                         "redacted"], source=res.source, line=res.line, snippet=res.snippet,
                        pattern="cloud:supabase"))
                continue
            g = self._get("table list with the public anon key", f"{base}/rest/v1/", hdrs)
            if g is None or g[0] != 200:
                continue
            try:
                spec = json.loads(g[2])
            except ValueError:
                continue
            tables = list((spec.get("definitions") or {}).keys()) if isinstance(spec, dict) else []
            if not tables and isinstance(spec, dict):
                tables = [p.strip("/") for p in (spec.get("paths") or {})
                          if p.strip("/") and "/" not in p.strip("/") and not p.startswith("/rpc")]
            reads = []
            for t in tables[:MAX_TABLES]:
                r = self._get(f"25 rows of table {t}", f"{base}/rest/v1/{quote(t)}?select=*&limit=25",
                              hdrs)
                if r is not None:
                    reads.append((f"table {t}",) + r)
            found = self._readable_rows(res, f"Supabase project {base}", g[3], reads)
            for f in found:
                f.notes.append("read with the anon key the bundle ships (every visitor has it): "
                               "row-level security does not protect this table")
            out += found
        return out

    def _algolia(self, res: Resource) -> list:
        from .impact import standalone
        app, key = res.extra.get("app"), res.extra.get("key")
        hdrs = {"X-Algolia-Application-Id": app, "X-Algolia-API-Key": key}
        base = f"https://{app}-dsn.algolia.net"
        g = self._get("list the app's API keys (answers an admin key only)", f"{base}/1/keys", hdrs)
        detail = acl = None
        if g is not None and g[0] == 200 and '"keys"' in g[2]:
            detail = "admin API key: it lists every key of the app"
        else:
            g = self._get("the key's own ACL", f"{base}/1/keys/{key}", hdrs)
            if g is not None and g[0] == 200:
                try:
                    acl = set(json.loads(g[2]).get("acl") or [])
                except (ValueError, AttributeError):
                    acl = set()
                if acl & _ALGOLIA_WRITE_ACL:
                    detail = f"write ACL: {', '.join(sorted(acl & _ALGOLIA_WRITE_ACL))}"
        if detail is None:
            return []
        self.log(f"    [CONFIRMED] bundle-secret: Algolia key for app {app} -- {detail}")
        return [standalone(
            "bundle-secret",
            f"algolia_api_key ({sensitive.redact(key)}) verified live for app {app}: {detail} -- "
            f"anyone can change or delete the search indexes", g[3].url, [g[3]],
            [(f"{res.source} line {res.line}", f"algolia_api_key -- verified live: {detail}",
              sensitive.redact(key))],
            ["a search-only key is public by design; this one is not -- Algolia itself states "
             "its permissions",
             f'reproduce: curl -sS -H "X-Algolia-Application-Id: {app}" '
             f'-H "X-Algolia-API-Key: $KEY" {base}/1/keys/$KEY',
             "nothing was written: the ACL is read, never exercised"],
            source=res.source, line=res.line, snippet=res.snippet, pattern="cloud:algolia")]
