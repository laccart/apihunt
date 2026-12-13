"""
Turn a live endpoint into a finding -- or into nothing.

A live endpoint is an inventory entry, not a bug. apihunt CONFIRMS only
when one of these is demonstrated, each with requests anybody can replay:

``unauthenticated-access``
    Sent with no session at all (no Cookie, no operator header -- only
    what the JavaScript itself sends, which every visitor has), the
    endpoint returns other people's person records, a provider-verified
    secret, or the operator's *own* private data (so anyone requesting that
    URL gets that account's data).

``hardcoded-credential``
    As above, but only because of a key/token the JavaScript hardcodes:
    the same request *without* that credential is refused or comes back
    empty. The credential is public (it ships in the bundle), so the data
    is too.

``secret-exposure``
    An authenticated response carries a secret its provider confirms is
    live -- nothing an ordinary account should ever be handed.

``excessive-data-exposure``
    (``--cookie2``/``--header2``.) An authenticated response carries person
    records that are not the operator's, and a second, unrelated account
    gets the same records.

Only what is *proven* counts. A secret is evidence only once its provider
has accepted it: a private key, a connection string or a password hash that
no provider can be asked about, a key whose provider did not answer, and
every secret under ``--no-verify`` are never a finding. A cross-origin read
(CORS / JSONP) is not checked at all: response headers show it may be
possible, not that a browser actually hands the data over.

``idor``
    (``--idor``, needs a session and an identity.) The endpoint is first
    shown to serve *the operator's own* object; then the id is changed to
    a neighbour and the response is another person's record.

``cross-account-idor``
    (``--cookie2``/``--header2``, needs ``--me``.) A second, unrelated
    account requests the URL that served the first account's own record
    and gets the first account's private contact data back.

``cached-private-data``
    Sent without a session, the request returns the operator's own private
    data with a cache-hit header, and the same request with a cache-buster
    does not: a shared cache stored a logged-in response and serves it to
    anybody.

``bundle-secret``
    A secret in a JavaScript file (bundle, lazy chunk, source map, inline
    script) that the provider confirms is live. Only verified keys count
    here -- library PEM headers and test fixtures are everywhere in bundles.

Everything is measured *minus the negative control*: a value that also
appears on the directory's guaranteed-nonexistent path (a footer, a
layout, a shared config blob) is not evidence about this endpoint.
"""

from __future__ import annotations

import re
import secrets as _secrets
import shlex
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from . import exposure
from . import sensitive
from . import verify as verify_mod
from .crawler import Fetcher, _IDENTITY_HEADER_RE
from .tester import STATE_CHANGING_METHODS, Finding as LiveEndpoint, fingerprint

_DATA_CTYPES = ("json", "xml", "csv", "text/plain", "javascript", "x-ndjson", "graphql")
_ID_PARAM_RE = re.compile(r"(?i)^(?:id|uid|user_?id|customer_?id|account_?id|member_?id|"
                          r"profile_?id|order_?id|client_?id|person_?id|owner_?id|"
                          r"loyalty_?id|cart_?id|address_?id|invoice_?id)$")
_NUMERIC_RE = re.compile(r"^\d{1,12}$")
MAX_IDOR_ENDPOINTS = 40
MAX_BYPASS_ENDPOINTS = 30
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_CACHE_HEADERS = ("x-cache", "cf-cache-status", "x-cache-status", "x-drupal-cache",
                  "x-proxy-cache", "x-varnish-cache", "akamai-cache-status",
                  "x-litespeed-cache", "x-nextjs-cache", "x-vercel-cache", "cdn-cache-status",
                  "x-fastly-cache", "x-cache-lookup")

KIND_TITLES = {
    "unauthenticated-access": "Unauthenticated access to sensitive data",
    "hardcoded-credential": "Hardcoded credential in JavaScript grants access to sensitive data",
    "secret-exposure": "Secret exposed in API response",
    "excessive-data-exposure": "Other users' personal data returned to an ordinary session",
    "idor": "IDOR: another user's record returned by changing the id",
    "cross-account-idor": "IDOR: a second account reads the first account's private data",
    "cached-private-data": "Private account data served to anonymous users from a shared cache",
    "bundle-secret": "Live secret hardcoded in public JavaScript",
    "auth-bypass": "Authentication bypass: a variant of a protected request returns the data",
    "cloud-data-exposure": "Cloud data store named in the app's JavaScript is readable by anyone",
}
KIND_TITLES.update(exposure.KIND_TITLES)


@dataclass
class Exchange:
    """One request the impact check sent, kept as replayable evidence."""
    label: str
    method: str
    url: str
    headers: Dict[str, str]
    body: Optional[bytes]
    with_session: bool
    status: int
    content_type: str
    body_len: int
    excerpt: str
    alt: bool = False            # sent as the second account

    def curl(self) -> str:
        parts = ["curl", "-sS", "-i", "-X", self.method]
        for k, v in self.headers.items():
            parts += ["-H", f"{k}: {v}"]
        if self.alt:
            parts += ["-H", "Cookie: <second account session cookie>"]
        elif self.with_session:
            parts += ["-H", "Cookie: <your session cookie>"]
        if self.body:
            parts += ["--data-raw", self.body.decode("utf-8", "replace")]
        parts.append(self.url)
        return " ".join(shlex.quote(p) for p in parts)


@dataclass
class ImpactFinding:
    kind: str
    title: str
    summary: str
    method: str
    url: str
    source: str = ""
    line: int = 0
    snippet: str = ""
    pattern: str = ""
    timestamp: float = field(default_factory=time.time)
    exchanges: List[Exchange] = field(default_factory=list)
    evidence: List[Tuple[str, str, str]] = field(default_factory=list)   # (where, kind, redacted)
    notes: List[str] = field(default_factory=list)
    live: Optional[LiveEndpoint] = None


def _id_notes(live: LiveEndpoint) -> List[str]:
    req = live.request
    if req is None:
        return []
    out = []
    if req.derived:
        out.append(req.derived)
    if req.id_note:
        out.append(req.id_note)
    elif req.hole_segments or req.hole_params:
        out.append("the id in this URL is apihunt's placeholder '1': the JavaScript builds it at "
                   "runtime and no real id was seen in any other response. The data that came "
                   "back is real, but which record '1' selects was not read from the source.")
    return out


def _mk(kind: str, live: LiveEndpoint, summary: str, exchanges: List[Exchange],
        evidence: List[Tuple[str, str, str]], notes: List[str] = (),
        raws: Iterable[str] = ()) -> ImpactFinding:
    exchanges = [e for e in exchanges if e is not None]
    raws = [r for r in raws if r]
    for ex in exchanges:
        ex.excerpt = _redact_raws(ex.excerpt, raws)
    return ImpactFinding(kind=kind, title=KIND_TITLES[kind], summary=summary,
                         method=live.method, url=live.url, source=live.source, line=live.line,
                         snippet=live.snippet, pattern=live.pattern, timestamp=live.timestamp,
                         exchanges=exchanges, evidence=evidence,
                         notes=list(notes) + _id_notes(live), live=live)


def _evidence(a: sensitive.Assessment, limit: int = 25,
              people: Optional[List[sensitive.PersonRecord]] = None) -> List[Tuple[str, str, str]]:
    out = []
    for i in a.strong_secrets():
        out.append((i.where, verify_mod.label(i), i.shown))
    for p in (a.foreign_people() if people is None else people):
        for k, v in p.fields.items():
            out.append((p.where, k, v))
            if len(out) >= limit:
                return out
    return out[:limit]


def _secret_notes(a: sensitive.Assessment) -> List[str]:
    return [f"reproduce the provider check for {i.kind} ({i.shown}): {i.verify_repro}"
            for i in a.strong_secrets() if i.verify == "verified" and i.verify_repro]


def _raws(a: Optional[sensitive.Assessment]) -> List[str]:
    return [i.raw for i in a.strong_secrets()] if a is not None else []


def _redact_raws(text: str, raws: Iterable[str]) -> str:
    for r in raws:
        if r and r in text:
            text = text.replace(r, sensitive.redact(r))
    return text


def _excerpt(text: str, n: int = 1500) -> str:
    """The body with every email-shaped value and every secret redacted --
    the report shows that data came back, not the data."""
    t = (text or "")[:n]
    t = sensitive.EMAIL_RE.sub(lambda m: sensitive.redact(m.group(0)), t)
    return _redact_raws(t, [i.raw for i in sensitive.text_secrets(t)])


def _strip_params(url: str, names: List[str]) -> str:
    parts = urlsplit(url)
    q = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in names]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))


def add_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    q = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    q.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), ""))


def _header(headers: Dict[str, str], name: str) -> str:
    low = name.lower()
    for k, v in (headers or {}).items():
        if k.lower() == low:
            return str(v)
    return ""


_VERSION_RE = re.compile(r"/v(\d{1,2})(?=/)")


def bypass_variants(url: str, alt_origins: List[str]) -> List[Tuple[str, str]]:
    """(label, url) for every spelling of the same request worth one GET.
    Each is something a router commonly treats as the same resource while an
    auth rule written for the exact path does not match it."""
    p = urlsplit(url)
    path, q = p.path or "/", p.query
    origin = f"{p.scheme}://{p.netloc}"

    def at(new_path: str, new_origin: str = origin) -> str:
        return new_origin + new_path + (("?" + q) if q else "")

    out: List[Tuple[str, str]] = []
    segs = path.rstrip("/").split("/")
    if path.endswith("/") and len(path) > 1:
        out.append(("without the trailing slash", at(path.rstrip("/"))))
    else:
        out.append(("with a trailing slash", at(path + "/")))
    out.append(("with an empty matrix parameter (;)", at(path.rstrip("/") + ";")))
    out.append(("with a doubled leading slash", at("/" + path)))
    if segs and segs[-1] and segs[-1] != segs[-1].upper():
        out.append(("with the last segment upper-cased",
                    at("/".join(segs[:-1] + [segs[-1].upper()]))))
    out.append(("with a .json suffix", at(path.rstrip("/") + ".json")))
    m = _VERSION_RE.search(path)
    if m:
        n = int(m.group(1))
        for other in [v for v in (n - 1, n - 2, n + 1) if v >= 1][:3]:
            out.append((f"API version v{other} instead of v{n}",
                        at(path[:m.start()] + f"/v{other}" + path[m.end():])))
    for o in alt_origins[:3]:
        o = o.rstrip("/")
        if o and o != origin:
            out.append((f"the same path on {o}", at(path, o)))
    seen, uniq = {url}, []
    for label, u in out:
        if u not in seen:
            seen.add(u)
            uniq.append((label, u))
    return uniq


def cache_hit(headers: Dict[str, str]) -> str:
    """The header that says this response came out of a cache, or ''."""
    for name in _CACHE_HEADERS:
        v = _header(headers, name)
        if v and "hit" in v.lower():
            return f"{name}: {v}"
    age = _header(headers, "age").strip()
    if age.isdigit() and int(age) > 0:
        return f"age: {age}"
    return ""


class ImpactChecker:
    def __init__(self, fetcher: Fetcher, identity: sensitive.Identity, methods_allowed: Set[str],
                 idor: bool = False, log: Callable[[str], None] = lambda s: None,
                 budget_ok: Callable[[], bool] = lambda: True,
                 verifier: Optional[verify_mod.Verifier] = None):
        self.fetcher = fetcher
        self.identity = identity
        self.methods_allowed = {m.upper() for m in methods_allowed}
        self.idor = idor
        self.log = log
        self.budget_ok = budget_ok
        self.verifier = verifier
        self.idor_tried = 0
        self.bypass_tried = 0
        # set by the engine: other in-scope API origins the bundle names (for
        # auth-bypass) and the run's pool of real ids (for IDOR)
        self.alt_origins: List[str] = []
        self.pool = None
        # is the operator's session an ordinary one? True from --low-priv or
        # from one of their own records (role=user / is_admin=false); False
        # when their own record says admin; None while unknown
        self.low_priv: Optional[bool] = None
        self.low_priv_why = ""
        # admin data handed to the session before its privilege was known
        self.admin_pending: List[Tuple[LiveEndpoint, Exchange, Optional[Exchange], list]] = []

    # -- helpers ---------------------------------------------------------------
    def _control_fps(self, live: LiveEndpoint) -> Set[str]:
        fps: Set[str] = set()
        for fp in (live.baseline.a, live.baseline.b):
            if fp.text:
                fps |= sensitive.analyze(fp.text, self.identity).fingerprints()
        return fps

    def _assess(self, text: str, ctype: str, control: Set[str]) -> sensitive.Assessment:
        a = sensitive.analyze(text, self.identity).minus(control)
        if not any(t in (ctype or "") for t in _DATA_CTYPES):
            a.text_emails = set()   # names on a web page are not a data leak
        self._verify(a, text)
        return a

    def _verify(self, a: sensitive.Assessment, text: str) -> None:
        """Keep a secret only once its provider has accepted it. Everything
        else -- a rejected key, a key the provider did not answer about, a
        private key / connection string / hash no provider can be asked
        about, any secret under --no-verify -- is dropped: its shape says
        what it looks like, not that it works."""
        drop = []
        for i in a.strong_secrets():
            if i.verify == "verified":
                continue
            if self.verifier is None or not self.verifier.enabled \
                    or i.kind not in sensitive.VERIFIABLE_KINDS:
                drop.append(i)
                continue
            res = self.verifier.check(i, text)
            if res.status == "verified":
                i.verify, i.verify_detail, i.verify_repro = res.status, res.detail, res.repro
                continue
            if res.status != "invalid":
                self.log(f"    [i] {i.kind} {i.shown}: {res.detail} -- not verified, "
                         f"not confirmed")
            drop.append(i)
        if drop:
            a.drop_items(drop)

    def _anon_headers(self, live: LiveEndpoint, drop: List[str] = ()) -> Dict[str, str]:
        req = live.request
        drop_l = {d.lower() for d in drop}
        out = {}
        for k, v in live.request_headers.items():
            if k.lower() in drop_l or k.lower() in self.fetcher.session_header_names:
                continue
            # a header the browser captured while logged in came from the
            # operator's session, not from the bundle
            if req is not None and req.observed and self.fetcher.has_session \
                    and _IDENTITY_HEADER_RE.search(k):
                continue
            out[k] = v
        return out

    def _send(self, label: str, method: str, url: str, headers: Dict[str, str],
              body: Optional[bytes], anonymous: bool, alt: bool = False):
        if not self.budget_ok():
            return None, None
        resp = self.fetcher.request(method, url, headers=headers, data=body,
                                    anonymous=anonymous, alt=alt)
        fp = fingerprint(resp)
        if not fp.reachable:
            return None, None
        ex = Exchange(label=label, method=method, url=url, headers=dict(headers), body=body,
                      with_session=not anonymous and not alt and self.fetcher.has_session,
                      status=fp.status, content_type=fp.content_type, body_len=fp.body_len,
                      excerpt=_excerpt(fp.text), alt=alt)
        return fp, ex

    @staticmethod
    def _anon_worthy(a: sensitive.Assessment) -> bool:
        # person *records* only: loose email addresses in a text body say
        # nothing about whose data it is or that it is meant to be private
        foreign = a.foreign_people()
        return bool(a.strong_secrets()) or len(foreign) >= 2 \
            or any(p.rich for p in foreign)

    def _url_selects_own(self, url: str) -> bool:
        parts = urlsplit(url)
        values = [s for s in parts.path.split("/") if s]
        values += [v for _k, v in parse_qsl(parts.query, keep_blank_values=False)]
        return any(v in self.identity.ids for v in values)

    # -- the checks ------------------------------------------------------------
    def assess(self, live: LiveEndpoint) -> List[ImpactFinding]:
        if live.actual.status in (401, 403) and not self.fetcher.has_session:
            # refused to an anonymous caller: does a variant of the same
            # request hand data over anyway?
            refused = Exchange(label="as sent (no session) -- refused", method=live.method,
                               url=live.url, headers=dict(live.request_headers),
                               body=live.request_body, with_session=False,
                               status=live.actual.status, content_type=live.actual.content_type,
                               body_len=live.actual.body_len, excerpt=_excerpt(live.actual.text))
            f = self._check_bypass(live, self._control_fps(live), refused, None)
            return [f] if f is not None else []
        if not (200 <= live.actual.status < 300):
            return []
        control = self._control_fps(live)
        actual = self._assess(live.actual.text, live.actual.content_type, control)
        if sensitive.learn_identity(actual, self.identity):
            self.log(f"    [i] learned your own id(s) from {live.url}: "
                     f"{', '.join(sorted(self.identity.ids))}")
        if self.fetcher.has_session and self.low_priv is None:
            priv = exposure.own_privilege(live.actual.text, self.identity)
            if priv is not None:
                self.low_priv = priv == "low"
                self.low_priv_why = (f"your own record in {live.url} says your account is "
                                     f"{'an ordinary one' if self.low_priv else 'privileged'}")
                self.log(f"    [i] {self.low_priv_why}")
        req = live.request
        resend_ok = live.method not in STATE_CHANGING_METHODS or live.method in self.methods_allowed

        first = Exchange(label="as sent" + (" (with your session)" if self.fetcher.has_session else
                                            " (no session)"),
                         method=live.method, url=live.url, headers=dict(live.request_headers),
                         body=live.request_body, with_session=self.fetcher.has_session,
                         status=live.actual.status, content_type=live.actual.content_type,
                         body_len=live.actual.body_len, excerpt=_excerpt(live.actual.text))

        # 1. what anybody gets, without a session
        if self.fetcher.has_session:
            if not resend_ok:
                anon_fp, anon_ex, anon = None, None, None
            else:
                anon_fp, anon_ex = self._send("without your session", live.method, live.url,
                                              self._anon_headers(live), live.request_body, True)
                anon = (self._assess(anon_fp.text, anon_fp.content_type, control)
                        if anon_fp is not None and 200 <= anon_fp.status < 300 else None)
        else:
            anon_fp, anon_ex, anon = live.actual, first, actual
            first = None

        if anon_fp is not None and 200 <= anon_fp.status < 300:
            f = self._check_served_config(live, anon_fp, [first, anon_ex])
            if f is None and exposure.is_admin_path(live.url):
                f = self._check_admin_anonymous(live, anon_fp, [first, anon_ex], control)
            if f is not None:
                return [f]

        if anon is not None and self._anon_worthy(anon):
            exchanges = [first, anon_ex]
            kind = "unauthenticated-access"
            notes = []
            if req is not None and (req.cred_headers or req.cred_params):
                keyless = self._keyless(live, anon)
                if keyless is not None:
                    kind = "hardcoded-credential"
                    exchanges.append(keyless[0])
                    notes.append(keyless[1])
            if self.fetcher.has_session and actual.fingerprints() & anon.fingerprints():
                notes.append("the same values come back with and without your session -- "
                             "the endpoint does not check who is asking")
            return [_mk(kind, live, anon.summary(), exchanges, _evidence(anon),
                        notes + _secret_notes(anon), raws=_raws(anon) + _raws(actual))]

        if not self.fetcher.has_session:
            return []

        out: List[ImpactFinding] = []
        own_fps = actual.own_contact_fps()
        anon_fps = anon.fingerprints() if anon is not None else set()

        # 2. your own private data, handed to somebody with no session
        if own_fps and anon is not None and own_fps & anon_fps:
            f = self._own_data_anonymous(live, control, first, anon_fp, anon_ex, anon, own_fps)
            if f is not None:
                return [f]

        # 3. what your ordinary session is handed
        if actual.strong_secrets():
            out.append(_mk("secret-exposure", live, actual.summary(), [first], _evidence(actual),
                           _secret_notes(actual), raws=_raws(actual)))
        else:
            f = self._check_excessive(live, control, actual, first)
            if f is not None:
                out.append(f)

        # 3b. admin data handed to an ordinary session
        if exposure.is_admin_path(live.url):
            f = self._check_vertical(live, actual, first, anon_fp, anon_ex, control)
            if f is not None:
                out.append(f)

        # 4. whether another account can read what your session is handed
        f = self._check_cross_account(live, control, own_fps - anon_fps, first)
        if f is not None:
            out.append(f)

        # 5. refused without a session -- but is a variant of the request?
        if anon_fp is not None and anon_fp.status in (401, 403):
            sens = own_fps | {i.fingerprint for i in actual.strong_secrets()}
            for p in actual.foreign_people():
                sens |= p.contact_fps
            if sens:
                f = self._check_bypass(live, control, anon_ex, sens)
                if f is not None:
                    out.append(f)
        return out

    # -- served config / admin data ---------------------------------------------
    @staticmethod
    def _config_control(live: LiveEndpoint) -> Set[str]:
        fps: Set[str] = set()
        for fp in (live.baseline.a, live.baseline.b):
            if fp.text:
                fps |= {s.fingerprint for s in exposure.config_secrets(fp.text)}
        return fps

    def _check_served_config(self, live, anon_fp, exchanges) -> Optional[ImpactFinding]:
        """A dotenv / actuator env / phpinfo artefact served with no session,
        holding real unmasked secrets. The served artefact is the proof --
        unlike a secret-shaped string in a bundle, it is the application's
        own configuration read back out."""
        found = [s for s in exposure.config_secrets(anon_fp.text)
                 if s.fingerprint not in self._config_control(live)]
        if not found:
            return None
        art = found[0].artefact
        evidence = [(f"{s.artefact}: {s.name}", "unmasked secret setting", s.shown) for s in found[:25]]
        notes = [f"the response is a {art} artefact read out by the server to a caller with no "
                 f"session; {len(found)} secret-named setting(s) carry real, unmasked values",
                 "rotate every listed value; do not use them beyond what the program allows"]
        if self.verifier is not None and self.verifier.enabled:
            for i in sensitive.text_secrets(anon_fp.text):
                if i.kind in sensitive.VERIFIABLE_KINDS:
                    res = self.verifier.check(i, anon_fp.text)
                    if res.status == "verified":
                        notes.append(f"{i.kind} ({i.shown}) is verified live by its provider: "
                                     f"{res.detail}")
        return _mk("config-exposure", live,
                   f"{art} served to anybody with {len(found)} unmasked secret(s): "
                   f"{', '.join(s.name for s in found[:6])}", exchanges, evidence, notes,
                   raws=[s.raw for s in found])

    def _admin_data(self, text: str, control_texts: List[str], control: Set[str],
                    people: bool = True):
        """(summary, evidence, raws) for privileged data in an admin response,
        minus whatever the negative control shows, or None."""
        ctrl_accts = set()
        for t in control_texts:
            ctrl_accts |= {a for a, _ in exposure.admin_records(t)}
        recs = [(a, p) for a, p in exposure.admin_records(text) if a not in ctrl_accts]
        a = sensitive.analyze(text, self.identity).minus(control)
        secrets_ = [i for i in a.strong_secrets()
                    if i.kind in ("password", "password_hash", "secret_value")]
        known = {i.raw for i in secrets_}
        for s in exposure.json_secrets(text):
            # a key a provider can be asked about counts only once it has
            # answered yes (secret-exposure / unauthenticated-access) -- a
            # revoked token in a debug response is not evidence
            if any(i.kind in sensitive.VERIFIABLE_KINDS for i in sensitive.text_secrets(s.raw)):
                continue
            if s.raw not in known and s.fingerprint not in control:
                known.add(s.raw)
                secrets_.append(sensitive.Item("secret", "secret_value", s.shown, s.name,
                                               s.fingerprint, strong=True, raw=s.raw))
        foreign = a.foreign_people()
        # every secret in the body is masked in the excerpts, whichever
        # signal ends up confirming
        raws = [i.raw for i in secrets_]
        if len(recs) >= 3:
            ev = [(f"account {sensitive.redact(acct)}", "privilege fields", priv)
                  for acct, priv in recs[:25]]
            ev += [(i.where, i.kind, i.shown) for i in secrets_[:10]]
            return f"{len(recs)} account record(s) with privilege fields", ev, raws
        if secrets_:
            ev = [(i.where, i.kind, i.shown) for i in secrets_[:25]]
            return f"{len(secrets_)} secret(s) under password/secret keys", ev, raws
        if people and len(foreign) >= 3:
            return f"{len(foreign)} other people's records", _evidence(a), raws
        return None

    def _check_admin_anonymous(self, live, anon_fp, exchanges, control) -> Optional[ImpactFinding]:
        texts = [fp.text for fp in (live.baseline.a, live.baseline.b) if fp.text]
        # person records to anybody are unauthenticated-access, checked next
        got = self._admin_data(anon_fp.text, texts, control, people=False)
        if got is None:
            return None
        summary, ev, raws = got
        return _mk("admin-exposure", live,
                   f"the admin endpoint answers a caller with no session with {summary}",
                   exchanges, ev, ["sent with no cookie and no operator header: anybody who "
                                   "requests this URL gets the admin data"], raws=raws)

    def _check_vertical(self, live, actual, first, anon_fp, anon_ex, control):
        """Admin data handed to your session -- an escalation only when your
        session is proven ordinary and an anonymous caller does not get it
        (otherwise it is admin-exposure, checked above)."""
        if anon_fp is not None and 200 <= anon_fp.status < 300 and \
                anon_fp.body_hash == live.actual.body_hash:
            return None
        texts = [fp.text for fp in (live.baseline.a, live.baseline.b) if fp.text]
        got = self._admin_data(live.actual.text, texts, control)
        if got is None:
            return None
        if self.low_priv is None:
            self.admin_pending.append((live, first, anon_ex, list(got)))
            return None
        return self._vertical_finding(live, first, anon_ex, got)

    def _vertical_finding(self, live, first, anon_ex, got) -> Optional[ImpactFinding]:
        if not self.low_priv:
            self.log(f"    [i] {live.url} hands your session admin data, but your account is "
                     f"privileged -- not confirmed")
            return None
        summary, ev, raws = got
        notes = [f"your session is an ordinary account: {self.low_priv_why}"]
        if anon_ex is not None:
            notes.append(f"without a session the same URL answers {anon_ex.status}: the endpoint "
                         f"authenticates, but does not check the role")
        return _mk("vertical-privesc", live,
                   f"an ordinary account's session gets {summary} from an admin endpoint",
                   [first, anon_ex], ev, notes, raws=raws)

    def flush_admin_pending(self) -> List[ImpactFinding]:
        """Called once the run is over: admin responses seen before your
        account's privilege was known get their verdict now."""
        out = []
        for live, first, anon_ex, got in self.admin_pending:
            if self.low_priv is None:
                self.log(f"    [i] {live.url} hands your session admin data; whether your account "
                         f"is ordinary is unknown (pass --low-priv, or --me so your own record "
                         f"can say) -- not confirmed")
                continue
            f = self._vertical_finding(live, first, anon_ex, tuple(got))
            if f is not None:
                out.append(f)
        self.admin_pending = []
        return out

    # -- auth bypass -------------------------------------------------------------
    def _check_bypass(self, live, control, refused_ex, required: Optional[Set[str]]):
        """The endpoint refuses a caller with no session. Each variant of the
        same GET -- a path spelling the router treats alike, a sibling API
        version, the same path on another in-scope API origin the bundle
        names -- is sent with no session too. Confirmed only when a variant
        returns the data: with your session given, the very values your
        session was handed; without one, other people's records or a verified
        secret."""
        if live.method != "GET" or self.bypass_tried >= MAX_BYPASS_ENDPOINTS:
            return None
        self.bypass_tried += 1
        headers = self._anon_headers(live)
        for label, url in bypass_variants(live.url, self.alt_origins):
            fp, ex = self._send(f"no session, {label}", "GET", url, headers, None, True)
            if fp is None or not 200 <= fp.status < 300:
                continue
            a = self._assess(fp.text, fp.content_type, control)
            if required is None:
                if not self._anon_worthy(a):
                    continue
                people = None
            else:
                got = a.fingerprints() & required
                if not got:
                    continue
                people = [p for p in a.people if p.contact_fps & got]
            return _mk("auth-bypass", live,
                       f"{live.url} refuses a caller with no session ({refused_ex.status}), but "
                       f"{url} ({label}) returns {a.summary()} to anybody",
                       [refused_ex, ex], _evidence(a, people=people),
                       [f"variant: {label}; nothing but the URL changed between the refused "
                        f"request and the one that returned the data"] + _secret_notes(a),
                       raws=_raws(a))
        return None

    def _keyless(self, live: LiveEndpoint, with_key: sensitive.Assessment):
        req = live.request
        headers = self._anon_headers(live, drop=req.cred_headers)
        url = _strip_params(live.url, req.cred_params) if req.cred_params else live.url
        fp, ex = self._send("without the hardcoded credential", live.method, url, headers,
                            live.request_body, True)
        if fp is None:
            return None
        if 200 <= fp.status < 300:
            without = sensitive.analyze(fp.text, self.identity)
            if with_key.fingerprints() & without.fingerprints():
                return None   # the data is there either way: the key unlocks nothing
        names = ", ".join(req.cred_headers + [f"?{p}" for p in req.cred_params])
        return ex, (f"without {names} the endpoint answers {fp.status} and none of the data "
                    f"-- the credential hardcoded in {req.source} is what grants access")

    def _own_data_anonymous(self, live, control, first, anon_fp, anon_ex, anon, own_fps):
        """The anonymous re-send returned the operator's own private values.
        Either a shared cache stored the logged-in response (proven with a
        cache-buster that makes the data disappear), or the endpoint simply
        does not authenticate -- anyone requesting this URL gets the account."""
        leaked = own_fps & anon.fingerprints()
        people = [p for p in anon.people if p.contact_fps & leaked]
        evidence = _evidence(anon, people=people)
        hit = cache_hit(anon_fp.headers)
        if hit and live.method == "GET":
            busted = add_param(live.url, "apihunt_cb", _secrets.token_hex(4))
            b_fp, b_ex = self._send("without your session, with a cache-buster", "GET", busted,
                                    self._anon_headers(live), None, True)
            if b_fp is not None:
                b_has = 200 <= b_fp.status < 300 and \
                    self._assess(b_fp.text, b_fp.content_type, control).fingerprints() & own_fps
                if not b_has:
                    return _mk("cached-private-data", live,
                               f"without any session the cached response returns your own "
                               f"account's private data ({len(leaked)} value(s))",
                               [first, anon_ex, b_ex], evidence,
                               [f"the anonymous response came from a cache ({hit}); the same "
                                f"request with a cache-buster returns none of it, so the shared "
                                f"cache stored your logged-in response and serves it to anybody"])
        return _mk("unauthenticated-access", live,
                   f"without any session the endpoint returns your own account's private data "
                   f"({len(leaked)} value(s))", [first, anon_ex], evidence,
                   ["the values are your own account's (matched against --me / your learned "
                    "ids): anyone who requests this URL gets them -- the endpoint does not check "
                    "who is asking"])

    def _check_excessive(self, live, control, actual, first) -> Optional[ImpactFinding]:
        """Other people's records handed to your session prove nothing on
        their own -- your account may be a support agent whose job is to see
        them. Confirmed only when a second, ordinary account gets the same
        records too: then any account does, and that is the exposure."""
        foreign = actual.foreign_people()
        needed = 2 if self.identity.known() else 3
        if len(foreign) < needed:
            return None
        if not (self.fetcher.has_alt and live.method == "GET"):
            self.log(f"    [i] {live.url} hands your session {len(foreign)} other people's "
                     f"record(s); without a second account (--cookie2) apihunt cannot tell a "
                     f"role that may see them from an exposure -- not confirmed")
            return None
        fp, ex = self._send("as the second account", "GET", live.url, self._anon_headers(live),
                            None, False, alt=True)
        if fp is None or not 200 <= fp.status < 300:
            return None
        b = self._assess(fp.text, fp.content_type, control)
        a_fps = {frozenset(p.contact_fps) for p in foreign if p.contact_fps}
        shared = [p for p in b.people if p.contact_fps and frozenset(p.contact_fps) in a_fps]
        # one of the shared records may be the second account's own
        if len(shared) < needed + 1:
            return None
        notes = ["the second account (--cookie2/--header2) gets the same records: any ordinary "
                 "account does, not only yours",
                 "make sure the second account has no elevated role before submitting"]
        if not self.identity.known():
            notes.append("your identity was not given (--me), so three or more records were "
                         "required -- at most one of them can be yours")
        return _mk("excessive-data-exposure", live,
                   f"{len(shared)} other people's record(s) returned to two unrelated ordinary "
                   f"accounts", [first, ex], _evidence(b, people=shared), notes)

    # -- a second account --------------------------------------------------------
    def _check_cross_account(self, live, control, private: Set[str], first) -> Optional[ImpactFinding]:
        if not (self.fetcher.has_alt and live.method == "GET" and private):
            return None
        fp, ex = self._send("as the second account", "GET", live.url, self._anon_headers(live),
                            None, False, alt=True)
        if fp is None or not 200 <= fp.status < 300:
            return None
        b = self._assess(fp.text, fp.content_type, control)
        leaked = b.fingerprints() & private
        if not leaked:
            return None
        # a team list the second account may legitimately see is not an
        # IDOR: the URL must select the first account's object, or the
        # answer must be that one record alone
        if not (self._url_selects_own(live.url) or len(b.people) == 1):
            self.log(f"    [i] the second account sees your contact data on {live.url}, but the "
                     f"URL does not select your object and the response holds several records "
                     f"(could be a shared organisation) -- not confirmed")
            return None
        people = [p for p in b.people if p.contact_fps & leaked]
        return _mk("cross-account-idor", live,
                   f"a second, unrelated account gets your private contact data "
                   f"({len(leaked)} value(s)) from this URL",
                   [first, ex], _evidence(b, people=people),
                   ["the first exchange is your own session, the second is the --cookie2/--header2 "
                    "account's: it should have been refused or handed its own data",
                    "make sure the two accounts share no organisation or team before submitting"])

    # -- IDOR --------------------------------------------------------------------
    def idor_positions(self, url: str) -> List[Tuple[str, int, str]]:
        """(where, index, current value) for every id-shaped slot: numeric or
        UUID path segments and id-named, numeric or UUID query parameters."""
        parts = urlsplit(url)
        out = []
        segs = parts.path.split("/")
        for i, seg in enumerate(segs):
            if _NUMERIC_RE.match(seg) or _UUID_RE.match(seg):
                out.append(("path", i, seg))
        for i, (k, v) in enumerate(parse_qsl(parts.query, keep_blank_values=True)):
            if _NUMERIC_RE.match(v) or _UUID_RE.match(v) or (_ID_PARAM_RE.match(k) and v):
                out.append(("query", i, v))
        return out

    @staticmethod
    def _slot_resource(url: str, where: str, index: int) -> str:
        parts = urlsplit(url)
        if where == "path":
            segs = parts.path.split("/")
            return segs[index - 1] if index >= 1 else ""
        q = parse_qsl(parts.query, keep_blank_values=True)
        name = q[index][0] if index < len(q) else ""
        return re.sub(r"(?i)_?id$", "", name) or (parts.path.rstrip("/").rsplit("/", 1)[-1])

    def _idor_candidates(self, url, where, index, own) -> List[Tuple[str, str]]:
        """(value, why) to try in place of your own id: the two numeric
        neighbours, then real ids of the same resource seen in other live
        responses (works for UUIDs, where no neighbour exists)."""
        out: List[Tuple[str, str]] = []
        if _NUMERIC_RE.match(own):
            for n in (int(own) + 1, int(own) - 1):
                if n >= 0:
                    out.append((str(n), f"neighbouring id {n}"))
        if self.pool is not None:
            resource = self._slot_resource(url, where, index)
            for value, src in self.pool.ids_for(resource, avoid=tuple(self.identity.ids), limit=2):
                if value != own and all(value != v for v, _ in out):
                    out.append((value, f"id {value} seen in the response of {src}"))
        return out[:4]

    @staticmethod
    def _with_value(url: str, where: str, index: int, value: str) -> str:
        parts = urlsplit(url)
        if where == "path":
            segs = parts.path.split("/")
            segs[index] = value
            return urlunsplit((parts.scheme, parts.netloc, "/".join(segs), parts.query, ""))
        q = parse_qsl(parts.query, keep_blank_values=True)
        q[index] = (q[index][0], value)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), ""))

    def check_idor(self, live: LiveEndpoint) -> Optional[ImpactFinding]:
        if not (self.idor and self.fetcher.has_session and self.identity.known()):
            return None
        if live.method != "GET" or self.idor_tried >= MAX_IDOR_ENDPOINTS:
            return None
        own_ids = sorted(i for i in self.identity.ids
                         if _NUMERIC_RE.match(i) or _UUID_RE.match(i))[:2]
        positions = self.idor_positions(live.url)
        if not own_ids or not positions:
            return None
        self.idor_tried += 1
        control = self._control_fps(live)
        headers = dict(live.request_headers)
        for where, index, _value in positions[:3]:
            for own in own_ids:
                own_url = self._with_value(live.url, where, index, own)
                own_fp, own_ex = self._send("your own id", "GET", own_url, headers, None, False)
                if own_fp is None or not 200 <= own_fp.status < 300:
                    continue
                own_a = self._assess(own_fp.text, own_fp.content_type, control)
                if not own_a.own_seen:
                    continue   # this slot does not select *your* object -- nothing to compare
                for neighbour, why in self._idor_candidates(live.url, where, index, own):
                    n_url = self._with_value(live.url, where, index, neighbour)
                    n_fp, n_ex = self._send(why, "GET", n_url, headers, None, False)
                    if n_fp is None or not 200 <= n_fp.status < 300:
                        continue
                    if n_fp.body_hash == own_fp.body_hash:
                        continue
                    n_a = self._assess(n_fp.text, n_fp.content_type, control)
                    if n_a.own_seen or not n_a.foreign_people():
                        continue
                    f = _mk("idor", live,
                            f"with your session, id {own} returns your own record and id "
                            f"{neighbour} returns {n_a.summary()}",
                            [own_ex, n_ex], _evidence(n_a),
                            [f"id slot: {where} position {index}; the other id is the {why}; "
                             f"only ids already seen or adjacent to yours were requested"],
                            raws=_raws(n_a))
                    # the ids here were chosen by the check itself, not a placeholder
                    f.notes = [n for n in f.notes if "placeholder" not in n]
                    return f
        return None


def standalone(kind: str, summary: str, url: str, exchanges: List[Exchange],
               evidence: List[Tuple[str, str, str]], notes: List[str], source: str = "",
               line: int = 0, snippet: str = "", pattern: str = "",
               method: str = "GET") -> ImpactFinding:
    """A finding that did not come out of a live endpoint check (a probe, a
    cloud resource, a browser run)."""
    return ImpactFinding(kind=kind, title=KIND_TITLES[kind], summary=summary, method=method,
                         url=url, source=source or url, line=line, snippet=snippet,
                         pattern=pattern or kind, exchanges=[e for e in exchanges if e],
                         evidence=evidence, notes=list(notes))


def binary_finding(hit: "exposure.BinaryHit") -> ImpactFinding:
    exchanges = [Exchange(label=what, method="GET", url=u, headers={}, body=None,
                          with_session=False, status=st, content_type="", body_len=0,
                          excerpt=what) for u, st, what in hit.proofs]
    if hit.kind == "heapdump-exposure":
        summary = "a full JVM heap dump is downloadable by anybody"
        notes = ["only the first 64 bytes were read (Range request): the HPROF magic proves the "
                 "file is a heap dump; a heap dump holds the process memory -- session tokens, "
                 "credentials, request bodies -- and is analysed offline (Eclipse MAT, "
                 "`strings | grep -i password`)",
                 "download it only if the program allows; the magic bytes are enough to report"]
    else:
        summary = "the .git directory is served: the application's source can be rebuilt"
        notes = ["HEAD, config and the index were each read (index: first 12 bytes only); the "
                 "index lists every tracked file and its object id, and each object is "
                 "fetchable from /.git/objects/ -- tools like git-dumper rebuild the tree",
                 "look for credentials in the history before reporting severity"]
    return standalone(hit.kind, summary, hit.url, exchanges,
                      [(u, "first bytes", what) for u, _st, what in hit.proofs], notes,
                      source="apihunt probe", pattern="artefact-probe")


# -- secrets in the JavaScript itself ---------------------------------------------

@dataclass
class JsText:
    label: str            # the file URL, "<inline in PAGE>" or "MAP :: source"
    text: str
    url: str              # where the evidence request goes (the file or the page)


def bundle_secret_findings(sources: List[JsText], verifier: Optional[verify_mod.Verifier],
                           fetcher: Fetcher, log: Callable[[str], None] = lambda s: None,
                           budget_ok: Callable[[], bool] = lambda: True) -> List[ImpactFinding]:
    """Provider-verified secrets in every JavaScript source the run saw.
    Unverified ones are not reported: a bundle is full of library PEM
    constants, test fixtures and dead keys, and only the provider can say
    which one still opens an account."""
    if verifier is None or not verifier.enabled:
        return []
    out: List[ImpactFinding] = []
    seen: Set[str] = set()
    for src in sources:
        items = sensitive.text_secrets(src.text)
        # every secret in the file is masked in any excerpt, not only the
        # one being reported -- a neighbour may be live too
        all_raws = sorted({i.raw for i in items}, key=len, reverse=True)
        for item in items:
            if item.kind not in sensitive.VERIFIABLE_KINDS or item.fingerprint in seen:
                continue
            seen.add(item.fingerprint)
            res = verifier.check(item, src.text)
            if res.status != "verified":
                continue
            off = max(0, item.offset)
            start, end = max(0, off - 100), off + len(item.raw) + 100
            for other in items:   # never cut a neighbouring secret in half
                o_end = other.offset + len(other.raw)
                if other.offset < start < o_end:
                    start = other.offset
                if other.offset < end < o_end:
                    end = o_end
            window = src.text[start:end]
            snippet = _redact_raws(window, all_raws).replace("\r", " ").replace("\n", " ").strip()
            line = src.text.count("\n", 0, off) + 1
            exchanges = []
            if src.url.startswith(("http://", "https://")) and budget_ok():
                resp = fetcher.request("GET", src.url, anonymous=True)
                fp = fingerprint(resp)
                if fp.reachable:
                    exchanges.append(Exchange(
                        label="the public file that ships the key (no session)", method="GET",
                        url=src.url, headers={}, body=None, with_session=False, status=fp.status,
                        content_type=fp.content_type, body_len=fp.body_len,
                        excerpt=snippet, alt=False))
            log(f"    [CONFIRMED] bundle-secret: {item.kind} in {src.label} -- {res.detail}")
            out.append(ImpactFinding(
                kind="bundle-secret", title=KIND_TITLES["bundle-secret"],
                summary=f"{item.kind} ({item.shown}) verified live: {res.detail}",
                method="GET", url=src.url or src.label, source=src.label, line=line,
                snippet=snippet, pattern="js-secret", exchanges=exchanges,
                evidence=[(f"{src.label} line {line}", f"{item.kind} -- verified live: "
                           f"{res.detail}", item.shown)],
                notes=["the key is in a file every visitor downloads -- anyone can use it",
                       f"reproduce the provider check: {res.repro}"]))
    return out
