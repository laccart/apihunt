"""
Served configuration, debug artefacts and admin data -- what an attacker
gets from a file or endpoint the application should never hand out.

Each check here is proven by the *structure* of what came back, not by a
guess about what a path might hold:

``config-exposure``
    A served dotenv file, a Spring actuator ``env`` dump or a ``phpinfo()``
    page that carries at least one secret-named setting with a real,
    unmasked value. The artefact itself is the proof: the server read its
    own configuration out to an anonymous caller. (Spring masks every value
    as ``******`` by default; a masked value is never counted.)

``heapdump-exposure``
    ``/actuator/heapdump``-style paths whose first bytes are the HPROF
    magic ``JAVA PROFILE 1.0.``: a full memory image of the running JVM
    (session tokens, credentials, request bodies) downloadable by anybody.
    Only the first 64 bytes are ever read.

``git-exposure``
    ``/.git/HEAD`` is a git ref, ``/.git/config`` is a git config and
    ``/.git/index`` starts with the ``DIRC`` magic: the repository -- the
    application's source -- can be rebuilt object by object.

``admin-exposure``
    An admin/internal path (``/admin``, ``/internal``, ``/manage``, ...)
    answers a caller with *no session* with privileged data: three or more
    account records carrying privilege or account-state fields (role,
    permissions, is_admin, last_login, password hash), or a real secret
    under a password/secret key.

``vertical-privesc``
    The same kind of admin data handed to the operator's *ordinary* session.
    "Ordinary" is proven, never assumed: either the operator says so with
    ``--low-priv``, or one of the operator's own records (matched against
    ``--me``) says role=user / is_admin=false.
"""

from __future__ import annotations

import json
import re
import html as _html
from dataclasses import dataclass
from typing import Callable, List, Optional, Set, Tuple

from . import sensitive

DOTENV_PATHS = ("/.env", "/.env.production", "/.env.prod", "/.env.local", "/.env.backup",
                "/.env.bak", "/api/.env", "/app/.env", "/backend/.env", "/server/.env")
PHPINFO_PATHS = ("/phpinfo.php", "/info.php", "/php_info.php", "/phpinfo", "/_profiler/phpinfo")
HEAPDUMP_PATHS = ("/actuator/heapdump", "/heapdump", "/management/heapdump",
                  "/api/actuator/heapdump", "/manage/heapdump")
GIT_PATHS = ("/.git/HEAD", "/.git/config", "/.git/index")
HPROF_MAGIC = b"JAVA PROFILE 1."

ADMIN_PATH_RE = re.compile(
    r"(?i)/(?:_?admin\w*|administrator|internal|manage(?:ment|r)?|staff|back-?office|superuser|"
    r"sysadmin|ops|debug|console|moderat(?:or|ion)|support-?tools|god-?mode)(?=/|$|[?.;_-])")

_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*?)\s*$")
_SECRET_NAME = re.compile(
    r"(?i)(?:pass(?:word|wd)?|secret|token|api_?key|private_?key|access_?key|credential|"
    r"auth_?key|signing_?key|encryption_?key|master_?key|client_?secret|dsn|database_?url|"
    r"db_?url|mongo_?ur[il]|redis_?url|conn(?:ection)?_?str(?:ing)?|smtp_?pass|"
    r"(?:^|[_.-])key$)")
# public by design: bundlers inline these into every visitor's JavaScript
_PUBLIC_PREFIX = re.compile(r"(?i)^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|GATSBY_|NUXT_PUBLIC_|"
                            r"EXPO_PUBLIC_|VUE_APP_)")
_PUBLIC_NAME = re.compile(r"(?i)publishable|public_?key|site_?key|recaptcha|analytics|"
                          r"_tracking|measurement")
_MASKED_RE = re.compile(r"^[*•x]{3,}$|^\*+\w{0,4}$", re.I)
_PHP_ROW = re.compile(r'<tr><td class="e">\s*([^<]{1,120}?)\s*</td><td class="v">\s*([^<]{0,600}?)\s*</td>',
                      re.I)
_GIT_HEAD = re.compile(r"^(?:ref: refs/[\w./-]+|[0-9a-f]{40})\s*$")

_ACCOUNT_KEYS = {"username", "user_name", "login", "email", "emailaddress", "userid", "user_id",
                 "account", "accountname", "handle"}
_PRIV_KEYS = {"role", "roles", "permissions", "permission", "isadmin", "is_admin", "admin",
              "isstaff", "is_staff", "issuperuser", "is_superuser", "superuser", "groups",
              "lastlogin", "last_login", "lastloginat", "last_login_at", "lastsignin",
              "passwordhash", "password_hash", "hashedpassword", "mfaenabled", "mfa_enabled",
              "twofactorenabled", "two_factor_enabled", "scopes", "privileges", "accesslevel",
              "access_level", "usertype", "user_type"}
_LOW_ROLES = {"user", "customer", "member", "basic", "viewer", "guest", "standard", "buyer",
              "consumer", "client", "reader", "subscriber", "free", "regular", "default"}
_HIGH_ROLES = {"admin", "administrator", "superadmin", "super_admin", "root", "owner", "staff",
               "support", "moderator", "operator", "superuser", "sysadmin", "agent", "manager"}

KIND_TITLES = {
    "config-exposure": "Application secrets exposed in a served configuration file",
    "heapdump-exposure": "Java heap dump downloadable without authentication",
    "git-exposure": "Git repository downloadable: application source code exposure",
    "admin-exposure": "Admin endpoint returns privileged data without authentication",
    "vertical-privesc": "Vertical privilege escalation: an ordinary account reads admin data",
}


@dataclass
class ConfigSecret:
    artefact: str        # dotenv | actuator-env | phpinfo
    name: str
    raw: str
    fingerprint: str

    @property
    def shown(self) -> str:
        return sensitive.redact(self.raw)


def _norm(k) -> str:
    return re.sub(r"[^a-z0-9_]", "", str(k).lower())


def _flat(k: str) -> str:
    return k.replace("_", "")


def _in(key: str, keys: Set[str]) -> bool:
    return key in keys or _flat(key) in {_flat(x) for x in keys}


def real_secret(name: str, value) -> bool:
    """A setting whose name says secret and whose value is a real one: not
    empty, not masked, not a template, not a public-by-design key, and a
    database URL only when it carries a password."""
    if value is None or isinstance(value, (bool, dict, list)):
        return False
    v = str(value).strip().strip("'\"")
    if not _SECRET_NAME.search(name) or _PUBLIC_PREFIX.match(name) or _PUBLIC_NAME.search(name):
        return False
    if len(v) < 6 or _MASKED_RE.match(v) or sensitive.placeholder_secret(v):
        return False
    if v.isdigit() and len(v) < 10:
        return False   # a port, a timeout, a length
    if "://" in v:
        return sensitive._real_connection_string(v)
    if re.search(r"(?i)url|uri|dsn", name) and "://" not in v:
        return False
    return True


def _mk(artefact: str, name: str, value) -> ConfigSecret:
    v = str(value).strip().strip("'\"")
    return ConfigSecret(artefact, name, v, sensitive._fp(v))


def dotenv_secrets(text: str) -> List[ConfigSecret]:
    t = (text or "")[:200_000]
    head = t.lstrip()[:200].lower()
    if not t.strip() or head.startswith(("<", "{", "[")) or "<html" in head:
        return []
    lines = [ln for ln in t.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    pairs = [m for m in (_ENV_LINE.match(ln) for ln in lines) if m]
    # a dotenv file is KEY=VALUE lines, mostly; a page that happens to hold
    # one "a=b" is not one
    if len(pairs) < 3 or len(pairs) < 0.7 * len(lines):
        return []
    return [_mk("dotenv", m.group(1), m.group(2)) for m in pairs
            if real_secret(m.group(1), m.group(2))]


def actuator_secrets(text: str) -> List[ConfigSecret]:
    try:
        data = json.loads((text or "").strip())
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    out: List[ConfigSecret] = []
    sources = data.get("propertySources")
    if isinstance(sources, list) and ("activeProfiles" in data or sources):
        # Spring Boot 2/3: {"propertySources":[{"name":..,"properties":{k:{"value":v}}}]}
        for src in sources:
            props = src.get("properties") if isinstance(src, dict) else None
            if not isinstance(props, dict):
                continue
            for k, v in props.items():
                val = v.get("value") if isinstance(v, dict) else v
                if real_secret(k, val):
                    out.append(_mk("actuator-env", k, val))
    elif "profiles" in data:
        # Spring Boot 1: {"profiles":[], "applicationConfig: [..]": {k: v}}
        for name, props in data.items():
            if isinstance(props, dict):
                for k, v in props.items():
                    if real_secret(k, v):
                        out.append(_mk("actuator-env", k, v))
    return out


def phpinfo_secrets(text: str) -> List[ConfigSecret]:
    t = text or ""
    if "phpinfo()" not in t[:3000] and not ("PHP Version" in t and "PHP License" in t):
        return []
    out = []
    for name, value in _PHP_ROW.findall(t):
        name = _html.unescape(name)
        value = _html.unescape(value)
        bare = re.sub(r"^\$_(?:SERVER|ENV)\[['\"]?|['\"]?\]$", "", name.strip())
        if bare.upper().startswith(("HTTP_", "PHP_AUTH")):
            continue   # the request's own headers, echoed back
        if real_secret(bare, value):
            out.append(_mk("phpinfo", bare, value))
    return out


def config_secrets(text: str) -> List[ConfigSecret]:
    """Secrets in a served configuration artefact, whichever format it is.
    Duplicates (one setting listed by two property sources) are dropped."""
    found = dotenv_secrets(text) or actuator_secrets(text) or phpinfo_secrets(text)
    seen, out = set(), []
    for s in found:
        if s.fingerprint not in seen:
            seen.add(s.fingerprint)
            out.append(s)
    return out


# -- admin data --------------------------------------------------------------------

def _walk(node, visit, budget):
    if budget[0] <= 0:
        return
    budget[0] -= 1
    if isinstance(node, dict):
        visit(node)
        for v in node.values():
            _walk(v, visit, budget)
    elif isinstance(node, list):
        for v in node:
            _walk(v, visit, budget)


def _json(text: str):
    try:
        return json.loads((text or "").strip())
    except (ValueError, RecursionError):
        return None


def admin_records(text: str) -> List[Tuple[str, str]]:
    """(account value, privilege fields) for every object that names an
    account *and* carries privilege / account-state fields -- what a user
    management screen returns, as opposed to a public author list."""
    data = _json(text)
    if data is None:
        return []
    out: List[Tuple[str, str]] = []
    seen: Set[str] = set()

    def visit(obj: dict):
        acct = priv = None
        for k, v in obj.items():
            nk = _norm(k)
            if acct is None and _in(nk, _ACCOUNT_KEYS) and isinstance(v, (str, int)) \
                    and str(v).strip():
                acct = str(v).strip()
            if _in(nk, _PRIV_KEYS) and v not in (None, "", [], {}):
                priv = (priv + ", " if priv else "") + str(k)
        if acct and priv and acct not in seen:
            seen.add(acct)
            out.append((acct, priv))

    _walk(data, visit, [100_000])
    return out


def json_secrets(text: str) -> List[ConfigSecret]:
    """Secret-named keys with real values anywhere in a JSON body
    (``smtp_password``, ``stripeSecret``) -- read only in admin responses,
    where a settings object is what the endpoint is for."""
    data = _json(text)
    if data is None:
        return []
    out: List[ConfigSecret] = []

    def visit(obj: dict):
        for k, v in obj.items():
            if isinstance(v, (str, int)) and real_secret(str(k), v):
                out.append(_mk("json", str(k), v))

    _walk(data, visit, [100_000])
    return out


def own_privilege(text: str, identity: sensitive.Identity) -> Optional[str]:
    """'low' / 'high' when one of the operator's own records (an object
    holding a --me marker) states its role, else None."""
    if not identity.known():
        return None
    data = _json(text)
    if data is None:
        return None
    verdict: List[str] = []

    def visit(obj: dict):
        if not any(identity.matches_value(v) for v in obj.values()):
            return
        for k, v in obj.items():
            nk = _norm(k)
            if _in(nk, {"isadmin", "is_admin", "isstaff", "is_staff", "issuperuser",
                        "is_superuser", "admin", "superuser"}) and isinstance(v, bool):
                verdict.append("high" if v else "low")
            elif _in(nk, {"role", "usertype", "user_type", "accesslevel", "access_level"}) \
                    and isinstance(v, str):
                r = v.strip().lower()
                if r in _HIGH_ROLES:
                    verdict.append("high")
                elif r in _LOW_ROLES:
                    verdict.append("low")
            elif _in(nk, {"roles", "groups"}) and isinstance(v, list):
                names = {str(x).strip().lower() for x in v if isinstance(x, str)}
                if names & _HIGH_ROLES:
                    verdict.append("high")
                elif names and names <= _LOW_ROLES:
                    verdict.append("low")

    _walk(data, visit, [100_000])
    if "high" in verdict:
        return "high"
    return "low" if verdict else None


def is_admin_path(url: str) -> bool:
    from urllib.parse import urlsplit
    return bool(ADMIN_PATH_RE.search(urlsplit(url).path or "/"))


# -- binary artefacts, read by their first bytes only ------------------------------

@dataclass
class BinaryHit:
    kind: str            # heapdump-exposure | git-exposure
    url: str
    proofs: List[Tuple[str, int, str]]   # (url, status, what the first bytes showed)


def _control_same(fetcher, origin: str, body: bytes) -> bool:
    """A catch-all that serves the same bytes for any path is not a file."""
    import secrets as _s
    res = fetcher.peek(f"{origin}/apihunt-{_s.token_hex(4)}.bin", 64)
    return res is not None and res[0] < 400 and res[2][:32] == body[:32]


def binary_artefacts(origins: List[str], fetcher, log: Callable[[str], None] = lambda s: None,
                     budget_ok: Callable[[], bool] = lambda: True) -> List[BinaryHit]:
    out: List[BinaryHit] = []
    for origin in origins:
        origin = origin.rstrip("/")
        for path in HEAPDUMP_PATHS:
            if not budget_ok():
                return out
            res = fetcher.peek(origin + path, 64)
            if res is None or res[0] >= 400 or not res[2].startswith(HPROF_MAGIC):
                continue
            if _control_same(fetcher, origin, res[2]):
                continue
            magic = res[2][:18].decode("latin-1", "replace")
            log(f"    [CONFIRMED] heapdump-exposure: {origin + path}")
            out.append(BinaryHit("heapdump-exposure", origin + path,
                                 [(origin + path, res[0], f"first bytes: {magic!r} (HPROF heap dump)")]))
            break
        if not budget_ok():
            return out
        head = fetcher.peek(origin + "/.git/HEAD", 200)
        if head is None or head[0] >= 400:
            continue
        head_txt = head[2].decode("utf-8", "replace").strip()
        if not _GIT_HEAD.match(head_txt):
            continue
        cfg = fetcher.peek(origin + "/.git/config", 4000)
        if cfg is None or cfg[0] >= 400:
            continue
        cfg_txt = cfg[2].decode("utf-8", "replace")
        if "[core]" not in cfg_txt or "repositoryformatversion" not in cfg_txt:
            continue
        idx = fetcher.peek(origin + "/.git/index", 12)
        if idx is None or idx[0] >= 400 or not idx[2].startswith(b"DIRC"):
            continue
        remote = re.search(r"url\s*=\s*(\S+)", cfg_txt)
        log(f"    [CONFIRMED] git-exposure: {origin}/.git/")
        out.append(BinaryHit("git-exposure", origin + "/.git/", [
            (origin + "/.git/HEAD", head[0], f"git ref: {head_txt[:80]}"),
            (origin + "/.git/config", cfg[0], "git config ([core] section"
             + (f", remote {_redact_url(remote.group(1))}" if remote else "") + ")"),
            (origin + "/.git/index", idx[0], "first bytes 'DIRC' (git index: every tracked "
                                             "file's path and object id)"),
        ]))
    return out


def _redact_url(url: str) -> str:
    # a remote URL may embed a token: https://user:TOKEN@github.com/...
    return re.sub(r"//([^/@:]+):([^/@]+)@", lambda m: f"//{m.group(1)}:{sensitive.redact(m.group(2))}@",
                  url)
