"""
Same-scope crawl + spider: collect page HTML and every script it loads
(external ``<script src>``, resolved and fetched, plus inline ``<script>``
bodies), so extractor.py has JavaScript to mine.

Every fetch and every followed link is checked against scope.Scope first.
A page can link to or load a script from a third party (analytics, a CDN,
a payment widget) and that third party is never crawled, never fetched for
JS, and never a candidate for the tester -- discovering a URL in scope does
not put the host it points at into scope.
"""

from __future__ import annotations

import re
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlsplit

import requests

from . import scope as scope_mod
from .extractor import Candidate
from .forms import extract_forms

try:
    from bs4 import BeautifulSoup
    _HAVE_BS4 = True
except Exception:  # pragma: no cover
    _HAVE_BS4 = False

_SKIP_SCRIPT_TYPES = {
    "application/json", "application/ld+json", "application/graphql",
}
_LINK_ATTRS = ("href", "src")
_HREF_RE = re.compile(r'''\bhref\s*=\s*["']([^"']+)["']''', re.I)
_SRC_RE = re.compile(r'''\bsrc\s*=\s*["']([^"']+)["']''', re.I)
_INLINE_SCRIPT_RE = re.compile(
    r"<script\b(?P<attrs>[^>]*)>(?P<body>.*?)</script>", re.I | re.S)
_ATTR_RE = re.compile(r'''([\w:-]+)\s*(?:=\s*["']?([^"'>\s]*)["']?)?''')

# a header name that can carry who the caller is
_IDENTITY_HEADER_RE = re.compile(
    r"(?i)^(?:cookie|authorization|proxy-authorization|x-[\w-]*(?:auth|token|session|key|user|"
    r"account|customer|jwt|csrf|xsrf)[\w-]*|[\w-]*(?:token|session|api-?key|secret)[\w-]*)$")

STATIC_EXT_SKIP = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff",
    ".woff2", ".ttf", ".eot", ".css", ".pdf", ".mp4", ".mp3", ".zip",
)


@dataclass
class JsSource:
    text: str
    origin_page: str          # the page whose document base resolves relative URLs
    label: str                 # a JS file URL, or "<inline in PAGE>"
    headers: Dict[str, str] = field(default_factory=dict)   # response headers (SourceMap)
    url: str = ""              # the fetched URL, empty for inline / map sources


@dataclass
class CrawlResult:
    pages: Dict[str, Tuple[int, str]] = field(default_factory=dict)  # url -> (status, content_type)
    js_sources: List[JsSource] = field(default_factory=list)
    fetched_js_urls: Set[str] = field(default_factory=set)
    form_candidates: List[Tuple[Candidate, str]] = field(default_factory=list)  # (candidate, page url)
    # inline JSON (``__NEXT_DATA__``, ``application/json`` state blobs): not
    # code, but where SPAs keep their runtime config -- read for Knowledge only
    config_texts: List[Tuple[str, str]] = field(default_factory=list)       # (label, text)
    requests_made: int = 0
    errors: List[str] = field(default_factory=list)


class RateLimiter:
    def __init__(self, rps: float):
        self.min_interval = 0.0 if rps <= 0 else 1.0 / rps
        self._next = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        now = time.monotonic()
        if now < self._next:
            time.sleep(self._next - now)
            now = self._next
        self._next = now + self.min_interval


class Fetcher:
    def __init__(self, session: Optional[requests.Session] = None, timeout: float = 12.0,
                 retries: int = 1, rps: float = 5.0, user_agent: str = "apihunt/1.0",
                 headers: Optional[Dict[str, str]] = None, cookie: str = "",
                 proxy: Optional[str] = None, verify_tls: bool = True,
                 cookie2: str = "", headers2: Optional[Dict[str, str]] = None):
        self.session = session or requests.Session()
        self.timeout = timeout
        self.retries = max(0, retries)
        self.limiter = RateLimiter(rps)
        self.verify_tls = verify_tls
        self.session.headers["User-Agent"] = user_agent
        if headers:
            self.session.headers.update(headers)
        if cookie:
            self.session.headers["Cookie"] = cookie
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}
        self.count = 0
        # What the operator's own session consists of: the Cookie and
        # every header they supplied. An *anonymous* request is the same
        # request without any of it, sent from a session that has never
        # seen a cookie -- what anybody on the internet could send.
        self.session_header_names = {k.lower() for k in (headers or {})}
        if cookie:
            self.session_header_names.add("cookie")
        self.has_session = bool(self.session_header_names)
        self.anon_session = requests.Session()
        self.anon_session.headers["User-Agent"] = user_agent
        if headers:
            # non-credential headers (a UA tag the program requires, say)
            # stay; anything that could carry identity does not
            for k, v in headers.items():
                if not _IDENTITY_HEADER_RE.search(k):
                    self.anon_session.headers[k] = v
        if proxy:
            self.anon_session.proxies = {"http": proxy, "https": proxy}
        # A second, unrelated account (--cookie2 / --header2): the session a
        # cross-account IDOR is proven with. Built like the anonymous one,
        # plus that account's own credentials and nothing of the first's.
        self.alt_session: Optional[requests.Session] = None
        if cookie2 or headers2:
            alt = requests.Session()
            alt.headers.update(self.anon_session.headers)
            if headers2:
                alt.headers.update(headers2)
            if cookie2:
                alt.headers["Cookie"] = cookie2
            if proxy:
                alt.proxies = {"http": proxy, "https": proxy}
            self.alt_session = alt
        self.has_alt = self.alt_session is not None
    def get(self, url: str) -> Optional[requests.Response]:
        return self.request("GET", url)

    # A connection error can happen after the server already processed the
    # request and before the response made it back -- retrying a GET is
    # free, retrying a POST/PUT/PATCH/DELETE risks submitting it twice on a
    # target this tool does not own. Only the idempotent methods get the
    # configured retry count; state-changing ones always get exactly one try.
    _IDEMPOTENT = {"GET", "HEAD", "OPTIONS"}

    def request(self, method: str, url: str, headers: Optional[Dict[str, str]] = None,
                data: Optional[bytes] = None, anonymous: bool = False,
                alt: bool = False) -> Optional[requests.Response]:
        attempts = (self.retries + 1) if method.upper() in self._IDEMPOTENT else 1
        last_exc = None
        session = self.session
        if alt:
            if self.alt_session is None:
                return None
            session = self.alt_session
            session.cookies.clear()
        elif anonymous:
            session = self.anon_session
            session.cookies.clear()
        for attempt in range(attempts):
            self.limiter.wait()
            try:
                self.count += 1
                return session.request(
                    method, url, headers=headers, data=data,
                    timeout=self.timeout, verify=self.verify_tls,
                    allow_redirects=True,
                )
            except requests.RequestException as exc:
                last_exc = exc
                continue
        if last_exc:
            return None
        return None

    def peek(self, url: str, max_bytes: int = 64, headers: Optional[Dict[str, str]] = None):
        """(status, headers, first max_bytes of the body) for one anonymous
        GET, streamed: a heap dump or a bucket object can be gigabytes, and
        its magic bytes or its first megabyte are all a check needs.
        None when the host does not answer."""
        hdrs = dict(headers or {})
        hdrs.setdefault("Range", f"bytes=0-{max_bytes - 1}")
        session = self.anon_session
        session.cookies.clear()
        self.limiter.wait()
        self.count += 1
        try:
            with session.get(url, headers=hdrs, timeout=self.timeout, verify=self.verify_tls,
                             allow_redirects=True, stream=True) as resp:
                chunks, got = [], 0
                for chunk in resp.iter_content(chunk_size=min(65536, max_bytes)):
                    chunks.append(chunk)
                    got += len(chunk)
                    if got >= max_bytes:
                        break
                return resp.status_code, dict(resp.headers), b"".join(chunks)[:max_bytes]
        except requests.RequestException:
            return None


def _looks_static(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return path.endswith(STATIC_EXT_SKIP)


def _extract_links_bs4(html: str, base: str) -> Tuple[List[str], List[str]]:
    soup = BeautifulSoup(html, "html.parser")
    links: List[str] = []
    for tag in soup.find_all(["a", "form"]):
        target = tag.get("href") or tag.get("action")
        if target:
            links.append(urljoin(base, target))
    scripts: List[str] = []
    for tag in soup.find_all("script"):
        src = tag.get("src")
        if src:
            scripts.append(urljoin(base, src))
    # <link rel="modulepreload"> / <link rel="preload" as="script">: Vite
    # and Next.js announce the chunks a page needs this way
    for tag in soup.find_all("link"):
        rel = " ".join(tag.get("rel") or []).lower()
        href = tag.get("href")
        if href and ("modulepreload" in rel or ("preload" in rel and
                                                 (tag.get("as") or "").lower() == "script")):
            scripts.append(urljoin(base, href))
    return links, scripts


def _extract_links_regex(html: str, base: str) -> Tuple[List[str], List[str]]:
    links = [urljoin(base, m) for m in _HREF_RE.findall(html)]
    scripts = []
    for m in re.finditer(r"<script\b([^>]*)>", html, re.I):
        sm = _SRC_RE.search(m.group(1))
        if sm:
            scripts.append(urljoin(base, sm.group(1)))
    return links, scripts


def _extract_inline_json(html: str) -> List[str]:
    out = []
    for m in _INLINE_SCRIPT_RE.finditer(html):
        attrs = {k.lower(): (v or "") for k, v in _ATTR_RE.findall(m.group("attrs") or "")}
        if "src" in attrs:
            continue
        if "json" in attrs.get("type", "").lower():
            body = m.group("body")
            if body and body.strip():
                out.append(body)
    return out


def _extract_inline_scripts(html: str) -> List[str]:
    out = []
    for m in _INLINE_SCRIPT_RE.finditer(html):
        attrs_text = m.group("attrs") or ""
        attrs = {k.lower(): (v or "") for k, v in _ATTR_RE.findall(attrs_text)}
        if "src" in attrs:
            continue
        script_type = attrs.get("type", "").lower()
        if script_type and script_type not in ("text/javascript", "application/javascript",
                                                 "module", ""):
            if script_type in _SKIP_SCRIPT_TYPES:
                continue
            if "json" in script_type or "ld+json" in script_type:
                continue
        body = m.group("body")
        if body and body.strip():
            out.append(body)
    return out


def extract_links_and_scripts(html: str, base: str) -> Tuple[List[str], List[str], List[str]]:
    if _HAVE_BS4:
        links, scripts = _extract_links_bs4(html, base)
    else:
        links, scripts = _extract_links_regex(html, base)
    inline = _extract_inline_scripts(html)
    return links, scripts, inline


def crawl(start_url: str, sc: scope_mod.Scope, fetcher: Fetcher, max_pages: int = 40,
          max_depth: int = 3, max_js: int = 60, extra_js_urls: Optional[List[str]] = None,
          on_page=None, stop_event=None) -> CrawlResult:
    result = CrawlResult()
    visited: Set[str] = set()
    queue: deque = deque([(start_url, 0)])
    js_seen: Set[str] = set()

    while queue and len(visited) < max_pages:
        if stop_event is not None and stop_event.is_set():
            result.errors.append("crawl stopped by operator")
            break
        url, depth = queue.popleft()
        norm = url.split("#", 1)[0]
        if norm in visited:
            continue
        visited.add(norm)
        host = scope_mod.host_of(norm)
        if not sc.allows(host):
            continue
        resp = fetcher.get(norm)
        if resp is None:
            result.errors.append(f"unreachable: {norm}")
            continue
        ctype = resp.headers.get("Content-Type", "")
        result.pages[resp.url] = (resp.status_code, ctype)
        if on_page:
            on_page(resp.url, resp.status_code)
        if "html" not in ctype and not ctype == "":
            continue
        try:
            text = resp.text
        except Exception:
            continue

        links, scripts, inline = extract_links_and_scripts(text, resp.url)
        for i, blob in enumerate(_extract_inline_json(text)):
            result.config_texts.append((f"<inline json {i} in {resp.url}>", blob))

        try:
            for form_candidate in extract_forms(text, resp.url):
                result.form_candidates.append((form_candidate, resp.url))
        except Exception:
            pass  # a malformed page must not take the rest of the crawl down

        for body in inline:
            if len(result.js_sources) >= max_js:
                break
            result.js_sources.append(JsSource(text=body, origin_page=resp.url,
                                               label=f"<inline in {resp.url}>"))

        for js_url in scripts:
            if len(js_seen) >= max_js:
                break
            js_url = js_url.split("#", 1)[0]
            if js_url in js_seen:
                continue
            js_seen.add(js_url)
            js_host = scope_mod.host_of(js_url)
            if not sc.allows(js_host):
                continue
            js_resp = fetcher.get(js_url)
            if js_resp is None or js_resp.status_code >= 400:
                continue
            result.fetched_js_urls.add(js_url)
            try:
                js_text = js_resp.text
            except Exception:
                continue
            result.js_sources.append(JsSource(text=js_text, origin_page=resp.url, label=js_url,
                                              headers=dict(js_resp.headers), url=js_url))

        if depth >= max_depth:
            continue
        for link in links:
            link = link.split("#", 1)[0]
            if link in visited or _looks_static(link):
                continue
            lhost = scope_mod.host_of(link)
            if not sc.allows(lhost):
                continue
            if urlsplit(link).scheme not in ("http", "https"):
                continue
            queue.append((link, depth + 1))

    for extra in (extra_js_urls or []):
        if len(js_seen) >= max_js or extra in js_seen:
            continue
        js_seen.add(extra)
        if not sc.allows(scope_mod.host_of(extra)):
            continue
        js_resp = fetcher.get(extra)
        if js_resp is not None and js_resp.status_code < 400:
            result.fetched_js_urls.add(extra)
            try:
                result.js_sources.append(JsSource(text=js_resp.text, origin_page=start_url,
                                                    label=extra, headers=dict(js_resp.headers),
                                                    url=extra))
            except Exception:
                pass

    result.requests_made = fetcher.count
    return result
