"""Orchestration: crawl a target, mine every JS source it loads (following
lazy-loaded chunks and reading source maps), resolve and dedup the
candidates, test the ones the safety gate allows, and -- for every live
endpoint -- decide whether it actually demonstrates impact. A CONFIRMED
finding here is an impact finding, never a bare live endpoint."""

from __future__ import annotations

import dataclasses
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set
from urllib.parse import urlsplit

from . import __version__, extractor, scope as scope_mod, tester
from . import discover as discover_mod
from . import bundles as bundles_mod
from . import sensitive as sensitive_mod
from . import impact as impact_mod
from . import surface as surface_mod
from . import verify as verify_mod
from . import cloud as cloud_mod
from . import exposure as exposure_mod
from .crawler import CrawlResult, Fetcher, crawl, JsSource

Logger = Callable[[str], None]


@dataclass
class Options:
    include_subdomains: bool = True
    max_pages: int = 40
    max_depth: int = 3
    max_js: int = 60
    rps: float = 5.0
    timeout: float = 12.0
    retries: int = 1
    methods: Set[str] = field(default_factory=lambda: set(tester.DEFAULT_SAFE_METHODS))
    max_requests: int = 2000
    user_agent: str = f"apihunt/{__version__}"
    headers: Dict[str, str] = field(default_factory=dict)
    cookie: str = ""
    proxy: Optional[str] = None
    verify_tls: bool = True
    dry_run: bool = False
    # new surface + impact controls
    sourcemaps: bool = True
    string_endpoints: bool = True
    browser: bool = False
    me: List[str] = field(default_factory=list)      # operator identity markers (--me)
    idor: bool = False
    # a second, unrelated account for cross-account IDOR (--cookie2 / --header2)
    cookie2: str = ""
    headers2: Dict[str, str] = field(default_factory=dict)
    # ask providers whether a secret is live (--no-verify turns it off)
    verify_secrets: bool = True
    verify_endpoints: Dict[str, str] = field(default_factory=dict)   # tests point these at a lab
    wellknown: bool = True           # OpenAPI/Swagger/actuator probes (--no-wellknown)
    collections: bool = True         # /api/users/42 -> /api/users (--no-collections)
    cloud: bool = True               # read cloud stores the JS names (--no-cloud)
    cloud_redirect: Dict[str, str] = field(default_factory=dict)   # tests point these at a lab
    low_priv: bool = False           # --low-priv: the --cookie account is an ordinary one


@dataclass
class TargetResult:
    target: str
    start_url: str
    ok: bool
    error: str
    pages_crawled: int = 0
    js_files: int = 0
    candidates_found: int = 0       # raw extractions across every JS source
    requests_planned: int = 0        # after resolving against scope + dedup
    requests_sent: int = 0
    skipped_unsafe_method: int = 0
    skipped_off_scope: int = 0
    stopped_reason: Optional[str] = None
    chunks_fetched: int = 0
    maps_read: int = 0
    live_endpoints: int = 0          # passed the control gate (inventory)
    findings: List[impact_mod.ImpactFinding] = field(default_factory=list)
    provider_checks: int = 0         # secret-verification calls made to providers
    derived_requests: int = 0        # sent from API descriptions / collections / probes
    ids_substituted: int = 0         # placeholder ids replaced by real ones
    cloud_resources: int = 0         # cloud stores named in the JS and checked


def probe_scheme(host: str, fetcher: Fetcher) -> Optional[str]:
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        resp = fetcher.get(url)
        if resp is not None:
            return url
    return None


def _target_host_and_start(target: str) -> tuple:
    target = target.strip()
    if "://" in target:
        parsed = urlsplit(target)
        return (parsed.hostname or target), target
    return target, None


def _rank(req: tester.ResolvedRequest) -> int:
    """Test the requests most likely to carry data first, so a request
    budget is spent where findings live. Credentialed and observed
    requests, then id-bearing paths, then everything else."""
    score = 0
    if req.observed:
        score -= 4
    if req.cred_headers or req.cred_params:
        score -= 3
    low = req.url.lower()
    if any(s in low for s in ("/me", "/profile", "/account", "/user", "/customer", "/order")):
        score -= 2
    if any(ch.isdigit() for ch in urlsplit(req.url).path):
        score -= 1
    return score


def _origin(url: str) -> str:
    return "{0.scheme}://{0.netloc}".format(urlsplit(url))


def _fetch_js_list(js_urls: List[str], sc: scope_mod.Scope, fetcher: Fetcher, base_url: str,
                   log: Logger, stop_event=None) -> CrawlResult:
    """--js-list: no crawl. Every listed file is fetched as-is and mined;
    relative endpoints in it resolve against base_url when one was given,
    else against the file's own origin (where a browser page loading it
    from the same host would put them)."""
    result = CrawlResult()
    seen: Set[str] = set()
    for url in js_urls:
        if stop_event is not None and stop_event.is_set():
            result.errors.append("stopped by operator")
            break
        url = url.split("#", 1)[0]
        if url in seen:
            continue
        seen.add(url)
        if not sc.allows(scope_mod.host_of(url)):
            log(f"    [!] off scope, skipped: {url}")
            continue
        resp = fetcher.get(url)
        if resp is None or resp.status_code >= 400:
            status = "unreachable" if resp is None else f"HTTP {resp.status_code}"
            log(f"[!] {status}, JS file skipped: {url}")
            result.errors.append(f"{status}: {url}")
            continue
        try:
            text = resp.text
        except Exception:
            continue
        log(f"    [js {resp.status_code}] {url} ({len(text)} bytes)")
        result.fetched_js_urls.add(url)
        result.js_sources.append(JsSource(text=text, origin_page=base_url or _origin(url) + "/",
                                           label=url, headers=dict(resp.headers), url=url))
    return result


def group_js_urls(js_urls: List[str]) -> Dict[str, List[str]]:
    """One scan per organisation: JS URLs grouped by registrable domain, in
    first-seen order, so cdn.x.com and api.x.com share a scope and a run."""
    groups: Dict[str, List[str]] = {}
    for url in js_urls:
        url = url.strip()
        if "://" not in url:
            continue
        host = scope_mod.host_of(url)
        if not scope_mod.is_hostname(host):
            continue
        groups.setdefault(scope_mod.registrable_domain(host), []).append(url)
    return groups


def run_target(target: str, options: Options, log: Logger = lambda s: None,
                on_finding=None, stop_event=None, js_urls: Optional[List[str]] = None,
                base_url: str = "") -> TargetResult:
    """js_urls given (--js-list): those files are the whole surface -- no
    scheme probe, no crawl -- and every check after extraction is the same."""
    if js_urls:
        hosts = [scope_mod.host_of(u) for u in js_urls]
        if base_url:
            hosts.append(scope_mod.host_of(base_url))
        host, start_url = hosts[0], (base_url or _origin(js_urls[0]) + "/")
    else:
        host, start_url = _target_host_and_start(target)
        hosts = [host]
    if not scope_mod.is_hostname(host):
        return TargetResult(target=target, start_url="", ok=False,
                             error=f"'{target}' is not a usable host")

    sc = scope_mod.Scope.for_targets(hosts, include_subdomains=options.include_subdomains)
    fetcher = Fetcher(timeout=options.timeout, retries=options.retries, rps=options.rps,
                       user_agent=options.user_agent, headers=options.headers,
                       cookie=options.cookie, proxy=options.proxy,
                       verify_tls=options.verify_tls, cookie2=options.cookie2,
                       headers2=options.headers2)
    verifier = verify_mod.Verifier(enabled=options.verify_secrets,
                                   endpoints=options.verify_endpoints, proxy=options.proxy,
                                   verify_tls=options.verify_tls, timeout=options.timeout,
                                   user_agent=options.user_agent, log=log)

    if start_url is None:
        start_url = probe_scheme(host, fetcher)
    if start_url is None:
        return TargetResult(target=target, start_url="", ok=False,
                             error="host did not answer on https or http",
                             requests_sent=fetcher.count)

    log(f"[*] scope: {sc}")
    if js_urls:
        log(f"[*] analysing {len(js_urls)} listed JS file(s), no crawl; "
            f"relative endpoints resolve against {base_url or 'each file`s own origin'}")
        crawled = _fetch_js_list(js_urls, sc, fetcher, base_url, log, stop_event)
        if not crawled.js_sources:
            return TargetResult(target=target, start_url=start_url, ok=False,
                                 error="none of the listed JS files could be fetched",
                                 requests_sent=fetcher.count)
        log(f"[*] {len(crawled.js_sources)} of {len(js_urls)} JS file(s) fetched")
    else:
        log(f"[*] crawling {start_url}")
        crawled = crawl(start_url, sc, fetcher, max_pages=options.max_pages,
                         max_depth=options.max_depth, max_js=options.max_js,
                         on_page=lambda u, s: log(f"    [page {s}] {u}"),
                         stop_event=stop_event)
        log(f"[*] {len(crawled.pages)} page(s), {len(crawled.js_sources)} JS source(s), "
            f"{len(crawled.form_candidates)} HTML form(s)")

    js_sources: List[JsSource] = list(crawled.js_sources)

    # --browser: open the pages for real and record what the app itself
    # sends, plus every script it actually executed
    browser_candidates = []
    if options.browser:
        from . import browser as browser_mod
        page_urls = list(crawled.pages.keys()) or [start_url]
        cap = browser_mod.capture(
            page_urls, sc, options.user_agent, cookie=options.cookie,
            headers=options.headers, proxy=options.proxy, verify_tls=options.verify_tls,
            timeout=options.timeout, max_pages=min(options.max_pages, 12),
            log=log, stop_event=stop_event)
        if cap.error:
            log(f"[!] browser mode: {cap.error}")
        else:
            log(f"[*] browser: {cap.pages_opened} page(s), {len(cap.candidates)} live request(s), "
                f"{len(cap.scripts)} script(s)")
            browser_candidates = cap.candidates
            seen = {js.url for js in js_sources if js.url}
            for url, text, hdrs, page in cap.scripts:
                if url not in seen:
                    seen.add(url)
                    js_sources.append(JsSource(text=text, origin_page=page, label=url,
                                               headers=hdrs, url=url))

    # follow lazy-loaded chunks + read source maps
    chunks_fetched = maps_read = 0
    if not stop_event or not stop_event.is_set():
        initial = [bundles_mod.FetchedJs(url=js.url, text=js.text, headers=js.headers,
                                         origin_page=js.origin_page)
                   for js in js_sources if js.url]
        already = {js.url for js in js_sources if js.url}
        exp = bundles_mod.expand(initial, sc, fetcher, already, max_js=options.max_js * 4,
                                 sourcemaps=options.sourcemaps, log=log, stop_event=stop_event)
        chunks_fetched = len(exp.chunks)
        maps_read = len(exp.maps_found)
        for ch in exp.chunks:
            js_sources.append(JsSource(text=ch.text, origin_page=ch.origin_page, label=ch.url,
                                       headers=ch.headers, url=ch.url))
        for label, text, page in exp.map_sources:
            js_sources.append(JsSource(text=text, origin_page=page, label=label))

    # run-level knowledge: every NAME = "literal" across all sources + configs
    knowledge = discover_mod.Knowledge()
    for js in js_sources:
        knowledge.learn(js.label, js.text, sc)
    for label, text in crawled.config_texts:
        knowledge.learn(label, text, sc)

    # resolve every call site, now with cross-file knowledge
    resolved: List[tester.ResolvedRequest] = []
    candidates_found = 0
    page_origin = "{0.scheme}://{0.netloc}".format(urlsplit(start_url))

    def take(cands, page_url, label):
        nonlocal candidates_found
        candidates_found += len(cands)
        for c in cands:
            for r in _resolve_expanding_bases(c, page_url, label, knowledge, sc, page_origin):
                resolved.append(r)

    for js in js_sources:
        try:
            cands = extractor.extract(js.text, knowledge=knowledge, label=js.label)
        except Exception as exc:
            log(f"    [!] extraction failed for {js.label}: {exc}")
            continue
        take(cands, js.origin_page, js.label)
        if options.string_endpoints:
            try:
                leads = discover_mod.string_endpoints(js.text, sc)
            except Exception:
                leads = []
            lead_cands = [extractor.Candidate(pattern="string-literal", method="GET",
                                              raw_url=_mark_holes(ld.raw_url), dynamic_url=ld.dynamic,
                                              snippet=ld.snippet, line=ld.line)
                          for ld in leads]
            # resolve holes the same way call sites do
            resolved_leads = []
            for lc in lead_cands:
                segs, params = extractor.hole_slots(lc.raw_url)
                rh, dyn, base = extractor._resolve_holes(lc.raw_url)
                if rh is None:
                    continue
                lc.raw_url, lc.dynamic_url, lc.base_expr = rh, dyn, base
                lc.hole_segments, lc.hole_params = segs, params
                resolved_leads.append(lc)
            take(resolved_leads, js.origin_page, js.label)

    candidates_found += len(crawled.form_candidates)
    for c, page_url in crawled.form_candidates:
        r = tester.resolve(c, page_url, f"<form on {page_url}>")
        if r is not None:
            resolved.append(r)

    candidates_found += len(browser_candidates)
    for c, page_url in browser_candidates:
        r = tester.resolve(c, page_url, c.snippet or "browser")
        if r is not None:
            resolved.append(r)

    resolved = tester.dedup(resolved)
    resolved.sort(key=_rank)
    log(f"[*] {candidates_found} candidate call(s) extracted, "
        f"{len(resolved)} distinct request(s) after scope + dedup")

    findings: List[impact_mod.ImpactFinding] = []
    stopped_reason = None
    skipped_unsafe = 0
    skipped_scope = 0
    live_count = 0
    derived_count = 0
    ids_substituted = 0
    cloud_checked = 0

    def emit(imp):
        findings.append(imp)
        log(f"    [CONFIRMED] {imp.kind}: {imp.method} {imp.url} -- {imp.summary}")
        if on_finding:
            on_finding(imp)

    if not options.dry_run:
        # secrets shipped in the JavaScript itself, verified with the provider
        js_texts = [impact_mod.JsText(label=js.label, text=js.text,
                                      url=_evidence_url(js.label, js.url, js.origin_page))
                    for js in js_sources]
        js_texts += [impact_mod.JsText(label=label, text=text,
                                       url=_evidence_url(label, "", start_url))
                     for label, text in crawled.config_texts]
        bundle_findings = impact_mod.bundle_secret_findings(
            js_texts, verifier, fetcher, log=lambda s: None,
            budget_ok=lambda: not options.max_requests or fetcher.count < options.max_requests)
        for imp in bundle_findings:
            emit(imp)

        # cloud data stores the JavaScript names, read anonymously
        if options.cloud and not (stop_event and stop_event.is_set()):
            resources = cloud_mod.discover(js_texts)
            if resources:
                log(f"[*] {len(resources)} cloud resource(s) named in the JavaScript: "
                    + ", ".join(f"{r.service} {r.ident}" for r in resources[:8]))
            cc = cloud_mod.CloudChecker(
                fetcher, sensitive_mod.Identity.from_markers(options.me), verifier, log=log,
                budget_ok=lambda: not options.max_requests or fetcher.count < options.max_requests,
                redirect=options.cloud_redirect)
            for res in resources[:30]:
                for imp in cc.check(res):
                    emit(imp)
            cloud_checked = cc.checked

    if not options.dry_run and (resolved or options.wellknown):
        t = tester.Tester(fetcher, sc, options.methods, max_requests=options.max_requests, log=log)
        identity = sensitive_mod.Identity.from_markers(options.me)
        checker = impact_mod.ImpactChecker(fetcher, identity, options.methods,
                                           idor=options.idor, log=log,
                                           budget_ok=t._budget_ok, verifier=verifier)
        pool = surface_mod.IdPool()
        checker.pool = pool
        if options.low_priv and (options.cookie or options.headers):
            checker.low_priv = True
            checker.low_priv_why = "you declared it ordinary with --low-priv"
        # other in-scope API origins the bundle names: an auth rule enforced
        # on one origin is often missing on its sibling (api vs api-legacy)
        checker.alt_origins = sorted({"{0.scheme}://{0.netloc}".format(urlsplit(b))
                                      for b in knowledge.api_bases
                                      if sc.allows(scope_mod.host_of(b))} - {page_origin})
        seen_keys = {r.dedup_key for r in resolved}
        collections_left = surface_mod.MAX_COLLECTIONS

        def derived(cands, label):
            """Resolve surface candidates, skipping anything already queued."""
            out = []
            for c, note in cands:
                r = tester.resolve(c, start_url, label)
                if r is None or r.dedup_key in seen_keys:
                    continue
                seen_keys.add(r.dedup_key)
                r.derived = note
                out.append(r)
            return out

        probes = []
        if options.wellknown:
            probes = derived(surface_mod.probe_candidates(page_origin, knowledge.api_bases, sc),
                             "<apihunt well-known probe>")
        queue = deque(probes + [r for r in resolved if not r.has_placeholder])
        deferred = [r for r in resolved if r.has_placeholder]
        flushed = False
        idor_queue = []

        def with_real_id(r):
            nonlocal ids_substituted
            sub = surface_mod.substitute_ids(r.url, r.hole_segments, r.hole_params, pool)
            if sub is None:
                return r
            new = dataclasses.replace(r, url=sub[0], id_note=sub[1],
                                      dedup_key=(r.method, sub[0], r.dedup_key[2]))
            if new.dedup_key in seen_keys:
                return r
            seen_keys.add(new.dedup_key)
            ids_substituted += 1
            return new

        while queue or deferred:
            if not queue:
                # every live response has had its chance to show a real id:
                # placeholder requests go now, with a real id where one exists
                queue.extend(with_real_id(r) for r in deferred)
                deferred = []
                flushed = True
                continue
            r = queue.popleft()
            if stop_event is not None and stop_event.is_set():
                stopped_reason = "stopped by operator"
                log(f"[!] {stopped_reason}")
                break
            if r.derived:
                derived_count += 1
            live = t.test(r)
            if live is not None:
                live_count += 1
                pool.learn(live.url, live.actual.text)
                for imp in checker.assess(live):
                    emit(imp)
                if options.idor and live.method == "GET":
                    idor_queue.append(live)
                new = []
                if surface_mod.is_spec_url(live.url) and 200 <= live.actual.status < 300:
                    ops = derived(surface_mod.parse_spec(live.actual.text, live.url, sc),
                                  f"<API description {live.url}>")
                    if ops:
                        log(f"    [spec] {live.url}: {len(ops)} GET operation(s) to test")
                    new += ops
                if options.collections and collections_left > 0 and live.method == "GET" \
                        and 200 <= live.actual.status < 300:
                    cc = surface_mod.collection_candidate(live.url)
                    if cc is not None:
                        got = derived([cc], f"<collection above {live.url}>")
                        collections_left -= len(got)
                        new += got
                for nr in new:
                    if not nr.has_placeholder:
                        queue.append(nr)
                    elif flushed:
                        queue.append(with_real_id(nr))
                    else:
                        deferred.append(nr)
            if t.stopped_reason:
                stopped_reason = t.stopped_reason
                log(f"[!] {stopped_reason}")
                break
        # IDOR pass after identity has had every chance to be learned
        if options.idor and not (stop_event and stop_event.is_set()):
            for live in idor_queue:
                if not t._budget_ok():
                    break
                imp = checker.check_idor(live)
                if imp is not None:
                    emit(imp)
        for imp in checker.flush_admin_pending():
            emit(imp)
        # heap dumps and .git, read by their first bytes only
        if options.wellknown and not (stop_event and stop_event.is_set()):
            origins = [page_origin] + [o for o in checker.alt_origins if o != page_origin][:2]
            for hit in exposure_mod.binary_artefacts(origins, fetcher, log=lambda s: None,
                                                     budget_ok=t._budget_ok):
                emit(impact_mod.binary_finding(hit))
        skipped_unsafe = t.skipped_unsafe_method
        skipped_scope = t.skipped_off_scope

    return TargetResult(
        target=target, start_url=start_url, ok=True, error="",
        pages_crawled=len(crawled.pages), js_files=len(js_sources),
        candidates_found=candidates_found, requests_planned=len(resolved),
        requests_sent=fetcher.count, skipped_unsafe_method=skipped_unsafe,
        skipped_off_scope=skipped_scope, stopped_reason=stopped_reason,
        chunks_fetched=chunks_fetched, maps_read=maps_read, live_endpoints=live_count,
        findings=findings, provider_checks=verifier.count, derived_requests=derived_count,
        ids_substituted=ids_substituted, cloud_resources=cloud_checked,
    )


_INLINE_PAGE_RE = re.compile(r" in (https?://\S+?)>$")


def _evidence_url(label: str, url: str, fallback: str) -> str:
    """Where a reader fetches the file a secret was found in: the JS file
    itself, the source map an original source came from, or the page an
    inline script / JSON blob sits on."""
    if url:
        return url
    if " :: " in label and label.startswith(("http://", "https://")):
        return label.split(" :: ", 1)[0]
    m = _INLINE_PAGE_RE.search(label)
    if m:
        return m.group(1)
    return fallback


def _mark_holes(raw: str) -> str:
    return raw  # string_endpoints already uses \x00 for holes


def _resolve_expanding_bases(candidate, page_url, label, knowledge, sc, page_origin):
    """One call site -> zero or more ResolvedRequests. A candidate whose URL
    began with an unreadable leading hole (base_expr set) is tried against
    in-scope bases only: whatever that name is bound to (Knowledge), the
    in-scope API origins the bundle names, and the page's own origin."""
    base_expr = getattr(candidate, "base_expr", None)
    if not base_expr:
        r = tester.resolve(candidate, page_url, label)
        return [r] if r is not None else []
    path = candidate.raw_url
    bases: List[str] = []
    if base_expr != "?":
        bases += knowledge.bases_for(base_expr, label, sc)
    bases += knowledge.api_bases
    bases.append(page_origin)
    out = []
    seen = set()
    for base in bases:
        if not base:
            continue
        url = base.rstrip("/") + "/" + path.lstrip("/")
        h = scope_mod.host_of(url if "://" in url else page_origin)
        if not sc.allows(h) or url in seen:
            continue
        seen.add(url)
        c2 = _clone_candidate(candidate, url)
        r = tester.resolve(c2, page_url, label)
        if r is not None:
            out.append(r)
        if len(out) >= 4:
            break
    return out


def _clone_candidate(candidate, raw_url):
    from .extractor import Candidate
    return Candidate(pattern=candidate.pattern, method=candidate.method, raw_url=raw_url,
                     dynamic_url=True, headers=dict(candidate.headers),
                     header_notes=list(candidate.header_notes), body=candidate.body,
                     content_type=candidate.content_type, body_notes=list(candidate.body_notes),
                     snippet=candidate.snippet, offset=candidate.offset, line=candidate.line,
                     hole_segments=list(candidate.hole_segments),
                     hole_params=list(candidate.hole_params))


def run_all(targets: List[str], options: Options, log: Logger = lambda s: None,
            on_finding=None, stop_event=None) -> List[TargetResult]:
    out = []
    for target in targets:
        if stop_event is not None and stop_event.is_set():
            log("[!] stopped by operator before this target started")
            break
        log(f"=== {target} ===")
        try:
            out.append(run_target(target, options, log=log, on_finding=on_finding,
                                   stop_event=stop_event))
        except Exception as exc:
            log(f"[x] {target}: {exc.__class__.__name__}: {exc}")
            out.append(TargetResult(target=target, start_url="", ok=False,
                                     error=f"{exc.__class__.__name__}: {exc}"))
    return out


def run_js_list(js_urls: List[str], options: Options, log: Logger = lambda s: None,
                base_url: str = "", on_finding=None, stop_event=None) -> List[TargetResult]:
    """--js-list: one run per registrable domain over exactly the listed files."""
    out = []
    for root, urls in group_js_urls(js_urls).items():
        if stop_event is not None and stop_event.is_set():
            log("[!] stopped by operator before this target started")
            break
        target = f"{root} ({len(urls)} JS)"
        log(f"=== {target} ===")
        base = base_url if base_url and scope_mod.Scope.for_targets([root]).allows(
            scope_mod.host_of(base_url)) else ""
        if base_url and not base:
            log(f"[!] --base {base_url} is not under {root}; using each file's own origin")
        try:
            out.append(run_target(target, options, log=log, on_finding=on_finding,
                                   stop_event=stop_event, js_urls=urls, base_url=base))
        except Exception as exc:
            log(f"[x] {target}: {exc.__class__.__name__}: {exc}")
            out.append(TargetResult(target=target, start_url="", ok=False,
                                     error=f"{exc.__class__.__name__}: {exc}"))
    return out
