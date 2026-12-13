"""
--browser: open the target's pages in a real headless Chromium and record
what the application itself sends.

Static extraction reads what the code *could* call; this records what it
*does* call, with the exact headers, query strings and bodies the app
builds at runtime -- including the ones no amount of source reading can
reconstruct (a signed header, a token fetched from another endpoint, a
GraphQL body assembled from fragments). It also hands every script the
page executed to the static pipeline, which is the most reliable way to
get a SPA's lazily-loaded chunks.

Optional: Playwright is imported only when --browser is passed, so the
tool keeps working without it.

Same scope rule as the crawler: requests to hosts outside scope are
recorded nowhere and their responses are never read. The browser does not
click anything -- it loads, scrolls, and waits -- so it only does what a
visitor opening the page does.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from . import scope as scope_mod
from .extractor import Candidate

_XHR_TYPES = {"xhr", "fetch", "eventsource", "websocket"}
_DROP_HEADERS = {"cookie", "host", "content-length", "connection", "accept-encoding",
                 "user-agent", "origin", "referer", "sec-fetch-site", "sec-fetch-mode",
                 "sec-fetch-dest", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
                 "upgrade-insecure-requests", "accept-language", "priority"}


@dataclass
class BrowserCapture:
    candidates: List[Tuple[Candidate, str]] = field(default_factory=list)  # (candidate, page url)
    scripts: List[Tuple[str, str, Dict[str, str], str]] = field(default_factory=list)  # (url, text, headers, page)
    pages_opened: int = 0
    error: Optional[str] = None


def available() -> Optional[str]:
    """None if Playwright + Chromium can be used, else why not."""
    try:
        import playwright.sync_api  # noqa: F401
    except Exception as exc:
        return (f"playwright is not installed ({exc.__class__.__name__}); "
                f"pip install playwright && python -m playwright install chromium")
    return None


def _cookies_for(cookie_header: str, url: str) -> List[Dict]:
    host = urlsplit(url).hostname or ""
    out = []
    for part in cookie_header.split(";"):
        if "=" not in part:
            continue
        name, _, value = part.strip().partition("=")
        if name:
            out.append({"name": name, "value": value, "domain": host, "path": "/"})
    return out


def capture(pages: List[str], sc: scope_mod.Scope, user_agent: str, cookie: str = "",
            headers: Optional[Dict[str, str]] = None, proxy: Optional[str] = None,
            verify_tls: bool = True, timeout: float = 20.0, max_pages: int = 10,
            log: Callable[[str], None] = lambda s: None, stop_event=None) -> BrowserCapture:
    result = BrowserCapture()
    problem = available()
    if problem:
        result.error = problem
        return result
    from playwright.sync_api import sync_playwright

    seen_req = set()
    seen_scripts = set()
    try:
        with sync_playwright() as pw:
            launch = {"headless": True}
            if proxy:
                launch["proxy"] = {"server": proxy}
            browser = pw.chromium.launch(**launch)
            context = browser.new_context(user_agent=user_agent,
                                          ignore_https_errors=not verify_tls or bool(proxy),
                                          extra_http_headers=dict(headers or {}))
            if cookie and pages:
                context.add_cookies(_cookies_for(cookie, pages[0]))
            current = {"page": ""}

            def on_request(req):
                try:
                    if req.resource_type not in _XHR_TYPES:
                        return
                    url = req.url
                    if not sc.allows(scope_mod.host_of(url)):
                        return
                    method = req.method.upper()
                    body = req.post_data_buffer
                    key = (method, url.split("#", 1)[0], body or b"")
                    if key in seen_req:
                        return
                    seen_req.add(key)
                    hdrs = {k: v for k, v in req.headers.items()
                            if k.lower() not in _DROP_HEADERS and not k.startswith(":")}
                    ctype = next((v for k, v in hdrs.items() if k.lower() == "content-type"), None)
                    result.candidates.append((Candidate(
                        pattern="browser", method=method, raw_url=url, dynamic_url=False,
                        headers=hdrs, body=body, content_type=ctype,
                        snippet=f"observed in the browser on {current['page']}",
                    ), current["page"]))
                except Exception:
                    pass

            def on_response(resp):
                try:
                    if resp.request.resource_type != "script":
                        return
                    url = resp.url
                    if url in seen_scripts or not sc.allows(scope_mod.host_of(url)):
                        return
                    if resp.status >= 400:
                        return
                    seen_scripts.add(url)
                    result.scripts.append((url, resp.text(), dict(resp.headers), current["page"]))
                except Exception:
                    pass

            context.on("request", on_request)
            context.on("response", on_response)
            page = context.new_page()
            for url in pages[:max_pages]:
                if stop_event is not None and stop_event.is_set():
                    break
                if not sc.allows(scope_mod.host_of(url)):
                    continue
                current["page"] = url
                try:
                    page.goto(url, wait_until="networkidle", timeout=timeout * 1000)
                except Exception:
                    pass  # a page that never goes idle still produced its requests
                try:
                    for _ in range(4):
                        page.mouse.wheel(0, 2500)
                        page.wait_for_timeout(400)
                    page.wait_for_load_state("networkidle", timeout=5000)
                except Exception:
                    pass
                result.pages_opened += 1
                log(f"    [browser] {url}: {len(result.candidates)} request(s), "
                    f"{len(result.scripts)} script(s) so far")
            context.close()
            browser.close()
    except Exception as exc:
        result.error = f"{exc.__class__.__name__}: {exc}"
    return result
