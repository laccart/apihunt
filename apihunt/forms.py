"""
Mine plain HTML ``<form>`` elements for API candidates.

This is not a JavaScript concern, and that is exactly why it matters: a
classic ``<form action="/login" method="POST">`` is a real, literal,
first-class endpoint definition that needs no JavaScript at all to work,
and it is extremely common -- login forms, search forms, subscribe forms,
"check stock" forms whose JS only relays ``this.getAttribute("action")``
back into ``fetch()``. A JS-only miner sees none of these; this module
reads the HTML directly, which is both simpler and more reliable than
tracing the dynamic value back through the DOM.

Every field value used is either literal HTML (a hidden CSRF token, a
pre-filled value, a selected option) or the empty string a browser would
submit for an untouched text field -- never a guess.
"""

from __future__ import annotations

from typing import List
from urllib.parse import urlencode, urljoin, urlsplit

from .extractor import Candidate

try:
    from bs4 import BeautifulSoup
    _HAVE_BS4 = True
except Exception:  # pragma: no cover
    _HAVE_BS4 = False

_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
_SKIP_INPUT_TYPES = {"submit", "button", "reset", "image", "file"}


def _field_value(tag) -> str:
    value = tag.get("value")
    return value if value is not None else ""


def _form_fields(form) -> List[tuple]:
    fields: List[tuple] = []
    for inp in form.find_all("input"):
        name = inp.get("name")
        if not name:
            continue
        itype = (inp.get("type") or "text").strip().lower()
        if itype in _SKIP_INPUT_TYPES:
            continue
        if itype in ("checkbox", "radio"):
            if inp.get("checked") is None:
                continue
            fields.append((name, inp.get("value", "on")))
            continue
        fields.append((name, _field_value(inp)))
    for sel in form.find_all("select"):
        name = sel.get("name")
        if not name:
            continue
        options = sel.find_all("option")
        chosen = next((o for o in options if o.get("selected") is not None), None)
        if chosen is None:
            chosen = options[0] if options else None
        fields.append((name, chosen.get("value", chosen.get_text()) if chosen else ""))
    for ta in form.find_all("textarea"):
        name = ta.get("name")
        if name:
            fields.append((name, ta.get_text() or ""))
    return fields


def extract_forms(html: str, page_url: str) -> List[Candidate]:
    if not _HAVE_BS4 or "<form" not in html.lower():
        return []
    soup = BeautifulSoup(html, "html.parser")
    out: List[Candidate] = []
    for form in soup.find_all("form"):
        method = (form.get("method") or "GET").strip().upper()
        if method not in _METHODS:
            method = "GET"
        action = form.get("action")
        try:
            url = urljoin(page_url, action) if action else page_url
        except ValueError:
            continue
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https"):
            continue

        fields = _form_fields(form)
        body_notes: List[str] = []
        headers = {}
        body = None

        if method == "GET":
            if fields:
                query = urlencode(fields)
                sep = "&" if parsed.query else "?"
                url = url + sep + query
        else:
            enctype = (form.get("enctype") or "").lower()
            body = urlencode(fields).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            if "multipart/form-data" in enctype:
                body_notes.append("form declares multipart/form-data; sent as "
                                   "application/x-www-form-urlencoded instead")

        snippet = str(form)
        if len(snippet) > 500:
            snippet = snippet[:500] + "..."

        out.append(Candidate(
            pattern="html-form", method=method, raw_url=url, dynamic_url=False,
            headers=headers, body=body, content_type=headers.get("Content-Type"),
            body_notes=body_notes, snippet=snippet,
        ))
    return out
