"""
Minimal, dependency-free JavaScript lexing primitives.

Real endpoint definitions are not valid JSON -- unquoted keys, single
quotes, template literals, trailing commas, comments, variables as values.
Naive regex extraction over raw source text mismatches every bracket that
happens to sit inside a string or a comment, so every scan here is lexically
aware: it walks the source one character at a time and skips string
literals, template literals (with nested ``${}``), comments and regex
literals before it ever counts a bracket.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

OPEN_TO_CLOSE = {"(": ")", "{": "}", "[": "]"}
CLOSE_CHARS = set(OPEN_TO_CLOSE.values())
_QUOTES = ("'", '"', "`")

# a regex literal may follow one of these tokens; otherwise `/` is division
_REGEX_PREV_CHARS = set("(,=:[!&|?{};+-*%~^<>\n\r")
_REGEX_PREV_WORDS = {
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void",
    "case", "do", "else", "yield", "await", "throw",
}


def _prev_significant(src: str, i: int) -> str:
    j = i - 1
    while j >= 0 and src[j] in " \t":
        j -= 1
    return src[j] if j >= 0 else ""


def _prev_word(src: str, i: int) -> str:
    j = i - 1
    while j >= 0 and src[j].isspace():
        j -= 1
    end = j + 1
    while j >= 0 and (src[j].isalnum() or src[j] in "_$"):
        j -= 1
    return src[j + 1:end]


def _regex_allowed(src: str, i: int) -> bool:
    ch = _prev_significant(src, i)
    if ch == "" or ch in _REGEX_PREV_CHARS:
        return True
    if ch.isalnum() or ch in "_$":
        return _prev_word(src, i) in _REGEX_PREV_WORDS
    return False


def skip_string(src: str, i: int) -> int:
    """``src[i]`` is a quote char; return the index just past its close.

    For a template literal, ``${...}`` interpolations are balanced
    recursively (they can themselves contain strings, objects, nested
    templates) rather than scanned for a bare ``}``, or the first stray
    brace inside an interpolated expression would end the template early.
    """
    quote = src[i]
    n = len(src)
    i += 1
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == quote:
            return i + 1
        if quote == "`" and c == "$" and i + 1 < n and src[i + 1] == "{":
            i = skip_balanced(src, i + 1, "{", "}")
            if i < 0:
                return n
            continue
        i += 1
    return n


def skip_line_comment(src: str, i: int) -> int:
    n = len(src)
    while i < n and src[i] not in "\n\r":
        i += 1
    return i


def skip_block_comment(src: str, i: int) -> int:
    n = len(src)
    i += 2
    while i < n - 1:
        if src[i] == "*" and src[i + 1] == "/":
            return i + 2
        i += 1
    return n


def skip_regex(src: str, i: int) -> int:
    """``src[i]`` is ``/`` and a regex is grammatically allowed here."""
    n = len(src)
    i += 1
    in_class = False
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            i += 1
            while i < n and src[i].isalpha():  # flags
                i += 1
            return i
        elif c in "\n\r":
            return i  # unterminated -- bail without consuming the newline
        i += 1
    return n


def skip_token(src: str, i: int) -> int:
    """If ``src[i]`` opens a string/comment/regex, return the index past it.

    Returns ``i`` unchanged when nothing special starts there, which is the
    "not handled, advance by one yourself" signal every caller below relies
    on.
    """
    c = src[i]
    if c in _QUOTES:
        return skip_string(src, i)
    if c == "/" and i + 1 < len(src):
        nxt = src[i + 1]
        if nxt == "/":
            return skip_line_comment(src, i)
        if nxt == "*":
            return skip_block_comment(src, i)
        if _regex_allowed(src, i):
            return skip_regex(src, i)
    return i


def skip_balanced(src: str, i: int, open_ch: str, close_ch: str) -> int:
    """``src[i] == open_ch``; return the index just past the matching close,
    or -1 if the source runs out first (a truncated fetch, minifier bug,
    or the anchor matched something that was never really a call)."""
    n = len(src)
    if i >= n or src[i] != open_ch:
        return -1
    depth = 0
    while i < n:
        j = skip_token(src, i)
        if j != i:
            i = j
            continue
        c = src[i]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        elif c in OPEN_TO_CLOSE and c != open_ch:
            # a different bracket kind nested inside -- skip it whole so an
            # unrelated `}` inside a nested object never closes us early
            nested = skip_balanced(src, i, c, OPEN_TO_CLOSE[c])
            i = nested if nested > 0 else i + 1
            continue
        i += 1
    return -1


def find_matching(src: str, i: int) -> int:
    """``src[i]`` is an opening bracket of any kind; return the matching
    close index (exclusive end), or -1."""
    c = src[i]
    if c not in OPEN_TO_CLOSE:
        return -1
    return skip_balanced(src, i, c, OPEN_TO_CLOSE[c])


def strip_comments(src: str) -> str:
    """Blank out comments (keep newlines and length) so simpler regex
    passes elsewhere never mistake a commented-out sample call for a real
    one. String/regex/template contents are left untouched."""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c in _QUOTES:
            j = skip_string(src, i)
            out.append(src[i:j])
            i = j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = skip_line_comment(src, i)
            out.append(" " * (j - i))
            i = j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = skip_block_comment(src, i)
            out.append("".join("\n" if ch in "\n\r" else " " for ch in src[i:j]))
            i = j
            continue
        if c == "/" and _regex_allowed(src, i):
            j = skip_regex(src, i)
            out.append(src[i:j])
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out)


@dataclass
class TopString:
    """A top-level string/template literal argument, e.g. the URL argument
    of a ``fetch(...)`` call. ``dynamic`` is True when a template literal
    contained a ``${...}`` interpolation -- the literal text is still
    returned with the interpolation marked, callers decide what to do."""
    text: str
    quote: str
    dynamic: bool
    end: int
    # the source text of each ${...} hole, in order -- so a caller that
    # knows what a name holds (apihunt.discover.Knowledge) can fill it
    holes: list = field(default_factory=list)


def read_top_string(src: str, i: int) -> Optional[TopString]:
    """``src[i]`` should be a quote char. Returns the literal content with
    ``${expr}`` interpolations replaced by a ``\x00`` marker (so the caller
    can tell where a hole was without needing the expression text), or None
    if ``src[i]`` is not a quote."""
    if i >= len(src) or src[i] not in _QUOTES:
        return None
    quote = src[i]
    end = skip_string(src, i)
    raw = src[i + 1:end - 1]
    if quote != "`" or "${" not in raw:
        return TopString(text=raw, quote=quote, dynamic=False, end=end)
    # re-walk to blank out interpolations, using the same balanced skip so a
    # brace inside the interpolated expression cannot desync the markers
    out = []
    holes = []
    j, m = 0, len(raw)
    dynamic = False
    while j < m:
        if raw[j] == "\\" and j + 1 < m:
            out.append(raw[j:j + 2])
            j += 2
            continue
        if raw[j] == "$" and j + 1 < m and raw[j + 1] == "{":
            close = skip_balanced(raw, j + 1, "{", "}")
            if close < 0:
                close = m
            out.append("\x00")
            holes.append(raw[j + 2:close - 1].strip())
            dynamic = True
            j = close
            continue
        out.append(raw[j])
        j += 1
    return TopString(text="".join(out), quote=quote, dynamic=dynamic, end=end, holes=holes)


def split_top_level(src: str, sep: str = ",") -> list:
    """Split ``src`` on a separator, but only at bracket depth 0 and never
    inside a string/comment/regex. Used to split a call's argument list and
    an object literal's own top level without a real parser."""
    parts = []
    depth = 0
    start = 0
    i, n = 0, len(src)
    while i < n:
        j = skip_token(src, i)
        if j != i:
            i = j
            continue
        c = src[i]
        if c in OPEN_TO_CLOSE:
            depth += 1
        elif c in CLOSE_CHARS:
            depth -= 1
        elif c == sep and depth == 0:
            parts.append(src[start:i])
            i += 1
            start = i
            continue
        i += 1
    tail = src[start:]
    if tail.strip() or parts:
        parts.append(tail)
    return parts
