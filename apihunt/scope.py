"""
Scope guard: what host apihunt is allowed to crawl, mine, and fire the
requests it found at.

An endpoint discovered inside a target's JavaScript routinely points at a
third party -- an analytics collector, a payment SDK, a CDN. Finding it is
not authorisation to test it. Everything downstream (crawler.py, tester.py)
must check ``Scope.allows()`` before a request leaves this process for any
host that was not explicitly given as a target.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Optional, Set
from urllib.parse import urlsplit

# Not exhaustive -- a real public-suffix list is ~9000 entries -- but it
# covers the common second-level TLDs well enough that "co.uk" does not
# collapse a hunt of "example.co.uk" onto "*.co.uk", which would silently
# widen scope to every other co.uk site in the world.
_TWO_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.br", "net.br", "org.br", "gov.br",
    "co.in", "net.in", "org.in", "gov.in", "firm.in", "gen.in", "ind.in",
    "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr", "bel.tr", "k12.tr",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.mx", "com.ar", "com.co", "com.sg", "com.hk", "com.tw",
    "co.nz", "co.za", "co.id", "co.kr",
}


def is_ip_host(host: str) -> bool:
    """True for an IPv4 or bracket-stripped IPv6 literal."""
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def is_hostname(host: str) -> bool:
    """Reject junk that ``urlsplit`` will happily call a hostname -- a whole
    sentence from a bad target-list line, an empty string, a bracketed IPv6
    literal (handled by ``is_ip_host`` instead)."""
    if not host or " " in host:
        return False
    if host.startswith("["):
        return is_ip_host(host)
    if is_ip_host(host):
        return True
    return bool(_HOSTNAME_RE.match(host))


def registrable_domain(host: str) -> str:
    """The scope root for a host: the IP itself for an IP literal (an
    address is its own scope, never widened by the two-label heuristic
    below), else the shortest ``label.tld`` (or ``label.two-part-tld``) that
    still names the organisation rather than a shared suffix."""
    host = host.strip(".").lower()
    if is_ip_host(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in _TWO_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


@dataclass
class Scope:
    roots: Set[str] = field(default_factory=set)
    include_subdomains: bool = True

    @classmethod
    def for_targets(cls, hosts, include_subdomains: bool = True) -> "Scope":
        roots = {registrable_domain(h) for h in hosts if is_hostname(h)}
        return cls(roots=roots, include_subdomains=include_subdomains)

    def allows(self, host: Optional[str]) -> bool:
        if not host or not is_hostname(host):
            return False
        host = host.strip(".").lower()
        if is_ip_host(host):
            return host in self.roots
        root = registrable_domain(host)
        if root in self.roots and host == root:
            return True
        if not self.include_subdomains:
            return host in self.roots
        for r in self.roots:
            if is_ip_host(r):
                continue
            if host == r or host.endswith("." + r):
                return True
        return False

    def __str__(self) -> str:
        if not self.roots:
            return "(empty scope)"
        if self.include_subdomains:
            return ", ".join(f"*.{r}" if not is_ip_host(r) else r
                              for r in sorted(self.roots))
        return ", ".join(sorted(self.roots))


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
