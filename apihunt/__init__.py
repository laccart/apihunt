"""apihunt -- crawl a target, mine its JavaScript for API calls, and prove
which of those endpoints are actually live by sending them and comparing the
response against a same-host negative control.

Read-write, unlike the read-only recon tools in this workspace: apihunt's
whole point is to fire the requests JavaScript would have sent. See the
safety gates in tester.py (methods allow-list, --dry-run, --unsafe-methods)
before pointing it anywhere you do not have permission to test.
"""

__version__ = "1.0.0"
