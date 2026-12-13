# apihunt

apihunt mines a target's JavaScript for the API it talks to, proves which
endpoints are live, and — the part that makes it a finder rather than an
inventory tool — **decides which of those live endpoints actually leak
something**, reporting only those.

It does four things other JS-endpoint scrapers skip, and those four are why
a run produces a submittable finding instead of a list of URLs:

1. **It reads the JavaScript the first page never loads.** Modern apps ship
   a tiny entry bundle and fetch the rest on demand. apihunt rebuilds
   webpack/Vite/Next chunk filenames from their runtime maps, follows
   `modulepreload`/import strings, and fetches those chunks — the account
   page, the admin panel, the order history live there, not in
   `<script src>`. It also reads **source maps** (`sourceMappingURL`, a
   `SourceMap` header, or a blind `.map` guess): the original, unminified
   source names constants like `API_BASE` and `ADMIN_ENDPOINT` that a
   minified `n+"/x"` never could.
2. **It reconstructs the real request, across files.** A hole like
   `` `${API_BASE}/v1/customers` `` is filled from wherever `API_BASE` is
   bound (even another chunk); a hardcoded `x-api-key: KEY` header is filled
   from the `KEY` constant; a `+`-concatenated URL is joined. What a name
   can't be resolved to unambiguously is left unresolved, never guessed.
3. **It proves the endpoint is live** against a same-host negative control
   calibrated against its own noise (see below) — so a generic 404 or SPA
   shell that answers every path the same way is never mistaken for a real
   endpoint.
4. **It demonstrates impact, or reports nothing.** A live endpoint is
   inventory, not a bug. apihunt re-sends each live endpoint *without a
   session* and *without its hardcoded credential*, reads the body with a
   sensitivity classifier (whose data is this? is this a real secret?), and
   can change an id to a neighbour's (`--idor`). It CONFIRMS only when a
   request anybody can replay returns other people's personal data, a real
   secret, or an object that is not the operator's.

Everything it sends is mined from the target's own code — `fetch`, `axios`,
jQuery, `XMLHttpRequest`, config-driven endpoint tables, one-hop fetch
wrappers, HTML `<form>` elements, API-looking string literals, and (with
`--browser`) the requests the running app makes in a real headless Chromium.

## Install

```
pip install -r requirements.txt
```

`requests` is required. `beautifulsoup4` is strongly recommended (a regex
fallback exists but misses more markup); `flask`/`pytest` are dev/test only.

## Usage

```
python apihunt.py -u https://target.example
python apihunt.py -u https://target.example --cookie "session=..." --me you@corp.example --me 4213 --idor
python apihunt.py -l targets.txt --browser
python apihunt.py -j jsfiles.txt
python apihunt.py -j jsfiles.txt --base https://app.target.example --cookie "session=..." --me you@corp.example
```

## Architecture

```
apihunt/
  jsparse.py     lexically-aware string/comment/regex-safe bracket matching
  extractor.py   call-site scanners + loose "JS object literal" -> value parser
                 + one-hop function-wrapper + cross-file name resolution
  discover.py    run-level Knowledge (NAME = "literal" across files/maps/configs)
                 + API-base harvesting + string-literal endpoint mining
  bundles.py     follow lazy webpack/Vite/Next chunks + read source maps
  browser.py     --browser: Playwright capture of the app's real requests
  forms.py       plain HTML <form> extraction -- no JavaScript needed
  scope.py       registrable-domain scope guard (subdomains, IP-is-its-own-scope)
  crawler.py     same-scope crawl + JS collection + anonymous re-send session
  tester.py      resolve candidates, two-probe noise-calibrated control, live gate
  sensitive.py   the sensitivity classifier (person records vs. secrets vs.
                 placeholders vs. noise)
  verify.py      one read-only identity call per secret to its provider (SigV4 for AWS)
  surface.py     OpenAPI/actuator/config probes + spec parsing, collections, the real-id pool
  exposure.py    served config artefacts (dotenv/actuator/phpinfo), heap dump + .git
                 by first bytes, admin records, your own privilege
  cloud.py       cloud stores named in the JS: Firebase/Firestore/Storage, S3, GCS,
                 Azure Blob, Supabase, Algolia -- anonymous read-only
  impact.py      turn a live endpoint into a demonstrated-impact finding, or nothing;
                 bundle-secret
  engine.py      orchestration: crawl -> expand -> discover -> extract -> test -> impact
  htmlreport.py  the one report format, demonstrated-impact only
  cli.py         argument parsing, target loading, report naming
  bridge.py       NDJSON side-car protocol for the Burp extension
apihunt.py        CLI entry point
```
