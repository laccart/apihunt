"""
Ask the provider whether a secret is live, so a finding says what the key
*is*, not only what it looks like.

A ``sk_live_...`` string matches the Stripe shape whether it was rotated a
year ago or still opens the account, and the regex cannot tell the two
apart. When a secret's provider offers a read-only identity call (Stripe
``GET /v1/account``, GitHub ``GET /user``, Slack ``auth.test``, AWS
``sts:GetCallerIdentity``, ...), apihunt makes exactly that one call and
reads the answer:

``verified``
    the provider accepted the key and said whose it is. The finding carries
    the account the key belongs to.
``invalid``
    the provider rejected it (revoked, rotated, never real). The secret is
    dropped: it is not evidence of anything and is never shown.
``unverified``
    no answer either way -- verification was switched off (``--no-verify``),
    the network failed, or the provider cannot be asked (a self-hosted
    GitLab token). The secret is then judged on its shape alone, like a
    private key or a connection string that no provider can be asked about.

Only identity / whoami calls are made: nothing is created, sent, charged or
changed with someone else's credential. The raw key is never logged or
written; the report shows it redacted and gives a reproduction command with
the key as a ``$KEY`` placeholder.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import requests

from . import sensitive

DEFAULT_ENDPOINTS: Dict[str, str] = {
    "stripe": "https://api.stripe.com",
    "github": "https://api.github.com",
    "slack": "https://slack.com",
    "sendgrid": "https://api.sendgrid.com",
    "gitlab": "https://gitlab.com",
    "openai": "https://api.openai.com",
    "anthropic": "https://api.anthropic.com",
    "mailgun": "https://api.mailgun.net",
    "telegram": "https://api.telegram.org",
    "npm": "https://registry.npmjs.org",
    "aws": "https://sts.amazonaws.com",
    "digitalocean": "https://api.digitalocean.com",
    "notion": "https://api.notion.com",
    "discord": "https://discord.com",
    "square": "https://connect.squareup.com",
    "mapbox": "https://api.mapbox.com",
    "twilio": "https://api.twilio.com",
    "hubspot": "https://api.hubapi.com",
    "sentry": "https://sentry.io",
    "postman": "https://api.getpostman.com",
    "netlify": "https://api.netlify.com",
    "contentful": "https://api.contentful.com",
    "airtable": "https://api.airtable.com",
    "mailchimp": "https://{dc}.api.mailchimp.com",
    "huggingface": "https://huggingface.co",
    "replicate": "https://api.replicate.com",
    "groq": "https://api.groq.com",
    "pulumi": "https://api.pulumi.com",
    "doppler": "https://api.doppler.com",
    "linear": "https://api.linear.app",
}

# provider -> (path, auth header template, json path of a name to show, label)
# for the providers whose identity call is a plain GET with one header
_SIMPLE = {
    "hubspot": ("/account-info/v3/details", ("Authorization", "Bearer {k}"), ("portalId",),
                "HubSpot portal"),
    "sentry": ("/api/0/", ("Authorization", "Bearer {k}"), ("user", "username"), "Sentry token of"),
    "postman": ("/me", ("X-Api-Key", "{k}"), ("user", "username"), "Postman user"),
    "netlify": ("/api/v1/user", ("Authorization", "Bearer {k}"), ("email",), "Netlify user"),
    "contentful": ("/users/me", ("Authorization", "Bearer {k}"), ("email",), "Contentful user"),
    "airtable": ("/v0/meta/whoami", ("Authorization", "Bearer {k}"), ("id",), "Airtable user"),
    "huggingface": ("/api/whoami-v2", ("Authorization", "Bearer {k}"), ("name",),
                    "Hugging Face user"),
    "replicate": ("/v1/account", ("Authorization", "Bearer {k}"), ("username",), "Replicate user"),
    "groq": ("/openai/v1/models", ("Authorization", "Bearer {k}"), (), "Groq key accepted (model "
                                                                       "list returned)"),
    "pulumi": ("/api/user", ("Authorization", "token {k}"), ("githubLogin",), "Pulumi user"),
    "doppler": ("/v3/me", ("Authorization", "Bearer {k}"), ("workplace", "name"),
                "Doppler workplace"),
}

_PROVIDER_OF = {
    "stripe_secret_key": "stripe", "github_token": "github", "slack_token": "slack",
    "sendgrid_key": "sendgrid", "gitlab_token": "gitlab", "openai_key": "openai",
    "anthropic_key": "anthropic", "mailgun_key": "mailgun",
    "telegram_bot_token": "telegram", "npm_token": "npm", "aws_secret_key": "aws",
    "digitalocean_token": "digitalocean", "notion_token": "notion",
    "discord_bot_token": "discord", "square_token": "square",
    "mapbox_secret_token": "mapbox", "twilio_auth_token": "twilio",
    "hubspot_token": "hubspot", "sentry_token": "sentry", "postman_key": "postman",
    "netlify_token": "netlify", "contentful_token": "contentful", "airtable_token": "airtable",
    "mailchimp_key": "mailchimp", "huggingface_token": "huggingface",
    "replicate_token": "replicate", "groq_key": "groq", "pulumi_token": "pulumi",
    "doppler_token": "doppler", "linear_key": "linear",
}


@dataclass
class Result:
    status: str              # verified | invalid | unverified
    detail: str
    provider: str = ""
    repro: str = ""          # a command the reader can run, key as $KEY
    # no real answer: the provider could not be reached or answered with
    # something that says neither yes nor no (5xx, a rate-limit page). A
    # verifiable secret that ends here is NOT confirmed (impact.py).
    transient: bool = False
    # accepted, but the provider said the key may do little (403 for a
    # restricted key, 429 for an exhausted quota)
    limited: bool = False


RETRIES = 2                  # extra attempts after a transient answer


def provider_of(kind: str) -> Optional[str]:
    return _PROVIDER_OF.get(kind)


def _json(resp) -> dict:
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


class Verifier:
    def __init__(self, enabled: bool = True, endpoints: Optional[Dict[str, str]] = None,
                 proxy: Optional[str] = None, verify_tls: bool = True, timeout: float = 10.0,
                 user_agent: str = "apihunt", log: Callable[[str], None] = lambda s: None):
        self.enabled = enabled
        self.endpoints = dict(DEFAULT_ENDPOINTS)
        if endpoints:
            self.endpoints.update(endpoints)
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.log = log
        self.count = 0
        self._cache: Dict[tuple, Result] = {}
        self.session = requests.Session()
        self.session.headers["User-Agent"] = user_agent
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}

    # -- public ------------------------------------------------------------
    def check(self, item: sensitive.Item, context_text: str = "") -> Result:
        provider = provider_of(item.kind)
        if provider is None:
            return Result("unverified", "no provider can be asked about this kind of secret")
        if not self.enabled:
            return Result("unverified", "provider verification switched off (--no-verify)",
                          provider)
        if not item.raw:
            return Result("unverified", "raw value not available", provider)
        # a paired secret's answer depends on the id next to it
        if provider == "aws":
            ctx_key = tuple(sensitive.aws_key_ids(context_text))
        elif provider == "twilio":
            ctx_key = tuple(sorted(set(sensitive.TWILIO_SID_RE.findall(context_text or ""))))
        else:
            ctx_key = ()
        key = (item.kind, item.raw, ctx_key)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        res = None
        for _attempt in range(1 + RETRIES):
            try:
                if provider in _SIMPLE:
                    res = self._simple(provider, item.raw)
                else:
                    res = getattr(self, "_" + provider)(item.raw, context_text)
            except requests.RequestException as exc:
                res = Result("unverified", f"could not reach {provider}: {exc.__class__.__name__}",
                             transient=True)
            if not res.transient:
                break
        res.provider = provider
        self._cache[key] = res
        self.log(f"    [verify] {item.kind} {item.shown}: {res.status} ({res.detail})")
        return res

    # -- plumbing ----------------------------------------------------------
    def _url(self, provider: str, path: str) -> str:
        return self.endpoints[provider].rstrip("/") + path

    def _get(self, url: str, **kw):
        self.count += 1
        return self.session.get(url, timeout=self.timeout, verify=self.verify_tls,
                                allow_redirects=False, **kw)

    def _post(self, url: str, **kw):
        self.count += 1
        return self.session.post(url, timeout=self.timeout, verify=self.verify_tls,
                                 allow_redirects=False, **kw)

    @staticmethod
    def _by_status(resp, ok_detail: str, provider: str, valid_codes=(200,),
                   valid_but_limited=(), invalid_codes=(401,)) -> Result:
        if resp.status_code in valid_codes:
            return Result("verified", ok_detail)
        if resp.status_code in valid_but_limited:
            return Result("verified", f"{ok_detail} -- LIMITED: {provider} answered "
                                      f"{resp.status_code} (valid key, restricted permissions "
                                      f"or exhausted quota)", limited=True)
        if resp.status_code in invalid_codes:
            return Result("invalid", f"{provider} rejected the key ({resp.status_code})")
        return Result("unverified", f"{provider} answered {resp.status_code}", transient=True)

    # -- providers (read-only identity calls only) -------------------------
    def _stripe(self, key: str, _ctx: str) -> Result:
        url = self._url("stripe", "/v1/account")
        r = self._get(url, auth=(key, ""))
        d = _json(r)
        res = self._by_status(r, f"Stripe account {d.get('id', '?')}"
                                 + (f" ({d.get('business_profile', {}).get('name')})"
                                    if isinstance(d.get("business_profile"), dict)
                                    and d["business_profile"].get("name") else ""),
                              "Stripe", valid_but_limited=(403,))
        res.repro = f'curl -sS -u "$KEY:" {url}'
        return res

    def _github(self, key: str, _ctx: str) -> Result:
        url = self._url("github", "/user")
        r = self._get(url, headers={"Authorization": f"token {key}",
                                    "Accept": "application/vnd.github+json"})
        d = _json(r)
        res = self._by_status(r, f"GitHub user {d.get('login', '?')}", "GitHub")
        res.repro = f'curl -sS -H "Authorization: token $KEY" {url}'
        return res

    def _slack(self, key: str, _ctx: str) -> Result:
        url = self._url("slack", "/api/auth.test")
        r = self._post(url, headers={"Authorization": f"Bearer {key}"})
        d = _json(r)
        repro = f'curl -sS -X POST -H "Authorization: Bearer $KEY" {url}'
        if d.get("ok") is True:
            return Result("verified", f"Slack workspace {d.get('team', '?')}, "
                                      f"user {d.get('user', '?')}", repro=repro)
        if d.get("error") in ("invalid_auth", "token_revoked", "account_inactive",
                              "not_authed", "token_expired"):
            return Result("invalid", f"Slack: {d.get('error')}", repro=repro)
        return Result("unverified", f"Slack answered {r.status_code} {d.get('error', '')}".strip(),
                      repro=repro, transient=True)

    def _sendgrid(self, key: str, _ctx: str) -> Result:
        url = self._url("sendgrid", "/v3/scopes")
        r = self._get(url, headers={"Authorization": f"Bearer {key}"})
        scopes = _json(r).get("scopes") or []
        res = self._by_status(r, f"SendGrid key with {len(scopes)} scope(s)", "SendGrid",
                              valid_but_limited=(403,))
        res.repro = f'curl -sS -H "Authorization: Bearer $KEY" {url}'
        return res

    def _gitlab(self, key: str, _ctx: str) -> Result:
        url = self._url("gitlab", "/api/v4/user")
        r = self._get(url, headers={"PRIVATE-TOKEN": key})
        d = _json(r)
        repro = f'curl -sS -H "PRIVATE-TOKEN: $KEY" {url}'
        if r.status_code == 200:
            return Result("verified", f"GitLab user {d.get('username', '?')}", repro=repro)
        # a token for a self-hosted GitLab is rejected by gitlab.com and
        # still real -- never call it invalid on gitlab.com's word alone
        if r.status_code >= 500 or r.status_code == 429:
            return Result("unverified", f"gitlab.com answered {r.status_code}", repro=repro,
                          transient=True)
        return Result("unverified", f"gitlab.com answered {r.status_code} (the token may belong "
                                    f"to a self-hosted GitLab)", repro=repro)

    def _openai(self, key: str, _ctx: str) -> Result:
        url = self._url("openai", "/v1/models")
        r = self._get(url, headers={"Authorization": f"Bearer {key}"})
        res = self._by_status(r, "OpenAI key accepted (model list returned)", "OpenAI",
                              valid_but_limited=(429,))
        res.repro = f'curl -sS -H "Authorization: Bearer $KEY" {url}'
        return res

    def _anthropic(self, key: str, _ctx: str) -> Result:
        url = self._url("anthropic", "/v1/models")
        r = self._get(url, headers={"x-api-key": key, "anthropic-version": "2023-06-01"})
        res = self._by_status(r, "Anthropic key accepted (model list returned)", "Anthropic",
                              valid_but_limited=(429,))
        res.repro = (f'curl -sS -H "x-api-key: $KEY" -H "anthropic-version: 2023-06-01" {url}')
        return res

    def _mailgun(self, key: str, _ctx: str) -> Result:
        url = self._url("mailgun", "/v3/domains")
        r = self._get(url, auth=("api", key))
        items = _json(r).get("items") or []
        names = ", ".join(str(i.get("name")) for i in items[:3] if isinstance(i, dict))
        res = self._by_status(r, f"Mailgun account, domains: {names or '(none listed)'}",
                              "Mailgun")
        res.repro = f'curl -sS -u "api:$KEY" {url}'
        return res

    def _telegram(self, key: str, _ctx: str) -> Result:
        url = self._url("telegram", f"/bot{key}/getMe")
        r = self._get(url)
        d = _json(r)
        repro = "curl -sS " + self._url("telegram", "/bot$KEY/getMe")
        if d.get("ok") is True and isinstance(d.get("result"), dict):
            return Result("verified", f"Telegram bot @{d['result'].get('username', '?')}",
                          repro=repro)
        if r.status_code in (401, 404):
            return Result("invalid", f"Telegram rejected the token ({r.status_code})", repro=repro)
        return Result("unverified", f"Telegram answered {r.status_code}", repro=repro,
                      transient=True)

    def _npm(self, key: str, _ctx: str) -> Result:
        url = self._url("npm", "/-/whoami")
        r = self._get(url, headers={"Authorization": f"Bearer {key}"})
        res = self._by_status(r, f"npm user {_json(r).get('username', '?')}", "npm")
        res.repro = f'curl -sS -H "Authorization: Bearer $KEY" {url}'
        return res

    def _aws(self, secret: str, ctx: str) -> Result:
        ids = sensitive.aws_key_ids(ctx)
        repro = ("AWS_ACCESS_KEY_ID=<key id> AWS_SECRET_ACCESS_KEY=$KEY "
                 "aws sts get-caller-identity")
        long_term = [i for i in ids if i.startswith("AKIA")][:3]
        if not long_term:
            why = ("only a temporary (ASIA) key id next to it -- needs a session token"
                   if ids else "no access key id next to it")
            return Result("unverified", why, repro=repro)
        last = None
        for akid in long_term:
            r = self._sts(akid, secret)
            if r.status_code == 200:
                arn = _between(r.text, "<Arn>", "</Arn>") or "?"
                return Result("verified", f"AWS identity {arn} (key id {akid[:8]}...)", repro=repro)
            last = r
        if last is not None and last.status_code == 403 and any(
                code in last.text for code in ("InvalidClientTokenId", "SignatureDoesNotMatch")):
            return Result("invalid", "AWS rejected every key id / secret pairing", repro=repro)
        return Result("unverified", f"AWS answered {last.status_code if last is not None else '?'}",
                      repro=repro, transient=True)

    def _digitalocean(self, key: str, _ctx: str) -> Result:
        url = self._url("digitalocean", "/v2/account")
        r = self._get(url, headers={"Authorization": f"Bearer {key}"})
        acct = _json(r).get("account") or {}
        res = self._by_status(r, f"DigitalOcean account {acct.get('email', '?')}", "DigitalOcean",
                              valid_but_limited=(403,))
        res.repro = f'curl -sS -H "Authorization: Bearer $KEY" {url}'
        return res

    def _notion(self, key: str, _ctx: str) -> Result:
        url = self._url("notion", "/v1/users/me")
        r = self._get(url, headers={"Authorization": f"Bearer {key}",
                                    "Notion-Version": "2022-06-28"})
        d = _json(r)
        res = self._by_status(r, f"Notion integration {d.get('name', '?')}", "Notion")
        res.repro = (f'curl -sS -H "Authorization: Bearer $KEY" -H "Notion-Version: 2022-06-28" '
                     f'{url}')
        return res

    def _discord(self, key: str, _ctx: str) -> Result:
        url = self._url("discord", "/api/v10/users/@me")
        r = self._get(url, headers={"Authorization": f"Bot {key}"})
        d = _json(r)
        res = self._by_status(r, f"Discord bot {d.get('username', '?')}", "Discord")
        res.repro = f'curl -sS -H "Authorization: Bot $KEY" {url}'
        return res

    def _square(self, key: str, _ctx: str) -> Result:
        url = self._url("square", "/v2/merchants/me")
        r = self._get(url, headers={"Authorization": f"Bearer {key}"})
        m = _json(r).get("merchant") or {}
        res = self._by_status(r, f"Square merchant {m.get('business_name', m.get('id', '?'))}",
                              "Square", valid_but_limited=(403,))
        res.repro = f'curl -sS -H "Authorization: Bearer $KEY" {url}'
        return res

    def _mapbox(self, key: str, _ctx: str) -> Result:
        url = self._url("mapbox", "/tokens/v2")
        r = self._get(url, params={"access_token": key})
        d = _json(r)
        repro = f'curl -sS "{url}?access_token=$KEY"'
        if r.status_code == 200 and d.get("code") == "TokenValid":
            user = (d.get("token") or {}).get("user", "?")
            return Result("verified", f"Mapbox secret token of {user}", repro=repro)
        if r.status_code == 401 or d.get("code") in ("TokenInvalid", "TokenExpired",
                                                     "TokenRevoked", "TokenMalformed"):
            return Result("invalid", f"Mapbox: {d.get('code') or r.status_code}", repro=repro)
        return Result("unverified", f"Mapbox answered {r.status_code}", repro=repro,
                      transient=True)

    def _twilio(self, token: str, ctx: str) -> Result:
        sids = list(dict.fromkeys(sensitive.TWILIO_SID_RE.findall(ctx or "")))[:3]
        repro = 'curl -sS -u "<account SID>:$KEY" https://api.twilio.com/2010-04-01/Accounts/<SID>.json'
        if not sids:
            return Result("unverified", "no account SID next to it", repro=repro)
        last = None
        for sid in sids:
            r = self._get(self._url("twilio", f"/2010-04-01/Accounts/{sid}.json"),
                          auth=(sid, token))
            if r.status_code == 200:
                name = _json(r).get("friendly_name", "?")
                return Result("verified", f"Twilio account {sid[:8]}... ({name})", repro=repro)
            last = r
        if last is not None and last.status_code == 401:
            return Result("invalid", "Twilio rejected every SID / token pairing", repro=repro)
        return Result("unverified", f"Twilio answered {last.status_code if last is not None else '?'}",
                      repro=repro, transient=True)

    def _simple(self, provider: str, key: str) -> Result:
        path, (hname, htpl), name_path, label = _SIMPLE[provider]
        url = self._url(provider, path)
        r = self._get(url, headers={hname: htpl.format(k=key)})
        node = _json(r)
        for part in name_path:
            node = node.get(part) if isinstance(node, dict) else None
        detail = f"{label} {node}" if name_path else label
        if name_path and node is None:
            detail = f"{label} ?"
        res = self._by_status(r, detail, provider.capitalize(), valid_but_limited=(403, 429),
                              invalid_codes=(401,))
        res.repro = f'curl -sS -H "{hname}: {htpl.format(k="$KEY")}" {url}'
        return res

    def _mailchimp(self, key: str, _ctx: str) -> Result:
        dc = key.rsplit("-", 1)[-1]
        url = self.endpoints["mailchimp"].replace("{dc}", dc).rstrip("/") + "/3.0/"
        r = self._get(url, auth=("apihunt", key))
        res = self._by_status(r, f"Mailchimp account {_json(r).get('account_name', '?')}",
                              "Mailchimp", valid_but_limited=(403,))
        res.repro = f'curl -sS -u "anystring:$KEY" {url}'
        return res

    def _linear(self, key: str, _ctx: str) -> Result:
        # a GraphQL read: POST is the only verb Linear's API takes, the query
        # only reads the caller's own name
        url = self._url("linear", "/graphql")
        r = self._post(url, headers={"Authorization": key, "Content-Type": "application/json"},
                       data='{"query":"{ viewer { name } }"}')
        viewer = ((_json(r).get("data") or {}).get("viewer") or {})
        repro = (f'curl -sS -X POST -H "Authorization: $KEY" -H "Content-Type: application/json" '
                 f'-d \'{{"query":"{{ viewer {{ name }} }}"}}\' {url}')
        if r.status_code == 200 and viewer:
            return Result("verified", f"Linear user {viewer.get('name', '?')}", repro=repro)
        if r.status_code in (400, 401) or (r.status_code == 200 and not viewer):
            return Result("invalid", f"Linear rejected the key ({r.status_code})", repro=repro)
        return Result("unverified", f"Linear answered {r.status_code}", repro=repro, transient=True)

    def _sts(self, akid: str, secret: str, now: Optional[datetime.datetime] = None):
        url = self._url("aws", "/")
        body = "Action=GetCallerIdentity&Version=2011-06-15"
        headers = sigv4_headers(akid, secret, url, body, now=now)
        return self._post(url, data=body, headers=headers)


def _between(text: str, a: str, b: str) -> Optional[str]:
    i = text.find(a)
    if i < 0:
        return None
    j = text.find(b, i + len(a))
    return text[i + len(a):j] if j > 0 else None


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sigv4_headers(akid: str, secret: str, url: str, body: str, region: str = "us-east-1",
                  service: str = "sts", now: Optional[datetime.datetime] = None) -> Dict[str, str]:
    """AWS Signature Version 4 for one form-encoded POST -- just enough to
    call sts:GetCallerIdentity without an SDK."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    host = urlsplit(url).netloc
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date = now.strftime("%Y%m%d")
    ctype = "application/x-www-form-urlencoded; charset=utf-8"
    canonical_headers = f"content-type:{ctype}\nhost:{host}\nx-amz-date:{amz_date}\n"
    signed = "content-type;host;x-amz-date"
    payload_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    path = urlsplit(url).path or "/"
    canonical_request = "\n".join(["POST", path, "", canonical_headers, signed, payload_hash])
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()])
    k = _hmac(("AWS4" + secret).encode("utf-8"), date)
    k = _hmac(k, region)
    k = _hmac(k, service)
    k = _hmac(k, "aws4_request")
    signature = hmac.new(k, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "Content-Type": ctype,
        "X-Amz-Date": amz_date,
        "Authorization": (f"AWS4-HMAC-SHA256 Credential={akid}/{scope}, "
                          f"SignedHeaders={signed}, Signature={signature}"),
    }


def label(item: sensitive.Item) -> str:
    """The evidence-table kind column for a secret: its kind plus what the
    provider said, or that it could not be asked."""
    if item.verify == "verified":
        return f"{item.kind} -- verified live: {item.verify_detail}"
    if item.verify == "unverified":
        return f"{item.kind} -- not verified: {item.verify_detail}"
    if item.kind in sensitive.VERIFIABLE_KINDS:
        return item.kind
    return f"{item.kind} -- no provider to ask; judged on its shape"


def verified_items(items: List[sensitive.Item]) -> List[sensitive.Item]:
    return [i for i in items if i.verify == "verified"]
