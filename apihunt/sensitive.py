"""
Read a response body and say what in it is actually sensitive -- the
classifier every impact decision in impact.py rests on.

The old --pii-scan regexes answered "is there an email-shaped string in
here", which is the wrong question: a store locator is full of phone
numbers and street addresses, a footer is full of support@ mailboxes, and
neither is a finding. This module answers two narrower ones instead:

* **Whose data is this?**  A JSON body is walked object by object, and an
  object counts as a *person record* only when it carries both something
  that identifies a person (a name, a username) and a way to reach or
  identify them (an email, a phone, a postal address, a date of birth) --
  or a personal email under an email-ish key. Objects that describe a
  business (a store with latitude/longitude and opening hours) are never
  person records, whatever phone numbers they hold. Each record is checked
  against the operator's own identity (``--me`` plus whatever was learned
  from a /me-style response), so "my own profile" never reads as a leak.

* **Is this a secret, or just secret-shaped?**  A *strong* item is one that
  hands an attacker something on its own: a private key block, a
  connection string with a password in it, an AWS secret key next to its
  key id, a live Stripe/GitHub/Slack token, a non-empty password or
  password hash, a Luhn-valid card number under a card key. A JWT, a
  publishable key, an AWS key id alone, a masked ``****1234`` -- those are
  noted but never strong, because a guest token or a publishable key in a
  response is how the site is supposed to work.

Values are redacted for display (``ja***@corp.example``), never printed in
full: the report proves the exposure without becoming a second copy of it.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set

MAX_ANALYZE_CHARS = 2_000_000
MAX_NODES = 200_000

EMAIL_RE = re.compile(r"(?<![\w.%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}(?![\w-])")
PHONE_RE = re.compile(r"^\+?[\d\s().-]{7,22}$")
_DIGITS_RE = re.compile(r"\d")

# role/department mailboxes are published on purpose; never a person.
GENERIC_LOCAL = {
    "noreply", "no-reply", "donotreply", "do-not-reply", "support", "info",
    "contact", "help", "press", "media", "admin", "administrator", "webmaster",
    "hostmaster", "postmaster", "hello", "sales", "careers", "jobs", "recruiters",
    "recruiting", "store", "stores", "shop", "orders", "privacy", "abuse",
    "security", "legal", "marketing", "newsletter", "news", "example", "test",
    "service", "customerservice", "customercare", "care", "team", "office",
    "billing", "accounts", "feedback", "investor", "investors", "ir", "hr",
    "compliance", "dpo", "gdpr", "partners", "affiliates", "wholesale",
    "returns", "mail", "email", "notifications", "alerts", "bounce",
}
# addresses on these domains are never a real person's.
DUMMY_DOMAINS = {
    "example.com", "example.org", "example.net", "test.com", "domain.com",
    "email.com", "yourdomain.com", "company.com", "sentry.io", "w3.org",
    "schema.org", "wixpress.com", "sentry-next.wixpress.com", "localhost",
}
_ASSET_SUFFIX = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js")

_NAME_KEYS = {
    "name", "fullname", "full_name", "firstname", "first_name", "lastname",
    "last_name", "givenname", "given_name", "familyname", "family_name",
    "surname", "username", "user_name", "displayname", "display_name",
    "nickname", "login", "middlename", "middle_name",
}
_EMAIL_KEYS = {"email", "emailaddress", "email_address", "mail", "e_mail",
               "useremail", "user_email", "customeremail", "customer_email",
               "contactemail", "contact_email", "personalemail", "loginemail"}
_PHONE_KEYS = {"phone", "phonenumber", "phone_number", "mobile", "mobilephone",
               "mobile_phone", "telephone", "tel", "cell", "cellphone", "msisdn",
               "homephone", "workphone", "contactphone"}
_ADDRESS_KEYS = {"address", "address1", "address2", "addressline1", "address_line1",
                 "street", "streetaddress", "street_address", "line1", "postcode",
                 "postalcode", "postal_code", "zip", "zipcode", "zip_code",
                 "billingaddress", "shippingaddress", "homeaddress"}
_DOB_KEYS = {"dob", "dateofbirth", "date_of_birth", "birthdate", "birth_date",
             "birthday"}
_ID_KEYS = {"id", "userid", "user_id", "customerid", "customer_id", "accountid",
            "account_id", "memberid", "member_id", "uid", "profileid", "profile_id",
            "personid", "person_id", "clientid", "client_id", "customernumber",
            "customer_number", "membernumber", "loyaltyid", "loyalty_id"}
# a dict carrying any of these keys describes a place or a business.
_BUSINESS_KEYS = {"latitude", "longitude", "lat", "lng", "lon", "openinghours",
                  "opening_hours", "hours", "storehours", "store_hours", "storeid",
                  "store_id", "storenumber", "store_number", "storename",
                  "store_name", "locationid", "location_id", "branchid",
                  "branch_id", "geo", "geolocation", "coordinates", "timezone",
                  "businesshours", "placeid", "place_id"}

_PASSWORD_KEYS = {"password", "passwd", "pwd", "pass", "passwordhash",
                  "password_hash", "hashedpassword", "hashed_password",
                  "userpassword", "user_password", "dbpassword", "db_password"}
_SECRET_KEYS = {"secret", "clientsecret", "client_secret", "apisecret",
                "api_secret", "secretkey", "secret_key", "secretaccesskey",
                "secret_access_key", "aws_secret_access_key", "privatekey",
                "private_key", "signingkey", "signing_key", "masterkey",
                "master_key", "jwtsecret", "jwt_secret", "appsecret",
                "app_secret", "consumersecret", "consumer_secret",
                "encryptionkey", "encryption_key", "sessionsecret"}
_SSN_KEYS = {"ssn", "socialsecuritynumber", "social_security_number",
             "nationalid", "national_id", "taxid", "tax_id", "tckn",
             "tckimlikno", "nin", "sin"}
_CARD_KEYS = {"cardnumber", "card_number", "creditcard", "credit_card",
              "creditcardnumber", "pan", "ccnumber", "cc_number"}
_IBAN_KEYS = {"iban", "accountnumber", "account_number", "bankaccount",
              "bank_account"}

_PLACEHOLDER_RE = re.compile(
    r"^(?:|null|none|nil|undefined|true|false|n/?a|redacted|<redacted>|\[redacted\]|"
    r"hidden|masked|changeme|change[_-]?me|password\d{0,3}|passwort|contrase(?:n|ñ)a|senha|"
    r"wachtwoord|(?:ş|s)ifre|parola|l(?:ö|o)senord|has(?:ł|l)o|пароль|secret|"
    r"your[_-]?\w*|my[_-]?(?:secret|password|pass|key|token)\w*|xx+|\*+|•+|\.+|-+|0+|1234\d*|abcd\w{0,4}|qwerty\d*|"
    r"todo|tbd|fixme|test\w{0,8}|dummy\w{0,8}|sample\w{0,8}|fake\w{0,8}|example\w{0,8}|"
    r"placeholder\w{0,8}|default|demo\w{0,8}|insert\w*|enter\w*|replace\w*|value|string)$", re.I)
# a value built from a template engine or a format string is not a value yet
_TEMPLATED_RE = re.compile(r"\$\{[^}]*\}|\{\{[^}]*\}\}|<%[^%]*%>|%\(?\w*\)?s|^<[^>]+>$|^\[[^\]]+\]$|"
                           r"^\{[^{}]+\}$|^:[a-z_]+$|^\$[A-Z_]+$|process\.env|import\.meta\.env", re.I)
_PLACEHOLDER_WORDS = ("example", "placeholder", "changeme", "change_me", "your_", "your-",
                      "dummy", "sample", "xxxxxx", "redacted", "insert_", "replace_me",
                      "notreal", "not_real", "not-real", "fake_")
_HASH_RE = re.compile(r"^(?:\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$\S{20,}|"
                      r"\$(?:1|5|6)\$[^$]{1,16}\$[./A-Za-z0-9]{20,}|pbkdf2_sha\d+\$\d+\$\S{10,}|"
                      r"\{(?:SSHA|SHA|SSHA256|SSHA512)\}[A-Za-z0-9+/=]{20,}|[a-f0-9]{32}|[a-f0-9]{40}|"
                      r"[a-f0-9]{64}|[a-f0-9]{128})$", re.I)
_CONN_PLACEHOLDER_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0", "example.com", "example.org",
                           "host", "hostname", "your-host", "db-host", "server", "::1")

# strong secrets, matched anywhere in the body text
_TEXT_SECRETS = [
    # a PEM header alone is what every crypto library carries as a string
    # constant; a private key is the header *plus* a real base64 body
    ("private_key", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
        r"(?:\\r|\\n|[\s\"'+,])*(?:[A-Za-z0-9+/=]{16,}(?:\\r|\\n|[\s\"'+,])*){4,}")),
    ("connection_string", re.compile(
        r"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqps?|mssql|sqlserver|"
        r"jdbc:[a-z]+(?::[a-z]+)?)://[^\s:/@\"'<>]{1,64}:[^\s@\"'<>]{3,128}@[^\s\"'<>]{3,200}", re.I)),
    ("azure_storage_key", re.compile(r"AccountKey=[A-Za-z0-9+/]{80,}={0,2}")),
    ("stripe_secret_key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{20,}")),
    ("sendgrid_key", re.compile(r"\bSG\.[\w-]{22}\.[\w-]{43}\b")),
    ("google_service_account", re.compile(
        r'"type"\s*:\s*"service_account"[\s\S]{0,4000}?"private_key"\s*:\s*"-----BEGIN[^"]{200,}')),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("anthropic_key", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}")),
    ("openai_key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{40,}")),
    ("mailgun_key", re.compile(r"\bkey-[0-9a-f]{32}\b")),
    ("telegram_bot_token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("digitalocean_token", re.compile(r"\bdo[po]_v1_[a-f0-9]{64}\b")),
    ("notion_token", re.compile(r"\b(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,50})\b")),
    ("discord_bot_token", re.compile(
        r"\b[MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,38}\b")),
    ("square_token", re.compile(r"\b(?:EAAA[A-Za-z0-9_-]{60}|sq0atp-[A-Za-z0-9_-]{22})\b")),
    ("mapbox_secret_token", re.compile(r"\bsk\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("hubspot_token", re.compile(
        r"\bpat-(?:na|eu|ap)\d{1,2}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")),
    ("sentry_token", re.compile(r"\bsntry[su]_[A-Za-z0-9+/=_-]{40,}")),
    ("postman_key", re.compile(r"\bPMAK-[0-9a-f]{24}-[0-9a-f]{34}\b")),
    ("netlify_token", re.compile(r"\bnfp_[A-Za-z0-9]{36,40}\b")),
    ("contentful_token", re.compile(r"\bCFPAT-[A-Za-z0-9_-]{43}\b")),
    ("airtable_token", re.compile(r"\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b")),
    ("mailchimp_key", re.compile(r"\b[0-9a-f]{32}-us\d{1,2}\b")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z]{34,40}\b")),
    ("replicate_token", re.compile(r"\br8_[A-Za-z0-9]{37}\b")),
    ("groq_key", re.compile(r"\bgsk_[A-Za-z0-9]{52}\b")),
    ("pulumi_token", re.compile(r"\bpul-[a-f0-9]{40}\b")),
    ("doppler_token", re.compile(r"\bdp\.(?:pt|st|sa|ct)\.[A-Za-z0-9]{40,44}\b")),
    ("linear_key", re.compile(r"\blin_api_[A-Za-z0-9]{40}\b")),
]
_AWS_ID_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_AWS_SECRET_RE = re.compile(r"(?i)aws.{0,30}?secret.{0,30}?[\"'=:\s]([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])")
# a Twilio auth token is 32 hex -- far too common a shape on its own, so it
# only counts next to the word twilio *and* an account SID it can be paired with
TWILIO_SID_RE = re.compile(r"\bAC[0-9a-f]{32}\b")
_TWILIO_TOKEN_RE = re.compile(r"(?i)twilio.{0,40}?(?:token|secret).{0,20}?[\"'=:\s]([0-9a-f]{32})\b")
# kinds a provider can be asked about (verify.py); nothing else is ever evidence
VERIFIABLE_KINDS = {"stripe_secret_key", "github_token", "slack_token", "sendgrid_key",
                    "gitlab_token", "anthropic_key", "openai_key", "mailgun_key",
                    "telegram_bot_token", "npm_token", "aws_secret_key",
                    "digitalocean_token", "notion_token", "discord_bot_token", "square_token",
                    "mapbox_secret_token", "twilio_auth_token", "hubspot_token",
                    "sentry_token", "postman_key", "netlify_token", "contentful_token",
                    "airtable_token", "mailchimp_key", "huggingface_token", "replicate_token",
                    "groq_key", "pulumi_token", "doppler_token", "linear_key"}
# weak: worth a note, never a finding on its own
_TEXT_WEAK = [
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("aws_key_id", _AWS_ID_RE),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
]


def _norm_key(k) -> str:
    return re.sub(r"[^a-z0-9_]", "", str(k).lower())


def _flat_key(k: str) -> str:
    return k.replace("_", "")


def _in(key: str, keyset: Set[str]) -> bool:
    return key in keyset or _flat_key(key) in {_flat_key(x) for x in keyset}


def personal_email(value: str) -> bool:
    v = value.strip().lower()
    if not EMAIL_RE.fullmatch(v):
        return False
    local, _, domain = v.partition("@")
    if local in GENERIC_LOCAL or local.split("+", 1)[0] in GENERIC_LOCAL:
        return False
    if domain in DUMMY_DOMAINS or any(domain.endswith("." + d) for d in DUMMY_DOMAINS):
        return False
    if v.endswith(_ASSET_SUFFIX):
        return False
    return True


def _phone_like(value) -> bool:
    if not isinstance(value, (str, int)):
        return False
    s = str(value).strip()
    if not PHONE_RE.match(s):
        return False
    digits = len(_DIGITS_RE.findall(s))
    return 7 <= digits <= 15


def _luhn(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _real_value(value) -> bool:
    if value is None or isinstance(value, bool):
        return False
    s = str(value).strip()
    if len(s) < 4 or _PLACEHOLDER_RE.match(s):
        return False
    stars = s.count("*") + s.count("•") + s.count("x") + s.count("X")
    return stars < len(s) / 2


def placeholder_secret(value: str) -> bool:
    """True for a value that sits where a secret goes but is not one: a
    template (``${DB_PASS}``, ``{{password}}``), a docs example
    (``your_api_key_here``, AWS's ``...EXAMPLE``), a form label or a
    sentence (``"Enter your password"``, ``"min 8 characters"``), or one
    character repeated."""
    s = str(value).strip()
    if not _real_value(s):
        return True
    low = s.lower()
    if _TEMPLATED_RE.search(s):
        return True
    if any(w in low for w in _PLACEHOLDER_WORDS) or s.endswith("EXAMPLE") or "EXAMPLEKEY" in s:
        return True
    if len(set(low)) <= 2:
        return True
    # a secret has no spaces; a label, hint or policy text does
    if len(s.split()) >= 3:
        return True
    return False


def password_kind(value: str) -> Optional[str]:
    """"password_hash" for a recognisable hash, "password" for anything
    else that is a real value, None for a placeholder. A number under a
    password key is a length or a policy, not a password."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return None
    s = str(value).strip()
    if _HASH_RE.match(s):
        return "password_hash"
    if placeholder_secret(s):
        return None
    return "password"


def _real_connection_string(value: str) -> bool:
    m = re.match(r"(?i)[a-z0-9:+]+://([^:/@]*):([^@]*)@([^/:?;\s]*)", value)
    if not m:
        return False
    user, pw, host = m.group(1), m.group(2), m.group(3).lower()
    if placeholder_secret(pw) or placeholder_secret(user) and user.lower() in ("user", "username"):
        return False
    if host in _CONN_PLACEHOLDER_HOSTS or host.endswith((".example", ".example.com", ".test",
                                                          ".invalid", ".localhost")):
        return False
    return True


def _text_secret_ok(kind: str, value: str) -> bool:
    if kind == "connection_string":
        return _real_connection_string(value)
    if kind in ("private_key", "google_service_account"):
        return not any(w in value.lower() for w in ("...", "example", "your", "placeholder"))
    return not placeholder_secret(value)


def redact(value: str) -> str:
    s = str(value)
    if "@" in s and EMAIL_RE.fullmatch(s.strip()):
        local, _, domain = s.strip().partition("@")
        return (local[:2] + "***@" + domain) if len(local) > 2 else ("***@" + domain)
    if len(s) <= 6:
        return s[:1] + "***"
    if _phone_like(s):
        return "***" + s[-2:]
    return s[:4] + "…" + f"({len(s)} chars)"


def _fp(value: str) -> str:
    return hashlib.sha256(str(value).strip().lower().encode("utf-8", "replace")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# identity
# ---------------------------------------------------------------------------

@dataclass
class Identity:
    """Who the operator is: the markers they gave with --me, and the ids
    learned from responses that were provably theirs."""
    markers: Set[str] = field(default_factory=set)   # lowercased emails / usernames / ids
    ids: Set[str] = field(default_factory=set)        # numeric/string object ids that are mine

    @classmethod
    def from_markers(cls, values: Iterable[str]) -> "Identity":
        ident = cls()
        for v in values:
            v = str(v).strip()
            if not v:
                continue
            ident.markers.add(v.lower())
            if v.isdigit():
                ident.ids.add(v)
        return ident

    def known(self) -> bool:
        return bool(self.markers)

    def matches_value(self, value) -> bool:
        if value is None or isinstance(value, (dict, list, bool)):
            return False
        s = str(value).strip().lower()
        return bool(s) and s in self.markers

    def mentioned_in(self, text: str) -> bool:
        low = (text or "").lower()
        return any(m in low for m in self.markers if len(m) >= 4 and not m.isdigit())


# ---------------------------------------------------------------------------
# assessment
# ---------------------------------------------------------------------------

@dataclass
class Item:
    category: str          # "person" | "secret" | "weak"
    kind: str              # email, phone, address, dob, password, private_key, ...
    shown: str             # redacted value for display
    where: str             # JSON path or "text"
    fingerprint: str       # hash of the raw value, for set comparisons
    strong: bool = False
    # the raw value, kept in memory only so verify.py can ask the provider
    # about it -- never rendered, never written
    raw: str = field(default="", repr=False, compare=False)
    offset: int = -1       # where in the text it matched (text-level secrets)
    verify: str = ""       # "" | "verified" | "unverified"
    verify_detail: str = ""
    verify_repro: str = ""  # the provider call, key as $KEY


@dataclass
class PersonRecord:
    where: str
    fields: Dict[str, str]          # kind -> redacted value
    contact_kinds: Set[str]         # subset of {email, phone, address, dob, ssn, card}
    fingerprints: Set[str]
    own: bool
    ids: Set[str] = field(default_factory=set)
    # fingerprints of the contact values alone (no name): what is private
    # about a person, as opposed to a display name anyone may see
    contact_fps: Set[str] = field(default_factory=set)

    @property
    def rich(self) -> bool:
        """two different ways to reach/identify a person, or anything
        regulated (dob/ssn/card) -- a single email alone is not rich."""
        return len(self.contact_kinds) >= 2 or bool(self.contact_kinds & {"dob", "ssn", "card"})


@dataclass
class Assessment:
    items: List[Item] = field(default_factory=list)
    people: List[PersonRecord] = field(default_factory=list)
    text_emails: Set[str] = field(default_factory=set)   # fingerprints of personal emails in non-JSON text
    own_seen: bool = False
    parsed_json: bool = False

    # -- views -------------------------------------------------------------
    def strong_secrets(self) -> List[Item]:
        return [i for i in self.items if i.strong]

    def foreign_people(self) -> List[PersonRecord]:
        return [p for p in self.people if not p.own]

    def own_people(self) -> List[PersonRecord]:
        return [p for p in self.people if p.own]

    def own_contact_fps(self) -> Set[str]:
        out: Set[str] = set()
        for p in self.own_people():
            out |= p.contact_fps
        return out

    def drop_items(self, drop: List[Item]) -> None:
        ids = {id(i) for i in drop}
        self.items = [i for i in self.items if id(i) not in ids]

    def fingerprints(self) -> Set[str]:
        out = {i.fingerprint for i in self.items}
        for p in self.people:
            out |= p.fingerprints
        return out | self.text_emails

    def minus(self, other_fps: Set[str]) -> "Assessment":
        """The same assessment with every value that also appears in
        ``other_fps`` dropped -- used to subtract whatever the negative
        control already shows (a footer, a shared layout)."""
        if not other_fps:
            return self
        return Assessment(
            items=[i for i in self.items if i.fingerprint not in other_fps],
            people=[p for p in self.people if not (p.fingerprints and p.fingerprints <= other_fps)],
            text_emails={e for e in self.text_emails if e not in other_fps},
            own_seen=self.own_seen, parsed_json=self.parsed_json,
        )

    def summary(self) -> str:
        bits = []
        fp = self.foreign_people()
        if fp:
            rich = sum(1 for p in fp if p.rich)
            bits.append(f"{len(fp)} person record(s) not belonging to you"
                        + (f" ({rich} with 2+ identifying fields)" if rich else ""))
        if self.text_emails:
            bits.append(f"{len(self.text_emails)} personal email address(es)")
        ss = self.strong_secrets()
        if ss:
            kinds = sorted({i.kind for i in ss})
            bits.append(f"{len(ss)} secret(s): {', '.join(kinds)}")
        return "; ".join(bits) or "nothing sensitive"


def _walk(node, path: str, visit, budget: List[int]) -> None:
    if budget[0] <= 0:
        return
    budget[0] -= 1
    if isinstance(node, dict):
        visit(node, path)
        for k, v in node.items():
            if isinstance(v, (dict, list)):
                _walk(v, f"{path}.{k}", visit, budget)
    elif isinstance(node, list):
        for i, v in enumerate(node[:5000]):
            if isinstance(v, (dict, list)):
                _walk(v, f"{path}[{i}]", visit, budget)


def _person_from(obj: dict, path: str, ident: Identity) -> Optional[PersonRecord]:
    keys = {_norm_key(k): k for k in obj}
    if any(_in(k, _BUSINESS_KEYS) for k in keys):
        return None
    fields: Dict[str, str] = {}
    contact: Set[str] = set()
    fps: Set[str] = set()
    has_name = False
    own = False
    ids: Set[str] = set()
    for nk, k in keys.items():
        v = obj[k]
        if isinstance(v, (dict, list)) or v is None or isinstance(v, bool):
            continue
        sv = str(v).strip()
        if not sv:
            continue
        if ident.matches_value(sv) and not sv.isdigit():
            own = True
        if _in(nk, _EMAIL_KEYS) or (nk.endswith("email") and len(nk) <= 20):
            if personal_email(sv):
                contact.add("email")
                fields["email"] = redact(sv)
                fps.add(_fp(sv))
        elif _in(nk, _PHONE_KEYS) and _phone_like(sv):
            contact.add("phone")
            fields["phone"] = redact(sv)
            fps.add(_fp(sv))
        elif _in(nk, _ADDRESS_KEYS) and len(sv) >= 4 and _real_value(sv):
            contact.add("address")
            fields["address"] = redact(sv)
            fps.add(_fp(sv))
        elif _in(nk, _DOB_KEYS) and _DIGITS_RE.search(sv):
            contact.add("dob")
            fields["dob"] = redact(sv)
            fps.add(_fp(sv))
        elif _in(nk, _SSN_KEYS) and len(_DIGITS_RE.findall(sv)) >= 6 and _real_value(sv):
            contact.add("ssn")
            fields["ssn"] = redact(sv)
            fps.add(_fp(sv))
        elif _in(nk, _CARD_KEYS) and _luhn(sv):
            contact.add("card")
            fields["card"] = redact(sv)
            fps.add(_fp(sv))
        elif _in(nk, _NAME_KEYS) and len(sv) >= 2 and not sv.isdigit():
            has_name = True
            fields.setdefault("name", redact(sv))
            fps.add(_fp(sv))
        if _in(nk, _ID_KEYS) and isinstance(v, (int, str)) and len(sv) <= 64:
            ids.add(sv)
            if sv in ident.ids:
                own = True
    if not contact:
        return None
    if not has_name and "email" not in contact:
        return None
    contact_fps = set()
    for nk, k in keys.items():
        v = obj[k]
        if isinstance(v, (dict, list, bool)) or v is None:
            continue
        if not _in(nk, _NAME_KEYS) and not _in(nk, _ID_KEYS) and str(v).strip():
            fp = _fp(str(v).strip())
            if fp in fps:
                contact_fps.add(fp)
    return PersonRecord(where=path or "$", fields=fields, contact_kinds=contact,
                        fingerprints=fps, own=own, ids=ids, contact_fps=contact_fps)


def _secret_items_from(obj: dict, path: str) -> List[Item]:
    out = []
    for k, v in obj.items():
        nk = _norm_key(k)
        if isinstance(v, (dict, list)):
            continue
        if not _real_value(v):
            continue
        sv = str(v).strip()
        if _in(nk, _PASSWORD_KEYS):
            kind = password_kind(v)
            if kind:
                out.append(Item("secret", kind, redact(sv), f"{path}.{k}", _fp(sv), strong=True,
                                raw=sv))
        elif _in(nk, _SECRET_KEYS) and len(sv) >= 12 and not placeholder_secret(sv):
            out.append(Item("secret", "secret_value", redact(sv), f"{path}.{k}", _fp(sv), strong=True,
                            raw=sv))
        elif _in(nk, _IBAN_KEYS) and len(_DIGITS_RE.findall(sv)) >= 8:
            out.append(Item("person", "bank_account", redact(sv), f"{path}.{k}", _fp(sv), strong=False))
    return out


def analyze(text: str, identity: Optional[Identity] = None) -> Assessment:
    ident = identity or Identity()
    a = Assessment()
    if not text:
        return a
    text = text[:MAX_ANALYZE_CHARS]

    data = None
    stripped = text.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            data = json.loads(stripped)
            a.parsed_json = True
        except (ValueError, RecursionError):
            data = _ndjson(stripped)
            a.parsed_json = data is not None
    else:
        # an export endpoint (/api/users/export.csv) hands over the same
        # records as rows; read them as the objects they are
        data = _csv_records(stripped)
        a.parsed_json = data is not None

    if data is not None:
        def visit(obj: dict, path: str) -> None:
            rec = _person_from(obj, path, ident)
            if rec is not None:
                a.people.append(rec)
                if rec.own:
                    a.own_seen = True
            a.items.extend(_secret_items_from(obj, path))
        _walk(data, "$", visit, [MAX_NODES])
        # dedupe person records describing the same person twice
        seen: Set[frozenset] = set()
        uniq = []
        for p in a.people:
            key = frozenset(p.fingerprints)
            if key in seen:
                continue
            seen.add(key)
            uniq.append(p)
        a.people = uniq
    else:
        for m in EMAIL_RE.finditer(text):
            e = m.group(0)
            if personal_email(e):
                if ident.matches_value(e):
                    a.own_seen = True
                else:
                    a.text_emails.add(_fp(e))

    if ident.mentioned_in(text):
        a.own_seen = True

    # text-level secrets apply to JSON and non-JSON alike
    a.items.extend(text_secrets(text))
    for kind, rx in _TEXT_WEAK:
        for m in rx.finditer(text):
            v = m.group(0)
            a.items.append(Item("weak", kind, redact(v), "text", _fp(v), strong=False))

    # one secret matched by two rules (a JSON "password" key and a
    # connection string holding it) is one secret
    seen_items: Set[tuple] = set()
    uniq_items = []
    for i in a.items:
        key = (i.fingerprint, i.kind)
        if key in seen_items:
            continue
        seen_items.add(key)
        uniq_items.append(i)
    a.items = uniq_items
    return a


MAX_ROWS = 5000


def _ndjson(text: str) -> Optional[list]:
    """One JSON object per line (``application/x-ndjson``, log exports)."""
    rows = []
    for line in text.splitlines()[:MAX_ROWS]:
        line = line.strip()
        if not line:
            continue
        if line[:1] != "{":
            return None
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            return None
        rows.append(obj)
    return rows if len(rows) >= 2 else None


def _csv_records(text: str) -> Optional[list]:
    """CSV/TSV whose header row names a person column (a name key) and a
    contact column (email/phone/address/dob) -- anything else is not a
    table of people and is left to the plain-text path."""
    import csv
    import io
    lines = text.splitlines()
    if len(lines) < 2:
        return None
    header = lines[0]
    delim = max((",", ";", "\t", "|"), key=header.count)
    if header.count(delim) < 1:
        return None
    cols = [_norm_key(c.strip().strip('"')) for c in header.split(delim)]
    has_name = any(_in(c, _NAME_KEYS) for c in cols)
    has_contact = any(_in(c, s) for c in cols for s in (_EMAIL_KEYS, _PHONE_KEYS, _ADDRESS_KEYS,
                                                       _DOB_KEYS))
    if not (has_contact and (has_name or any(_in(c, _EMAIL_KEYS) for c in cols))):
        return None
    try:
        reader = csv.DictReader(io.StringIO("\n".join(lines[:MAX_ROWS + 1])), delimiter=delim)
        rows = [dict(r) for r in reader]
    except csv.Error:
        return None
    return rows or None


def text_secrets(text: str) -> List[Item]:
    """Every strong secret matched in raw text, placeholders filtered out.
    Used on response bodies and, by the engine, on every JavaScript source
    the run collected (bundle-secret)."""
    out: List[Item] = []
    text = (text or "")[:MAX_ANALYZE_CHARS]
    for kind, rx in _TEXT_SECRETS:
        for m in rx.finditer(text):
            v = m.group(0)
            if not _text_secret_ok(kind, v):
                continue
            out.append(Item("secret", kind, redact(v), "text", _fp(v), strong=True,
                            raw=v, offset=m.start()))
    if _AWS_ID_RE.search(text):
        for m in _AWS_SECRET_RE.finditer(text):
            v = m.group(1)
            if placeholder_secret(v):
                continue
            out.append(Item("secret", "aws_secret_key", redact(v), "text", _fp(v), strong=True,
                            raw=v, offset=m.start(1)))
    if TWILIO_SID_RE.search(text):
        for m in _TWILIO_TOKEN_RE.finditer(text):
            v = m.group(1)
            if placeholder_secret(v):
                continue
            out.append(Item("secret", "twilio_auth_token", redact(v), "text", _fp(v), strong=True,
                            raw=v, offset=m.start(1)))
    return out


def aws_key_ids(text: str) -> List[str]:
    """Long-term access key ids in ``text``, docs examples dropped."""
    seen: List[str] = []
    for m in _AWS_ID_RE.finditer(text or ""):
        v = m.group(0)
        if v.endswith("EXAMPLE") or v in seen:
            continue
        seen.append(v)
    return seen


def learn_identity(a: Assessment, ident: Identity) -> bool:
    """If a response is provably about the operator (exactly one person
    record, and it matches a known marker), remember its ids and contact
    values as the operator's own. Returns True if anything was learned."""
    own = [p for p in a.people if p.own]
    if len(own) != 1:
        return False
    before = len(ident.ids)
    ident.ids |= {i for i in own[0].ids if i}
    return len(ident.ids) != before
