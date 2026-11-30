#!/usr/bin/env python3
"""bugbro_brain.py - Bugbro's rule "brain": it picks follow-up checks from what
the earlier steps found. No AI model, no pip packages.

How it works:

  1. Sensors read the files that earlier steps wrote and turn them into
     *signals*: "WordPress on blog.example.com", "a JWT in a response",
     "an S3 bucket name in a JavaScript file". Reading files sends nothing.
  2. Every *rule* says which signal kinds it watches, its traffic tier
     (notes < light < active), its request limits, how it de-duplicates
     (per event, host, host:port, endpoint or domain) and how far from the
     scope a signal may be before the rule ignores it.
  3. The engine matches signals to rules and records a *decision* for every
     match with a reason: it ran, it reused an earlier answer, it was queued
     for a human, it needs approval (with a queue id), it was blocked by the
     scope check, it was over budget, or its host was paused. A rule's
     result can produce new signals, which go through the same loop again
     (at most MAX_ROUNDS rounds).

Safety is enforced here, not left to each rule:

  * A rule never gets network access of its own. It gets a Probe. The Probe
    only talks to the origin of the signal that triggered the rule, re-runs
    the scope check (bugbro.py passes ctx.traffic_ok: the ScopeGuard with DNS)
    for every request, allows POST only for active-tier rules, and enforces
    the rule's per-target cap, the run's request budget and the rate limit.
  * Scope distance is bookkeeping, never permission. A signal whose host the
    scope check accepts is distance 0. Names learned from it that are not in
    scope (third-party buckets, links to other sites, internal names leaked
    by NTLM) get distance 1 or more: they are reported, but rules default to
    max_distance 0, and every request still goes through the traffic check.
    A name is never treated as in scope because of the address it resolves to.
  * Circuit breakers: a host that answers 429, sends Retry-After or times out
    three times in a row is paused for the rest of the run. WAF/CDN hosts get
    a slower rate. A random-path baseline per host:port marks "catch-all"
    hosts, and path findings that match the baseline page are dropped.
  * This module imports no networking library. bugbro.py hands it a fetch
    function that already goes through the pinned scope guard.

The design borrows ideas (no code) from bbot's event-driven modules: rules
declare what they watch, events have type-specific identities and a scope
distance, and every signal remembers where it came from, so the summary can
say *why* each check ran or was skipped.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import shutil
import struct
import threading
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urljoin

from scope_guard import parse_url

TIERS = ("off", "notes", "light", "active")
TIER_RANK = {t: i for i, t in enumerate(TIERS)}
SEVERITIES = ("info", "low", "medium", "high")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
DEDUP_LEVELS = ("event", "host", "hostport", "endpoint", "domain")
MAX_ROUNDS = 3
DEFAULT_BUDGET = 250
STATE_VERSION = 1
PAUSE_AFTER_TIMEOUTS = 3
MAX_BODY_TEXT = 300_000
SCAN_BODY_MAX = 65_536  # scan_body looks at the first 64 KB: enough for error pages, and bounded

# What each decision "action" means, for people reading the summary.
ACTION_TEXT = {
    "ran": "ran",
    "reused": "reused an earlier result (no new request)",
    "queued": "queued for a human (Bugbro does not run this itself)",
    "needs_approval": "needs approval: the rule's tier is above this run's ceiling",
    "blocked_scope": "blocked: the host failed the scope check",
    "over_budget": "skipped: the request budget is used up",
    "skipped_host": "skipped: the host was paused (rate limited or not answering)",
    "skipped_limit": "skipped: the rule's target limit was reached",
    "error": "error inside the rule (nothing else affected)",
}
# Decisions that a later --resume may try again (everything else is final for this run).
RETRYABLE = {"needs_approval", "blocked_scope", "over_budget", "skipped_host"}


def _worse(a: str, b: str) -> str:
    return a if SEV_RANK.get(a, 0) >= SEV_RANK.get(b, 0) else b


def token_label(token: str) -> str:
    """Short, non-secret name for a token: never print a whole JWT in a summary."""
    return f"JWT {token[:10]}...#{hashlib.sha256(token.encode()).hexdigest()[:8]}"


# ============================================================================
# URL helpers (strict parser from scope_guard: same host every client connects to)
# ============================================================================

def split_url(url: str) -> Optional[Tuple[str, str, str]]:
    """(origin, host, path?query) or None when the URL is not a clean http(s) URL."""
    try:
        scheme, host, port, path = parse_url(url)
    except ValueError:
        return None
    hostpart = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{hostpart}" + ("" if port == default else f":{port}"), host, path


def endpoint_of(url: str) -> str:
    """origin + path, without query string or fragment (an endpoint's identity)."""
    p = split_url(url.split("#", 1)[0])
    if not p:
        return ""
    origin, _, path = p
    return origin + path.split("?", 1)[0]


def hostport_of(origin_or_url: str) -> str:
    try:
        _, host, port, _ = parse_url(origin_or_url if "/" in origin_or_url.split("://", 1)[-1]
                                     else origin_or_url + "/")
    except ValueError:
        return ""
    return f"{host}:{port}"


def domain_of(host: str) -> str:
    """Last two labels. A rough 'registrable domain' (no public-suffix list), good enough for dedup."""
    parts = [p for p in (host or "").split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


# ============================================================================
# Data types
# ============================================================================

URL_KINDS = {"graphql_endpoint", "login_form", "url", "url_dir"}


@dataclass(frozen=True)
class Signal:
    """Something Bugbro saw that may deserve a follow-up check (bbot calls these events)."""
    kind: str            # "tech:wordpress", "graphql_endpoint", "jwt", "bucket", "finding:stack_trace", ...
    value: str           # what was seen: an origin, a URL, a token, "s3:bucket-name", a host name
    source: str          # where it was seen, e.g. "04_visual: subdomains/httpx_profile.txt"
    host: str = ""       # host it belongs to ("" = none)
    origin: str = ""     # scheme://host[:port] that follow-ups may contact ("" = none)
    path: str = ""       # where on that origin to look (default "/")
    parent: str = ""     # id of the decision that produced this signal (chains)
    distance: int = 0    # 0 = in scope; 1+ = learned from in-scope data but not itself in scope
    note: str = ""       # short evidence, e.g. "Java stack trace"

    @property
    def key(self) -> Tuple[str, str]:
        return (self.kind, signal_identity(self))

    def shown(self, n: int = 90) -> str:
        v = token_label(self.value) if self.kind == "jwt" else self.value
        return v if len(v) <= n else v[: n - 3] + "..."


def signal_identity(s: Signal) -> str:
    """Type-specific identity: URLs without their query, tech/status/service as host:port:name,
    findings as name + endpoint. Two signals with the same identity are the same event."""
    if s.kind in URL_KINDS:
        return endpoint_of(s.value) or s.value
    if s.kind.startswith(("tech:", "status:", "service:")) or s.kind == "web":
        hp = hostport_of(s.origin) if s.origin else s.value
        return f"{hp}:{s.kind.split(':', 1)[-1]}"
    if s.kind.startswith("finding:"):
        return f"{s.kind[8:]}|{endpoint_of(s.value) or s.value}"
    if s.kind == "jwt":  # never keep a whole token as a key: keys end up in decisions.jsonl and state
        return "jwt#" + hashlib.sha256(s.value.encode()).hexdigest()[:20]
    return s.value


@dataclass
class Response:
    status: int
    headers: Dict[str, str] = field(default_factory=dict)  # lower-case names
    body: bytes = b""
    error: Optional[str] = None
    url: str = ""
    catch_all: bool = False   # looks like the host's answer to a random path (the baseline)
    repeat: bool = False      # same body as another path on this host:port
    analyzed: bool = False    # the rule already looked at the body itself

    @property
    def text(self) -> str:
        return (self.body or b"")[:MAX_BODY_TEXT].decode("utf-8", "replace")

    @property
    def usable(self) -> bool:
        """A real 2xx answer for this path (not the host's catch-all page)."""
        return 200 <= self.status < 300 and not self.catch_all

    def json(self) -> Any:
        try:
            return json.loads(self.text)
        except ValueError:
            return None


@dataclass
class Outcome:
    """What a rule's check reports back."""
    results: List[str] = field(default_factory=list)    # what it found, one short line each
    severity: str = "info"                               # info | low | medium | high
    manual: List[str] = field(default_factory=list)     # ideas for a human to test by hand
    signals: List[Signal] = field(default_factory=list)  # new signals (they get their own decisions)
    reused: bool = False                                 # answered from earlier output, no request
    queued: bool = False                                 # handed to a human: Bugbro will not run it
    command: str = ""                                    # for queued work: what a human could run


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    watches: Tuple[str, ...]           # signal kinds; "finding:*" style prefixes allowed
    tier: str                          # notes (no traffic) | light (GET/HEAD) | active (may POST)
    why: str                           # one line: why this follow-up makes sense
    check: Callable[["Signal", "Probe", "Facts"], Outcome]
    max_requests: int = 0              # requests per target (0 for notes rules)
    max_targets: int = 10              # how many targets this rule may handle per run
    per: str = "event"                 # dedup level: event | host | hostport | endpoint | domain
    accepts: Optional[Callable[[Signal], bool]] = None
    max_distance: int = 0              # ignore signals further than this from the scope
    path_checks: bool = False          # compare answers with the host's random-path baseline

    def matches(self, kind: str) -> bool:
        return any(kind == w or (w.endswith("*") and kind.startswith(w[:-1])) for w in self.watches)

    def target_key(self, sig: Signal) -> str:
        if self.per == "host" and sig.host:
            return sig.host
        if self.per == "hostport" and sig.origin:
            return hostport_of(sig.origin)
        if self.per == "endpoint":
            return endpoint_of(sig.value) or (sig.origin + (sig.path or "/") if sig.origin else signal_identity(sig))
        if self.per == "domain" and sig.host:
            return domain_of(sig.host)
        return signal_identity(sig)


@dataclass
class Decision:
    id: str
    rule: str
    title: str
    tier: str
    action: str
    signal: str                 # signal kind
    seen: str                   # what was seen (tokens shown as a short label)
    source: str                 # where it was seen
    target: str                 # what the rule looked at
    why: str                    # why the rule exists (the rule's own sentence)
    reason: str = ""            # why THIS decision came out this way
    key: str = ""               # the rule's dedup key for this target
    distance: int = 0
    queue_id: str = ""          # q1, q2, ... for work that needs approval or a human
    requests: List[str] = field(default_factory=list)   # "GET https://x/y -> 200"
    results: List[str] = field(default_factory=list)
    severity: str = "info"
    manual: List[str] = field(default_factory=list)
    parent: str = ""

    def sent(self) -> int:
        return len([r for r in self.requests if not r.startswith("REFUSED")])

    def line(self) -> str:
        head = f"{self.signal} {self.seen} ({self.source}) -> {self.rule}"
        if self.action in ("ran", "reused", "queued"):
            res = self.results[0] if self.results else "nothing found"
            more = f" (+{len(self.results) - 1} more)" if len(self.results) > 1 else ""
            cost = "no request" if self.tier == "notes" else f"{self.sent()} request(s)"
            if self.action == "reused":
                cost = "reused earlier result"
            if self.action == "queued":
                cost = f"queued as {self.queue_id}"
            return f"{head}: {cost} -> {res}{more}"
        return f"{head}: {self.reason or ACTION_TEXT.get(self.action, self.action)}"

    def event(self) -> dict:
        return {"id": self.id, "rule": self.rule, "title": self.title, "tier": self.tier, "action": self.action,
                "signal": self.signal, "seen": self.seen[:200], "source": self.source[:200],
                "target": self.target[:300], "why": self.why[:300], "reason": self.reason[:300],
                "queue_id": self.queue_id, "distance": self.distance, "requests": self.sent(),
                "severity": self.severity, "result": (self.results[0] if self.results else "")[:300],
                "results": len(self.results), "parent": self.parent}


# ============================================================================
# Facts: read-only view of what earlier steps wrote (no traffic)
# ============================================================================

class Facts:
    def __init__(self, workdir: Optional[Path]):
        self.workdir = Path(workdir) if workdir else None
        self._cache: Dict[str, List[str]] = {}

    def lines(self, rel: str, limit: int = 200_000) -> List[str]:
        if rel in self._cache:
            return self._cache[rel]
        out: List[str] = []
        p = self.workdir / rel if self.workdir else None
        if p is not None and p.is_file():
            with open(p, encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    ln = ln.strip()
                    if ln:
                        out.append(ln)
                        if len(out) >= limit:
                            break
        self._cache[rel] = out
        return out

    def json(self, rel: str) -> Any:
        p = self.workdir / rel if self.workdir else None
        if p is None or not p.is_file():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except ValueError:
            return None

    def graphql_checked(self) -> Dict[str, bool]:
        """Endpoints 10_tierA already sent an introspection query to: endpoint -> enabled?"""
        out: Dict[str, bool] = {}
        for ln in self.lines("graphql/notes.txt"):
            url, _, verdict = ln.rpartition(": ")
            ep = endpoint_of(url)
            if ep:
                out[ep] = "INTROSPECTION-ENABLED" in verdict
        return out


# ============================================================================
# Body analysis (bbot's "consume HTTP responses" idea): listings, stack traces,
# serialized objects. Used on every probe response and by bugbro.py steps 08/09.
# ============================================================================

LISTING_RE = re.compile(r"<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /|\[To Parent Directory\]",
                        re.I)
STACK_TRACE_PATTERNS = (
    ("Java", re.compile(r"(?:Exception|Error)\b[^\n]{0,300}\n[ \t]{0,40}at [A-Za-z_$][\w$]{0,100}(?:\.[\w$<>]{1,100}){1,30}\(")),
    (".NET", re.compile(r"Server Error in '[^']{0,200}' Application|\bat System\.[\w.`]+\(|System\.\w+Exception:")),
    ("Python", re.compile(r"Traceback \(most recent call last\):")),
    ("PHP", re.compile(r"(?:Fatal error|Uncaught [\w\\]{1,200})[^\n]{0,300} in /[^\n]{1,300} on line \d+|Stack trace:[ \t]{0,10}\n?#0 ")),
    ("Node.js", re.compile(r"\n[ \t]{1,40}at [\w.<>$]{1,200} \((?:/|[A-Z]:\\)[^)\n]{1,300}:\d+:\d+\)")),
    ("Django debug page", re.compile(r"You're seeing this error because you have <code>DEBUG = True</code>")),
    ("Rails", re.compile(r"ActionController::RoutingError|ActiveRecord::\w+Error")),
)
SERIALIZED_PATTERNS = (
    ("java_serialized", "a serialized Java object (rO0AB...)",
     re.compile(r"(?<![A-Za-z0-9+/])rO0AB[A-Za-z0-9+/=]{12,}|\baced0005[0-9a-fA-F]{8,}")),
    ("dotnet_serialized", "a .NET BinaryFormatter blob (AAEAAAD/////...)",
     re.compile(r"AAEAAAD/////[A-Za-z0-9+/=]{12,}")),
    ("viewstate_unencrypted", "an unencrypted ASP.NET ViewState (/wE...)",
     re.compile(r'name="__VIEWSTATE"[^>]{0,200}value="/wE[A-Za-z0-9+/=]{8,}', re.I)),
)
FINDING_SEVERITY = {"dir_listing": "low", "stack_trace": "low", "java_serialized": "medium",
                    "dotnet_serialized": "medium", "viewstate_unencrypted": "low"}
_HREF_RE = re.compile(r"""href\s*=\s*["']([^"'#<>\s]+)["']""", re.I)


def scan_body(text: str, url: str = "") -> Tuple[List[Tuple[str, str]], List[str]]:
    """([(finding_name, detail)], [links]) for one response body. Links are only
    returned for directory listings (they are the listing's entries)."""
    text = text[:SCAN_BODY_MAX]
    found: List[Tuple[str, str]] = []
    links: List[str] = []
    if LISTING_RE.search(text):
        for href in _HREF_RE.findall(text):
            if href.startswith(("?", "../", "/?")) or href in ("/", "./") or href.lower().startswith(("javascript:", "mailto:")):
                continue
            full = urljoin(url, href) if url else href
            if full.lower().startswith(("http://", "https://")) and full not in links and full.rstrip("/") != url.rstrip("/"):
                links.append(full)
            if len(links) >= 100:
                break
        found.append(("dir_listing", f"directory listing with {len(links)} entr{'y' if len(links) == 1 else 'ies'}"))
    for lang, pat in STACK_TRACE_PATTERNS:
        if pat.search(text):
            found.append(("stack_trace", f"{lang} stack trace or debug page"))
            break
    for name, detail, pat in SERIALIZED_PATTERNS:
        if pat.search(text):
            found.append((name, detail))
    return found, links


# ============================================================================
# Parameter routing (HUNT-style idea, own word lists): send each URL only to the
# checks its parameter names suggest, instead of fuzzing every parameter with everything.
# ============================================================================

PARAM_CLASSES: Dict[str, Set[str]] = {
    "redirect": {"redirect", "redirect_uri", "redirect_url", "redirecturl", "redir", "next", "return", "return_to",
                 "returnto", "return_url", "returnurl", "goto", "continue", "dest", "destination", "forward", "out",
                 "to", "target", "rurl", "success_url", "callback_url", "url", "back", "backurl", "exit"},
    "ssrf": {"url", "uri", "link", "src", "source", "dest", "destination", "callback", "webhook", "host", "domain",
             "site", "server", "proxy", "fetch", "feed", "image", "image_url", "img", "img_url", "avatar",
             "load_url", "remote", "endpoint", "api", "uri_path", "preview", "redirect", "redirect_uri", "next",
             "target", "path_url", "open", "reference", "ref_url", "html", "pdf_url"},
    "lfi": {"file", "filename", "file_name", "filepath", "path", "doc", "document", "page", "include", "inc",
            "template", "tpl", "folder", "dir", "directory", "lang", "language", "locale", "view", "style",
            "layout", "download", "read", "load", "pdf", "conf", "config", "log", "module", "theme"},
    "idor": {"id", "uid", "user", "user_id", "userid", "account", "account_id", "accountid", "order", "order_id",
             "orderid", "invoice", "invoice_id", "doc_id", "profile", "profile_id", "pid", "customer",
             "customer_id", "member", "member_id", "no", "number", "ticket", "ticket_id", "report_id", "group_id"},
    "rce": {"cmd", "command", "exec", "execute", "run", "ping", "daemon", "process", "shell", "cli", "func",
            "function", "eval", "code", "payload", "arg", "args", "option", "ip", "query_cmd", "job"},
    "sqli": {"id", "q", "s", "search", "query", "keyword", "keywords", "term", "page", "sort", "sortby", "order",
             "orderby", "filter", "category", "cat", "item", "item_id", "product", "product_id", "where",
             "column", "field", "table", "select", "limit", "offset", "year", "month", "type", "name", "user"},
}
PARAM_CLASS_TEXT = {
    "redirect": "open redirect", "ssrf": "SSRF", "lfi": "file inclusion / path traversal",
    "idor": "IDOR (other users' objects)", "rce": "command injection", "sqli": "SQL / NoSQL injection",
}


def param_classes(name: str) -> Set[str]:
    n = (name or "").strip().lower()
    out = {c for c, names in PARAM_CLASSES.items() if n in names}
    if n.endswith(("_id", "id")) and len(n) > 2 and n not in ("uuid", "guid", "paid", "valid", "void", "android"):
        out.add("idor")
    return out


def fuzzed_param(fuzz_url: str) -> str:
    """The name of the parameter that holds FUZZ in a fuzz.txt line ('' if none)."""
    q = fuzz_url.split("?", 1)[1] if "?" in fuzz_url else ""
    for part in q.split("&"):
        k, _, v = part.partition("=")
        if v == "FUZZ":
            return k
    return ""


def route_params(fuzz_urls: Iterable[str]) -> Dict[str, List[str]]:
    """{class: [fuzz URLs whose FUZZ parameter belongs to that class]} (no traffic)."""
    out: Dict[str, List[str]] = {c: [] for c in PARAM_CLASSES}
    for u in fuzz_urls:
        for c in param_classes(fuzzed_param(u)):
            if u not in out[c]:
                out[c].append(u)
    return out


# ============================================================================
# Host tags from the httpx profile: WAF/CDN, used by bugbro.py steps 05/06 too
# ============================================================================

WAF_MARKERS = ("cloudflare", "akamai", "imperva", "incapsula", "sucuri", "aws waf", "amazon cloudfront", "cloudfront",
               "fastly", "f5 big-ip", "big-ip", "barracuda", "fortiweb", "azure front door", "stackpath", "edgecast",
               "ddos-guard", "radware", "wallarm", "reblaze", "akamaighost")


def _profile_lines(facts: Facts) -> List[Tuple[str, str, Set[str]]]:
    """(url, rest_lowercase, bracket_items) for every httpx profile line."""
    out = []
    for ln in facts.lines("subdomains/httpx_profile.txt"):
        ln = _ANSI.sub("", ln)
        m = _URL_RE.match(ln)
        if not m:
            continue
        rest = ln[m.end():].lower()
        items = {i.strip() for grp in _BRACKETS.findall(rest) for i in grp.split(",")}
        out.append((m.group(0), rest, items))
    return out


def collect_host_tags(workdir: Path) -> Dict[str, Set[str]]:
    """{host: {"waf", "waf:<name>"}} from the httpx profile (no traffic)."""
    tags: Dict[str, Set[str]] = {}
    for url, rest, _ in _profile_lines(Facts(workdir)):
        p = split_url(url)
        if not p:
            continue
        hit = next((w for w in WAF_MARKERS if w in rest), None)
        if hit:
            tags.setdefault(p[1], set()).update({"waf", f"waf:{hit.replace(' ', '-')}"})
    return tags


# ============================================================================
# Sensors: turn earlier output files into signals
# ============================================================================

# file -> the step that writes it (shown as the signal's "source")
SOURCE_STEP = {
    "subdomains/httpx_profile.txt": "04_visual",
    "subdomains/subdomains_alive.txt": "03_liveness",
    "port_scanning/naabu.txt": "05_ports",
    "port_scanning/rustscan.txt": "05_ports",
    "directories.txt": "06_dirs",
    "parameter_files/all_parameters.txt": "07_params/08_enrich",
    "secrets_grep/findings.json": "08_enrich",
    "secrets_grep/body_findings.json": "08_enrich",
    "regex/secrets_hits.json": "09_regex",
    "regex/body_findings.json": "09_regex",
    "fuzz.txt": "09_regex",
    "jwt_tokens.txt": "10_tierA",
    "graphql/notes.txt": "10_tierA",
    "nuclei_findings.txt": "13_takeover",
}

_URL_RE = re.compile(r"https?://[^\s\"'<>`]+", re.I)
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*")
_WP_PATH = re.compile(r"/wp-(?:content|includes|json|admin)/|/wp-login\.php|/xmlrpc\.php", re.I)
_GRAPHQL_PATH = re.compile(r"/(?:graphql|graphiql)(?:/|$)", re.I)
_ACTUATOR_PATH = re.compile(r"/actuator(?:/|$)", re.I)
_LOGIN_PATH = re.compile(
    r"/(?:login|log-in|log_in|signin|sign-in|sign_in|logon|wp-login\.php)(?:\.(?:php|aspx?|jsp|html?|do|action))?/?$",
    re.I)
_BRACKETS = re.compile(r"\[([^\[\]]*)\]")
_ANSI = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")

_BUCKET_NAME = r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]"
# (provider, pattern, style): "uri" = s3:// or gs:// (no host to contact), "vhost" = the bucket is the
# host name, "path" = the bucket is the first path segment, "azure" = account host + optional container.
BUCKET_PATTERNS = (
    ("s3", re.compile(r"\bs3://(%s)" % _BUCKET_NAME, re.I), "uri"),
    ("s3", re.compile(r"https?://(%s)\.s3(?:[.-](?:dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com" % _BUCKET_NAME, re.I), "vhost"),
    ("s3", re.compile(r"https?://s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/(%s)" % _BUCKET_NAME, re.I), "path"),
    ("gcs", re.compile(r"\bgs://(%s)" % _BUCKET_NAME, re.I), "uri"),
    ("gcs", re.compile(r"https?://storage\.googleapis\.com/(%s)" % _BUCKET_NAME, re.I), "path"),
    ("gcs", re.compile(r"https?://(%s)\.storage\.googleapis\.com" % _BUCKET_NAME, re.I), "vhost"),
    ("azure", re.compile(r"https?://([a-z0-9]{3,24})\.blob\.core\.windows\.net(?:/([a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?))?",
                         re.I), "azure"),
)
# Server / tech names that mean "this in-scope name is served by cloud storage".
CLOUD_STORAGE_MARKERS = ("amazons3", "amazon s3", "windows-azure-blob", "google cloud storage")
IIS_MARKERS = ("microsoft-iis", "iis", "asp.net", "microsoft asp.net")
SERVICE_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 445: "SMB", 1433: "MS SQL", 1521: "Oracle DB", 2375: "Docker API",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5984: "CouchDB", 6379: "Redis", 9200: "Elasticsearch",
    9300: "Elasticsearch (transport)", 11211: "Memcached", 27017: "MongoDB",
}


def bucket_refs(text: str) -> List[Tuple[str, str, str, str]]:
    """[(provider, name, url, path)] for every bucket reference in text. url is the
    host to contact ("" for s3:// / gs:// forms) and path is where the bucket lives on it."""
    out = []
    for provider, pat, style in BUCKET_PATTERNS:
        for m in pat.finditer(text):
            name = m.group(1).lower()
            url, path = "", "/"
            if style == "vhost":
                url = m.group(0)
            elif style == "path":
                url, path = m.group(0).rsplit("/", 1)[0], f"/{name}/"
            elif style == "azure":
                url = m.group(0).split(".net", 1)[0] + ".net"
                if m.group(2):
                    path = f"/{m.group(2).lower()}?restype=container&comp=list"
                    name = f"{name}/{m.group(2).lower()}"
            out.append((provider, name, url, path))
    return out


class _Collector:
    """Builds signals. in_scope is the NAME check (no DNS): it decides distance only."""

    def __init__(self, in_scope: Callable[[str], bool]):
        self.in_scope = in_scope
        self.found: Dict[Tuple[str, str], Signal] = {}

    def dist(self, host: str, base: int = 0) -> int:
        return 0 if host and self.in_scope(host) else base + 1

    def add(self, sig: Signal) -> None:
        self.found.setdefault(sig.key, sig)

    def host_signal(self, kind: str, url: str, source: str, base: int = 0, note: str = "") -> None:
        p = split_url(url)
        if p:
            self.add(Signal(kind, p[0], source, host=p[1], origin=p[0], distance=self.dist(p[1], base), note=note))

    def url_signal(self, kind: str, url: str, source: str, base: int = 0) -> None:
        ep = endpoint_of(url)
        p = split_url(ep) if ep else None
        if p:
            self.add(Signal(kind, ep, source, host=p[1], origin=p[0], path=p[2], distance=self.dist(p[1], base)))

    def bucket_signals(self, text: str, source: str, base: int = 0) -> None:
        for provider, name, url, path in bucket_refs(text):
            p = split_url(url) if url else None
            if p and self.in_scope(p[1]):  # only when the scope itself covers the bucket's host
                self.add(Signal("bucket", f"{provider}:{name}", source, host=p[1], origin=p[0], path=path))
            else:  # outside scope (the usual case): reported at distance 1, never contacted
                self.add(Signal("bucket", f"{provider}:{name}", source, host=p[1] if p else "",
                                distance=base + 1))

    def jwt_signals(self, text: str, source: str, base: int = 0) -> None:
        for tok in _JWT_RE.findall(text):
            self.add(Signal("jwt", tok, source, distance=base))

    def url_line(self, url: str, source: str, base: int = 0) -> None:
        """Classify one URL into the signals it implies (WordPress path, GraphQL, login, ...)."""
        p = split_url(url.split("#", 1)[0])
        if not p:
            return
        path = p[2].split("?", 1)[0]
        if _WP_PATH.search(path):
            self.host_signal("tech:wordpress", url, source, base)
        if _GRAPHQL_PATH.search(path):
            self.url_signal("graphql_endpoint", url, source, base)
        if _ACTUATOR_PATH.search(path):
            self.host_signal("tech:spring", url, source, base)
        if _LOGIN_PATH.search(path):
            self.url_signal("login_form", url, source, base)
        if path.endswith("/") and path != "/":
            self.url_signal("url_dir", url, source, base)
        if "eyJ" in url:
            self.jwt_signals(url, source, base)
        if "amazonaws.com" in url or "googleapis.com" in url or "windows.net" in url or "s3://" in url:
            self.bucket_signals(url, source, base)


def classify_url(url: str, source: str, in_scope: Callable[[str], bool], base: int = 0) -> List[Signal]:
    c = _Collector(in_scope)
    c.url_line(url, source, base)
    return list(c.found.values())


def collect_signals(workdir: Path, in_scope: Callable[[str], bool]) -> List[Signal]:
    """Read earlier output files and return the signals found in them (no traffic).
    Out-of-scope names are kept with distance >= 1 so the report can mention them."""
    facts = Facts(workdir)
    c = _Collector(in_scope)

    def src(rel: str) -> str:
        return f"{SOURCE_STEP.get(rel, '?')}: {rel}"

    # httpx -status-code -title -tech-detect -server profile lines
    rel = "subdomains/httpx_profile.txt"
    for url, rest, items in _profile_lines(facts):
        if re.search(r"\bwordpress\b", rest):
            c.host_signal("tech:wordpress", url, src(rel))
        if items & {"spring", "spring boot", "spring framework"} or "whitelabel error page" in rest:
            c.host_signal("tech:spring", url, src(rel))
        if any(mk in rest for mk in CLOUD_STORAGE_MARKERS):
            c.host_signal("tech:cloud-storage", url, src(rel))
        if items & set(IIS_MARKERS) or "microsoft-iis" in rest:
            c.host_signal("tech:iis", url, src(rel))
        if "401" in items:
            c.host_signal("status:401", url, src(rel))

    rel = "subdomains/subdomains_alive.txt"
    for ln in facts.lines(rel):
        for url in _URL_RE.findall(ln):
            c.host_signal("web", url, src(rel))
            c.url_line(url, src(rel))

    # URL lists (feroxbuster lines have the URL at the end)
    for rel in ("directories.txt", "parameter_files/all_parameters.txt"):
        for ln in facts.lines(rel):
            for url in _URL_RE.findall(ln):
                c.url_line(url, src(rel))

    # open ports: naabu "host:port", rustscan "Open host:port"
    for rel in ("port_scanning/naabu.txt", "port_scanning/rustscan.txt"):
        for ln in facts.lines(rel):
            m = re.search(r"([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\]):(\d{1,5})\s*$", ln)
            if not m or int(m.group(2)) not in SERVICE_PORTS:
                continue
            host, port = m.group(1).strip("[]").lower(), int(m.group(2))
            name = SERVICE_PORTS[port]
            c.add(Signal(f"service:{port}", f"{host}:{port}", src(rel), host=host, distance=c.dist(host), note=name))

    # secret-shape matches and body findings taken from in-scope response bodies
    for rel in ("regex/secrets_hits.json", "secrets_grep/findings.json"):
        data = facts.json(rel)
        if not isinstance(data, dict):
            continue
        for tok in data.get("jwt_like", []) or []:
            if isinstance(tok, str):
                c.jwt_signals(tok, src(rel))
        for k in ("s3_bucket_url", "gcs_bucket_url", "azure_blob_url"):
            for ref in data.get(k, []) or []:
                if isinstance(ref, str):
                    c.bucket_signals(ref, src(rel))
    for rel in ("regex/body_findings.json", "secrets_grep/body_findings.json"):
        data = facts.json(rel)
        if not isinstance(data, dict):
            continue
        for name, items in data.items():
            if name not in FINDING_SEVERITY or not isinstance(items, list):
                continue
            for it in items[:200]:
                if isinstance(it, dict) and isinstance(it.get("url"), str):
                    p = split_url(it["url"])
                    if p:
                        c.add(Signal(f"finding:{name}", it["url"], src(rel), host=p[1], origin=p[0], path=p[2],
                                     distance=c.dist(p[1]), note=str(it.get("detail", ""))[:200]))
                        if name == "dir_listing":
                            for link in it.get("links", [])[:100] if isinstance(it.get("links"), list) else []:
                                if isinstance(link, str):
                                    c.url_line(link, f"listing at {it['url']}")
                                    lp = split_url(link)
                                    if lp and not c.in_scope(lp[1]):
                                        c.add(Signal("url", link, f"listing at {it['url']}", host=lp[1],
                                                     origin=lp[0], distance=1))

    rel = "jwt_tokens.txt"
    for ln in facts.lines(rel):
        c.jwt_signals(ln, src(rel))

    rel = "graphql/notes.txt"
    for ln in facts.lines(rel):
        url = ln.rpartition(": ")[0]
        if url:
            c.url_signal("graphql_endpoint", url, src(rel))

    # parameter routing: one signal per class, with a count and examples
    rel = "fuzz.txt"
    routes = route_params(facts.lines(rel))
    for cls, urls in routes.items():
        if urls:
            names = sorted({fuzzed_param(u) for u in urls})
            c.add(Signal(f"params:{cls}", cls, src(rel),
                         note=f"{len(urls)} URL(s); parameters: {', '.join(names[:8])}; e.g. {urls[0][:150]}"))

    # nuclei lines: "[template-id] [http] [info] https://host/path ..."
    rel = "nuclei_findings.txt"
    for ln in facts.lines(rel):
        low = _ANSI.sub("", ln).lower()
        urls = _URL_RE.findall(ln)
        if not urls:
            continue
        tid = low.split("]", 1)[0]
        if "wordpress" in tid or tid.startswith("[wp-"):
            c.host_signal("tech:wordpress", urls[0], src(rel))
        if "springboot" in tid or "actuator" in tid:
            c.host_signal("tech:spring", urls[0], src(rel))
        if "graphql" in tid:
            c.url_signal("graphql_endpoint", urls[0], src(rel))
        if "iis" in tid or "aspnet" in tid:
            c.host_signal("tech:iis", urls[0], src(rel))

    return list(c.found.values())


# ============================================================================
# Probe: the only way a rule can reach the network
# ============================================================================

class Probe:
    def __init__(self, brain: "Brain", rule: Rule, sig: Signal, log: List[str]):
        self._brain = brain
        self.rule = rule
        self.origin = sig.origin
        self.host = sig.host
        self.sent = 0
        self.responses: List[Response] = []
        self._log = log

    def url(self, path_or_url: str) -> str:
        if path_or_url.lower().startswith(("http://", "https://")):
            return path_or_url
        return self.origin.rstrip("/") + "/" + path_or_url.lstrip("/")

    def get(self, path_or_url: str = "/", headers: Optional[dict] = None) -> Response:
        return self._send("GET", self.url(path_or_url), headers or {}, None)

    def post_json(self, path_or_url: str, payload: Any) -> Response:
        return self._send("POST", self.url(path_or_url), {"Content-Type": "application/json"},
                          json.dumps(payload).encode())

    def _refuse(self, method: str, url: str, why: str) -> Response:
        self._log.append(f"REFUSED {method} {url[:300]}: {why}")
        return Response(0, {}, b"", error=f"refused: {why}", url=url)

    def _send(self, method: str, url: str, headers: dict, data: Optional[bytes]) -> Response:
        b, rule = self._brain, self.rule
        if TIER_RANK[rule.tier] < TIER_RANK["light"]:
            return self._refuse(method, url, "this rule only writes notes; it may not send requests")
        if TIER_RANK[rule.tier] > TIER_RANK[b.max_tier]:
            return self._refuse(method, url, f"rule tier {rule.tier} is above this run's ceiling {b.max_tier}")
        if method not in ("GET", "HEAD") and rule.tier != "active":
            return self._refuse(method, url, f"{method} needs an active-tier rule")
        p = split_url(url)
        if not p or not self.origin or p[0] != self.origin:
            return self._refuse(method, url, "a rule may only contact the origin of its own signal")
        paused = b.paused(p[1])
        if paused:
            return self._refuse(method, url, f"host paused for this run: {paused}")
        if not b.scope_ok(p[1]):
            b._blocked(url, "refused by the scope check")
            return self._refuse(method, url, "refused by the scope check")
        if self.sent >= rule.max_requests:
            return self._refuse(method, url, f"rule limit of {rule.max_requests} request(s) per target reached")
        if rule.path_checks:
            b._ensure_baseline(self.origin, p[1], self._log)
        if not b._take_budget():
            return self._refuse(method, url, "the run's request budget is used up")
        self.sent += 1
        r = b._fetch(method, url, p[1], headers, data)
        self._log.append(f"{method} {url[:300]} -> {r.status or (r.error or 'error')[:80]}"
                         + (" (catch-all page)" if r.catch_all else ""))
        self.responses.append(r)
        return r


# ============================================================================
# Engine
# ============================================================================

class Brain:
    def __init__(self, rules: Iterable[Rule], max_tier: str = "light",
                 fetch: Optional[Callable[[str, str, dict, Optional[bytes]], Response]] = None,
                 scope_ok: Optional[Callable[[str], bool]] = None,
                 in_scope: Optional[Callable[[str], bool]] = None,
                 budget: int = DEFAULT_BUDGET, rate: Optional[float] = None,
                 facts: Optional[Facts] = None,
                 on_decision: Optional[Callable[[Decision], None]] = None,
                 on_blocked: Optional[Callable[[str, str], None]] = None,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 should_stop: Optional[Callable[[], bool]] = None,
                 host_tags: Optional[Dict[str, Set[str]]] = None,
                 host_paused: Optional[Callable[[str], Optional[str]]] = None,
                 random_path: Optional[Callable[[], str]] = None):
        if max_tier not in TIERS:
            raise ValueError(f"max_tier must be one of {TIERS}")
        self.rules = list(rules)
        self.max_tier = max_tier
        self.fetch = fetch or (lambda *a: Response(0, {}, b"", error="no fetch function"))
        self.scope_ok = scope_ok or (lambda host: False)    # traffic check (DNS): fail closed
        self.in_scope = in_scope or self.scope_ok           # name check: decides distance only
        self.budget = max(0, int(budget))
        self.rate = float(rate) if rate else None
        self.facts = facts or Facts(None)
        self.on_decision = on_decision
        self.on_blocked = on_blocked
        self._clock, self._sleep = clock, sleep
        self.should_stop = should_stop or (lambda: False)  # e.g. the step's timeout was hit
        self.host_tags: Dict[str, Set[str]] = {h: set(t) for h, t in (host_tags or {}).items()}
        self._external_pause = host_paused or (lambda host: None)
        self._random_path = random_path or (lambda: "/bugbro-baseline-" + secrets.token_hex(6))
        self._lock = threading.Lock()
        self._last_request: Optional[float] = None
        self._last_by_host: Dict[str, float] = {}
        self.stopped = False
        self.spent = 0
        self.signals: List[Signal] = []
        self.decisions: List[Decision] = []
        self.queue: List[dict] = []
        self.leftover = 0
        self._done: Set[Tuple[str, str]] = set()       # decided in this run (any verdict)
        self._completed: Set[Tuple[str, str]] = set()  # final verdicts: kept across --resume
        self._targets: Dict[str, int] = {}
        self._limit_decision: Dict[str, Decision] = {}
        self._paused: Dict[str, str] = {}
        self._timeouts: Dict[str, int] = {}
        self._baseline: Dict[str, dict] = {}           # host:port -> {"status", "hash", "length"}
        self._bodies: Dict[str, Dict[str, str]] = {}   # host:port -> {body hash: first path}
        self._n = 0

    # -- shared state used by every probe --------------------------------------------
    def paused(self, host: str) -> Optional[str]:
        return self._paused.get(host) or self._external_pause(host)

    def _take_budget(self) -> bool:
        with self._lock:
            if self.spent >= self.budget:
                return False
            self.spent += 1
            return True

    def _wait_turn(self, host: str) -> None:
        """Global requests-per-second cap (bugbro.py --rate-limit), and a slower pace
        for hosts tagged as WAF/CDN (half the rate, or 2 requests/second without one)."""
        with self._lock:
            now = self._clock()
            wait = 0.0
            if self.rate and self._last_request is not None:
                wait = self._last_request + 1.0 / self.rate - now
            if "waf" in self.host_tags.get(host, set()) and host in self._last_by_host:
                gap = 2.0 / self.rate if self.rate else 0.5
                wait = max(wait, self._last_by_host[host] + gap - now)
            if wait > 0:
                self._sleep(wait)
            self._last_request = self._last_by_host[host] = self._clock()

    def _fetch(self, method: str, url: str, host: str, headers: dict, data: Optional[bytes]) -> Response:
        self._wait_turn(host)
        try:
            r = self.fetch(method, url, headers, data)
        except Exception as e:  # noqa: BLE001 - a broken fetch must not break the run
            r = Response(0, {}, b"", error=f"fetch failed: {e}")
        r.url = r.url or url
        self._health(host, r)
        self._mark(url, r)
        return r

    def _health(self, host: str, r: Response) -> None:
        """Circuit breaker: 429, Retry-After or repeated timeouts pause the host for the run."""
        ra = r.headers.get("retry-after")
        if r.status == 429 or (ra and r.status in (429, 503)):
            self._paused[host] = f"HTTP {r.status}" + (f", Retry-After {ra[:20]}" if ra else "")
            self.host_tags.setdefault(host, set()).add("paused")
        elif r.status == 0 and r.error and "time" in r.error.lower() and "out" in r.error.lower():
            self._timeouts[host] = self._timeouts.get(host, 0) + 1
            if self._timeouts[host] >= PAUSE_AFTER_TIMEOUTS:
                self._paused[host] = f"{PAUSE_AFTER_TIMEOUTS} timeouts in a row"
                self.host_tags.setdefault(host, set()).add("paused")
        elif r.status:
            self._timeouts[host] = 0

    @staticmethod
    def _body_hash(body: bytes, path: str) -> str:
        text = (body or b"")[:MAX_BODY_TEXT]
        for piece in {path, path.split("?", 1)[0]}:
            if piece and piece != "/":
                text = text.replace(piece.encode("utf-8", "ignore"), b"")
        return hashlib.sha256(text).hexdigest()[:16]

    def _ensure_baseline(self, origin: str, host: str, log: List[str]) -> None:
        """One request to a random path per host:port: what does a page that does not exist look like?"""
        hp = hostport_of(origin)
        if not hp or hp in self._baseline:
            return
        self._baseline[hp] = {"status": -1}  # mark first, so a refused baseline is not retried forever
        if not self._take_budget():
            return
        path = self._random_path()
        url = origin.rstrip("/") + path
        r = self._fetch("GET", url, host, {}, None)
        log.append(f"BASELINE GET {url[:300]} -> {r.status or (r.error or 'error')[:80]}")
        self._baseline[hp] = {"status": r.status, "hash": self._body_hash(r.body, path), "length": len(r.body or b"")}
        if 200 <= r.status < 300:
            self.host_tags.setdefault(host, set()).add("catch-all")

    def _mark(self, url: str, r: Response) -> None:
        p = split_url(url)
        if not p:
            return
        hp, path = hostport_of(p[0]), p[2]
        h = self._body_hash(r.body, path)
        base = self._baseline.get(hp)
        if base and base.get("status") == r.status and r.status > 0:
            same = base.get("hash") == h
            close = 200 <= r.status < 300 and abs(base.get("length", -1) - len(r.body or b"")) <= max(16, base.get("length", 0) // 100)
            r.catch_all = bool(same or close)
        if r.status and r.body:
            seen = self._bodies.setdefault(hp, {})
            first = seen.setdefault(h, path)
            r.repeat = first != path

    def _blocked(self, url: str, why: str) -> None:
        if self.on_blocked:
            try:
                self.on_blocked(url, why)
            except Exception:  # noqa: BLE001
                pass

    # -- main loop ------------------------------------------------------------------
    def _expand(self, sig: Signal) -> List[Signal]:
        """A plain URL signal also yields what the URL implies (WordPress path, GraphQL, ...)."""
        if sig.kind not in ("url", "url_dir"):
            return [sig]
        out = [sig]
        base = max(0, sig.distance - (0 if sig.host and self.in_scope(sig.host) else 1))
        for s in classify_url(sig.value, sig.source, self.in_scope, base):
            if s.key != sig.key:
                out.append(Signal(s.kind, s.value, s.source, s.host, s.origin, s.path, sig.parent, s.distance, s.note))
        return out

    def _place(self, s: Signal, parent: Signal, parent_id: str) -> Signal:
        """Fill in host/origin for a rule's new signal and work out its distance."""
        host, origin, path = s.host, s.origin, s.path
        if s.kind in URL_KINDS and not host:
            p = split_url(s.value)
            if p:
                origin, host, path = p[0], p[1], p[2]
        if host:
            dist = 0 if self.in_scope(host) else parent.distance + 1
        elif s.kind == "host":
            dist = 0 if self.in_scope(s.value) else parent.distance + 1
        else:
            dist = parent.distance
        return Signal(s.kind, s.value, s.source, host, origin, path, parent_id, dist, s.note)

    def run(self, signals: Iterable[Signal]) -> "Brain":
        seen = {s.key for s in self.signals}
        queue: List[Signal] = []
        for s0 in signals:
            for s in self._expand(s0):
                if s.key not in seen:
                    seen.add(s.key)
                    self.signals.append(s)
                    queue.append(s)
        rounds = 0
        while queue and rounds < MAX_ROUNDS and not self.stopped:
            rounds += 1
            nxt: List[Signal] = []
            for rule in self.rules:  # rule order = priority, so the budget goes to the most useful checks first
                for sig in queue:
                    if self.should_stop():
                        self.stopped = True
                        break
                    if not rule.matches(sig.kind) or (rule.accepts and not rule.accepts(sig)):
                        continue
                    if sig.distance > rule.max_distance:
                        continue  # bookkeeping only: reported in signals.txt, never acted on
                    for ns in self._decide(rule, sig):
                        for s in self._expand(ns):
                            if s.key not in seen:
                                seen.add(s.key)
                                self.signals.append(s)
                                nxt.append(s)
                if self.stopped:
                    break
            queue = nxt
        self.leftover = len(queue)
        return self

    def _record(self, d: Decision) -> Decision:
        self.decisions.append(d)
        if d.action not in RETRYABLE:
            self._completed.add((d.rule, d.key))
        if self.on_decision:
            try:
                self.on_decision(d)
            except Exception:  # noqa: BLE001 - showing a decision must never stop the run
                pass
        return d

    def _queue(self, d: Decision, unlock: str, command: str = "") -> None:
        d.queue_id = f"q{len(self.queue) + 1}"
        self.queue.append({"id": d.queue_id, "rule": d.rule, "tier": d.tier, "target": d.target,
                           "unlock": unlock, "command": command, "decision": d.id})

    def _decide(self, rule: Rule, sig: Signal) -> List[Signal]:
        key = rule.target_key(sig)
        tkey = (rule.id, key)
        if tkey in self._done or tkey in self._completed:
            return []
        self._done.add(tkey)
        self._n += 1
        d = Decision(id=f"d{self._n}", rule=rule.id, title=rule.title, tier=rule.tier,
                     action="ran", signal=sig.kind, seen=sig.shown(), source=sig.source,
                     target=(sig.origin + (sig.path if sig.path not in ("", "/") else "")) if sig.origin.startswith("http")
                     else sig.shown(), why=rule.why, key=key, distance=sig.distance, parent=sig.parent)
        if self._targets.get(rule.id, 0) >= rule.max_targets:
            prev = self._limit_decision.get(rule.id)
            if prev is not None:
                n = int(prev.results[0].split()[0]) + 1
                prev.results[0] = f"{n} more target(s) not checked (limit {rule.max_targets})"
                prev.reason = f"limit of {rule.max_targets} target(s) reached; {n} more not checked"
                self._n -= 1
                return []
            d.action = "skipped_limit"
            d.results = [f"1 more target(s) not checked (limit {rule.max_targets})"]
            d.reason = f"limit of {rule.max_targets} target(s) reached; 1 more not checked"
            self._limit_decision[rule.id] = self._record(d)
            return []
        if TIER_RANK[rule.tier] > TIER_RANK[self.max_tier]:
            d.action = "needs_approval"
            self._queue(d, unlock=f"--brain {rule.tier} (command line) or the agent step "
                                  f"{'smart_active' if rule.tier == 'active' else 'smart'}")
            d.reason = (f"needs approval ({d.queue_id}): this rule is {rule.tier}, this run allows "
                        f"'{self.max_tier}'. Unlock with --brain {rule.tier}")
            d.results = [d.reason]
            self._record(d)
            return []
        if rule.tier != "notes":
            if not sig.host or not sig.origin or not self.scope_ok(sig.host):
                d.action = "blocked_scope"
                d.reason = f"blocked: {sig.host or sig.shown()} failed the scope check (rules + DNS); nothing was sent"
                d.results = [d.reason]
                self._blocked(sig.origin or sig.value, "brain: host refused by the scope check")
                self._record(d)
                return []
            paused = self.paused(sig.host)
            if paused:
                d.action = "skipped_host"
                d.reason = f"skipped: {sig.host} is paused for this run ({paused})"
                d.results = [d.reason]
                self._record(d)
                return []
            if self.spent >= self.budget:
                d.action = "over_budget"
                d.reason = f"over budget: all {self.budget} brain requests are used (raise --brain-budget)"
                d.results = [d.reason]
                self._record(d)
                return []
        self._targets[rule.id] = self._targets.get(rule.id, 0) + 1
        probe = Probe(self, rule, sig, d.requests)
        try:
            out = rule.check(sig, probe, self.facts)
            if not isinstance(out, Outcome):
                raise TypeError(f"rule returned {type(out).__name__}, not Outcome")
        except Exception as e:  # noqa: BLE001 - one broken rule must not stop the others
            d.action = "error"
            d.reason = f"error in rule: {type(e).__name__}: {str(e)[:200]}"
            d.results = [d.reason]
            self._record(d)
            return []
        d.action = "queued" if out.queued else "reused" if out.reused else "ran"
        d.results = [str(r)[:500] for r in out.results]
        d.severity = out.severity if out.severity in SEV_RANK else "info"
        d.manual = [str(m)[:500] for m in out.manual]
        if out.queued:
            self._queue(d, unlock="a human runs it by hand, inside the program's rules", command=out.command)
            d.reason = f"queued ({d.queue_id}) for a human: Bugbro does not run this itself"
        elif out.reused:
            d.reason = f"fired: {sig.kind} seen in {sig.source}; answered from earlier output, no request"
        else:
            d.reason = f"fired: {sig.kind} seen in {sig.source}"
        new = list(out.signals)
        # Look at every answer the rule did not analyze itself (bbot's HTTP_RESPONSE idea).
        for r in probe.responses:
            if not r.usable or r.analyzed or r.repeat:
                continue
            found, links = scan_body(r.text, r.url)
            for name, detail in found:
                new.append(Signal(f"finding:{name}", r.url, f"response to rule {rule.id}", note=detail))
            for link in links:
                new.append(Signal("url_dir" if link.endswith("/") else "url", link, f"listing at {r.url}"))
        self._record(d)
        return [self._place(s, sig, d.id) for s in new]

    # -- --resume support ------------------------------------------------------------
    def export_state(self) -> dict:
        """Everything a --resume needs, including the final decisions themselves: a run killed
        after this was saved must not lose findings that were never written to decisions.jsonl."""
        return {"version": STATE_VERSION, "completed": sorted([list(k) for k in self._completed]),
                "spent": self.spent, "paused": dict(self._paused), "baseline": dict(self._baseline),
                "tags": {h: sorted(t) for h, t in self.host_tags.items()}, "next_id": self._n,
                "targets": dict(self._targets),
                "decisions": [asdict(d) for d in self.decisions if d.action not in RETRYABLE]}

    def load_state(self, state: Any, prior: Iterable[dict] = ()) -> None:
        """Pick up a run that stopped early: final verdicts are not repeated, retryable
        ones (needs approval, over budget, ...) get another chance."""
        if not isinstance(state, dict) or state.get("version") != STATE_VERSION:
            return
        self._completed = {(str(a), str(b)) for a, b in (x for x in state.get("completed", [])
                                                         if isinstance(x, list) and len(x) == 2)}
        self.spent = max(0, int(state.get("spent", 0) or 0))
        self._paused.update({str(k): str(v) for k, v in (state.get("paused") or {}).items()})
        self._baseline.update({str(k): v for k, v in (state.get("baseline") or {}).items() if isinstance(v, dict)})
        for h, t in (state.get("tags") or {}).items():
            self.host_tags.setdefault(str(h), set()).update(str(x) for x in t)
        for rule, n in (state.get("targets") or {}).items():
            if isinstance(n, int):
                self._targets[str(rule)] = max(self._targets.get(str(rule), 0), n)
        names = {f.name for f in fields(Decision)}
        seen_ids = set()
        rows = list(state.get("decisions") or []) + list(prior)  # the state is newest; prior fills gaps
        for row in rows:
            if not isinstance(row, dict) or (row.get("rule"), row.get("key")) not in self._completed:
                continue
            if row.get("id") in seen_ids or any(d.rule == row.get("rule") and d.key == row.get("key")
                                                 for d in self.decisions):
                continue
            try:
                d = Decision(**{k: v for k, v in row.items() if k in names})
            except TypeError:
                continue
            seen_ids.add(d.id)
            self.decisions.append(d)
        nums = [int(d.id[1:]) for d in self.decisions if re.fullmatch(r"d\d+", d.id)]
        self._n = max([int(state.get("next_id") or 0)] + nums + [0])  # ids never repeat after a resume

    # -- reporting ------------------------------------------------------------------
    def summary(self) -> dict:
        acted = [d for d in self.decisions if d.action in ("ran", "reused", "queued")]
        found = [d for d in acted if d.severity != "info"]
        order = sorted(acted, key=lambda d: -SEV_RANK.get(d.severity, 0))
        count = lambda a: sum(1 for d in self.decisions if d.action == a)  # noqa: E731
        return {
            "tier": self.max_tier,
            "signals": len(self.signals),
            "signals_out_of_scope": sum(1 for s in self.signals if s.distance > 0),
            "decisions": len(self.decisions),
            "checks_run": count("ran"),
            "reused": count("reused"),
            "queued": count("queued"),
            "requests": self.spent,
            "budget": self.budget,
            "findings": len(found),
            "manual_notes": sum(1 for d in self.decisions if d.manual),
            "needs_approval": count("needs_approval"),
            "blocked_scope": count("blocked_scope"),
            "over_budget": count("over_budget"),
            "skipped_host": count("skipped_host"),
            "errors": count("error"),
            "unprocessed_signals": self.leftover,
            "stopped_early": self.stopped,
            "paused_hosts": dict(self._paused),
            "host_tags": {h: sorted(t) for h, t in self.host_tags.items() if t},
            "top": [f"[{d.severity}] {d.line()}" for d in order[:10]],
            "skipped": [d.line() for d in self.decisions if d.action in RETRYABLE or d.action == "skipped_limit"][:10],
        }


# ============================================================================
# Rules
# ============================================================================

def _wordpress(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    out = Outcome()
    r = probe.get("/wp-json/wp/v2/users")
    users = r.json() if r.usable else None
    if isinstance(users, list) and users and all(isinstance(u, dict) for u in users):
        slugs = [str(u.get("slug") or u.get("name") or "?")[:40] for u in users[:10]]
        out.results.append(f"user list is public at /wp-json/wp/v2/users: {len(users)} user(s): {', '.join(slugs)}")
        out.severity = _worse(out.severity, "medium")
        out.manual.append("Usernames are public. If the program allows login testing, check whether "
                          "wp-login.php and xmlrpc.php limit password guesses.")
    r = probe.get("/xmlrpc.php")
    if not r.catch_all and "xml-rpc server accepts post requests only" in r.text.lower():
        out.results.append("xmlrpc.php is enabled (many password guesses per request, pingbacks)")
        out.severity = _worse(out.severity, "low")
        out.manual.append("xmlrpc.php: check system.multicall and pingback.ping by hand, only if the program allows it.")
    r = probe.get("/readme.html")
    if r.usable and "wordpress" in r.text.lower():
        m = re.search(r"version\s+(\d+\.\d+(?:\.\d+)?)", r.text, re.I)
        out.results.append("/readme.html is public" + (f" and shows WordPress {m.group(1)}" if m else ""))
    r = probe.get("/wp-content/debug.log")
    if r.usable and re.search(r"PHP (?:Notice|Warning|Fatal error|Deprecated|Parse error)", r.text):
        out.results.append("/wp-content/debug.log is public (PHP errors can leak paths, queries and user data)")
        out.severity = _worse(out.severity, "high")
    if not out.results:
        out.results.append("no common WordPress leaks found")
    # Every WordPress site has a login page: hand it to the login_form rule (a chained decision).
    out.signals.append(Signal("login_form", probe.url("/wp-login.php"), f"rule wordpress ({sig.host})",
                              host=sig.host, origin=sig.origin, path="/wp-login.php"))
    return out


GRAPHQL_INTROSPECTION = {"query": "query BugbroIntrospection{__schema{queryType{name} mutationType{name} types{name}}}"}


def _graphql(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    known = facts.graphql_checked()
    if sig.value in known:  # 10_tierA already asked this endpoint: reuse, don't send it again
        out = Outcome(reused=True)
        enabled = known[sig.value]
        out.results.append("introspection is ON (checked by 10_tierA)" if enabled
                           else "introspection is off (checked by 10_tierA)")
    else:
        out = Outcome()
        r = probe.post_json(sig.value, GRAPHQL_INTROSPECTION)
        data = r.json()
        schema = data.get("data", {}).get("__schema") if isinstance(data, dict) and isinstance(data.get("data"), dict) else None
        enabled = isinstance(schema, dict)
        if enabled:
            types = schema.get("types") if isinstance(schema.get("types"), list) else []
            mut = "with mutations" if isinstance(schema.get("mutationType"), dict) else "no mutations"
            out.results.append(f"introspection is ON: {len(types)} types, {mut}")
        elif r.status == 0:
            out.results.append(f"no answer ({(r.error or 'error')[:80]})")
        else:
            out.results.append(f"introspection is off (HTTP {r.status})")
    if enabled:
        out.severity = "low"
        out.manual += ["Save the schema and look for mutations or fields that skip authorization checks.",
                       "Try reading other users' objects by ID (IDOR) through queries the schema shows.",
                       "Check query batching / aliases for rate-limit bypass, only if the program allows it."]
    return out


_SENSITIVE_CLAIM = re.compile(r"pass(word)?|pwd|secret|ssn|credit|card|cvv|api[_-]?key|private", re.I)
_AUTHZ_CLAIM = re.compile(r"^(role|roles|admin|is_?admin|scope|scopes|permissions|groups|tier)$", re.I)
# A short list of secrets people really leave in JWT setups. Checked offline only (HMAC on this computer).
JWT_WORDLIST = ("secret", "password", "123456", "12345678", "changeme", "changeit", "jwt", "jwtsecret", "jwt_secret",
                "key", "secretkey", "secret_key", "secret-key", "mysecret", "supersecret", "your-256-bit-secret",
                "your-secret-key", "s3cr3t", "admin", "test", "default", "token", "qwerty", "letmein", "hello",
                "development", "dev", "private", "pass", "shhhhh", "1234567890", "")
_HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def _b64json(part: str) -> Any:
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None


MAX_SANE_TIME = 32503680000  # year 3000


def _sane_time(v: Any) -> Optional[float]:
    """A JWT time claim only when it is a real, finite, plausible epoch number (a hostile token can
    carry 1e999 or -1e999, which would crash int() and time.gmtime())."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        f = float(v)
    except (OverflowError, ValueError):
        return None
    return f if f == f and 0 <= f <= MAX_SANE_TIME else None


def decode_jwt(token: str) -> Tuple[Optional[dict], Optional[dict]]:
    parts = token.split(".")
    if len(parts) < 2:
        return None, None
    h, p = _b64json(parts[0]), _b64json(parts[1])
    return (h if isinstance(h, dict) else None), (p if isinstance(p, dict) else None)


def weak_jwt_secret(token: str, words: Iterable[str] = JWT_WORDLIST) -> Optional[str]:
    """The signing secret if it is in the small built-in list (HS256/384/512 only, offline)."""
    parts = token.split(".")
    header, _ = decode_jwt(token)
    if len(parts) != 3 or not header or not parts[2]:
        return None
    digest = _HMAC_ALGS.get(str(header.get("alg", "")).upper())
    if digest is None:
        return None
    msg = f"{parts[0]}.{parts[1]}".encode()
    for w in words:
        sig = base64.urlsafe_b64encode(hmac.new(w.encode(), msg, digest).digest()).decode().rstrip("=")
        if hmac.compare_digest(sig, parts[2]):
            return w
    return None


def analyze_jwt(token: str, now: Optional[float] = None) -> Outcome:
    """Offline JWT review. Used by the jwt rule and by 10_tierA (no network at all). Never raises:
    a token is target data, so a hostile one must not stop the step that found it."""
    try:
        return _analyze_jwt(token, now)
    except Exception as e:  # noqa: BLE001
        return Outcome(results=[f"could not analyze this token ({type(e).__name__})"])


def _analyze_jwt(token: str, now: Optional[float] = None) -> Outcome:
    out = Outcome()
    header, payload = decode_jwt(token)
    if header is None or payload is None:
        out.results.append("looks like a JWT but does not decode; ignored")
        return out
    now = time.time() if now is None else now
    alg = str(header.get("alg", "")).strip()
    if alg.lower() in ("none", ""):
        out.results.append("alg is 'none': this token is not signed")
        out.severity = _worse(out.severity, "high")
        out.manual.append("Change a claim in this unsigned token and see if the server still accepts it.")
    elif alg.upper().startswith("HS"):
        secret = weak_jwt_secret(token)
        if secret is not None:
            out.results.append(f"signed with {alg} and the secret is '{secret}' (found offline in a "
                               f"{len(JWT_WORDLIST)}-word list): anyone can make valid tokens")
            out.severity = _worse(out.severity, "high")
        else:
            out.results.append(f"signed with a shared secret ({alg}); not in the built-in list of weak secrets")
            out.manual.append("HS* token: try to crack the secret offline with your own wordlist "
                              "(hashcat -m 16500 or jwt_tool -C). This sends nothing to the target.")
    else:
        out.results.append(f"signed with {alg}")
    for k in ("jku", "x5u", "jwk", "x5c"):
        if k in header:
            out.results.append(f"header has '{k}': the server may load keys from it")
            out.severity = _worse(out.severity, "low")
            out.manual.append(f"'{k}' header: test whether the server trusts a key you control.")
    if "kid" in header:
        out.manual.append("'kid' header: test path traversal and injection in kid by hand.")
    exp_raw = payload.get("exp")
    exp = _sane_time(exp_raw)
    if exp_raw is None:
        out.results.append("no 'exp' claim: the token never expires")
        out.severity = _worse(out.severity, "medium")
    elif exp is None:
        out.results.append("'exp' is not a usable timestamp (wrong type or out of range)")
        out.severity = _worse(out.severity, "low")
    else:
        start = _sane_time(payload.get("iat")) or now
        days = (exp - start) / 86400
        if exp < now:
            out.results.append(f"expired on {time.strftime('%Y-%m-%d', time.gmtime(exp))}")
        if days > 30:
            out.results.append(f"valid for {int(days)} days (long-lived)")
            out.severity = _worse(out.severity, "low")
    sensitive = sorted(k for k in payload if _SENSITIVE_CLAIM.search(str(k)))
    if sensitive:
        out.results.append(f"payload has sensitive-looking fields: {', '.join(sensitive)[:200]}")
        out.severity = _worse(out.severity, "medium")
    authz = sorted(k for k in payload if _AUTHZ_CLAIM.match(str(k)))
    if authz:
        out.manual.append(f"Authorization claims inside the token ({', '.join(authz)}): if the signature check is "
                          "weak (alg none, crackable secret), try changing them.")
    return out


def _jwt(sig: Signal, probe: Probe, facts: Facts, now: Optional[float] = None) -> Outcome:
    return analyze_jwt(sig.value, now)


TAKEOVER_MARKERS = ("NoSuchBucket", "The specified bucket does not exist", "ContainerNotFound",
                    "The specified container does not exist")
OPEN_LISTING_MARKERS = ("<ListBucketResult", "<EnumerationResults")


def _cloud_bucket(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    out = Outcome()
    r = probe.get(sig.path or "/")
    body = r.text
    hit = next((m for m in TAKEOVER_MARKERS if m.lower() in body.lower()), None)
    if hit:
        out.results.append(f"possible takeover: {probe.url(sig.path or '/')} answers '{hit}', so the bucket behind "
                           "this in-scope name may not exist and could be claimed")
        out.severity = "high"
        out.manual.append("Confirm by hand and follow the program's takeover rules. Do not claim the bucket "
                          "unless the program allows it.")
    if any(m in body for m in OPEN_LISTING_MARKERS):
        out.results.append("the bucket lets anyone list its files")
        out.severity = _worse(out.severity, "medium")
        out.manual.append("Look through the listed files for private data; report what is exposed, do not download it all.")
    if not out.results:
        out.results.append(f"no takeover or open-listing signs (HTTP {r.status or (r.error or 'error')[:60]})")
    return out


def _bucket_note(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    provider, _, name = sig.value.partition(":")
    how = {"s3": f"aws s3 ls s3://{name} --no-sign-request",
           "gcs": f"gsutil ls gs://{name}",
           "azure": f"az storage blob list --account-name {name.split('/')[0]} --auth-mode anonymous"
                    + (f" --container-name {name.split('/', 1)[1]}" if "/" in name else "")}.get(provider, "")
    return Outcome(
        results=[f"{provider.upper()} bucket '{name}' is referenced. Bugbro did not contact it: it is outside your scope."],
        manual=[f"If the program covers this bucket, check by hand whether it exists, can be listed or can be "
                f"claimed" + (f" (for example: {how})." if how else ".")])


LOGIN_CHECKLIST = (
    "Failed logins: is there a lockout, CAPTCHA or slow-down?",
    "Do error messages or response times show which usernames exist?",
    "Password reset: token length and expiry, token reuse, Host-header poisoning of the reset link.",
    "Is MFA enforced on every path (API, mobile app, 'remember me')?",
    "Session: new session ID after login, cookie flags (Secure, HttpOnly, SameSite), logout really ends it.",
    "Default or weak passwords: only if the program explicitly allows it.",
)


def _login_form(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    return Outcome(results=[f"login page: {sig.value} (manual auth-testing checklist added)"],
                   manual=list(LOGIN_CHECKLIST))


ACTUATOR_RISKY = ("env", "heapdump", "configprops", "mappings", "loggers", "threaddump", "jolokia", "gateway",
                  "shutdown", "trace", "httptrace")


def _spring_actuator(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    out = Outcome()
    r = probe.get("/actuator")
    data = r.json() if r.usable else None
    if isinstance(data, dict) and isinstance(data.get("_links"), dict):
        names = sorted(str(k) for k in data["_links"] if k != "self")
        risky = [n for n in names if n.lower() in ACTUATOR_RISKY]
        out.results.append(f"/actuator lists {len(names)} endpoint(s)" + (f", including {', '.join(risky)}" if risky else ""))
        out.severity = _worse(out.severity, "medium" if risky else "low")
        if "heapdump" in risky:
            out.manual.append("heapdump is listed: it can be huge and hold user data. Check the program rules "
                              "before downloading it.")
    r = probe.get("/actuator/env")
    if r.usable and ("propertySources" in r.text or "activeProfiles" in r.text):
        out.results.append("/actuator/env is public: configuration values, maybe secrets")
        out.severity = _worse(out.severity, "high")
    r = probe.get("/actuator/health")
    if r.usable and '"status"' in r.text:
        out.results.append("/actuator/health is public (fine on its own)")
    if not out.results:
        out.results.append("no public actuator endpoints found")
    return out


def _git_exposure(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    out = Outcome()
    head = probe.get("/.git/HEAD")
    head_ok = head.usable and re.match(r"\s*(?:ref: refs/|[0-9a-f]{40}\s*$)", head.text)
    cfg = probe.get("/.git/config")
    cfg_ok = cfg.usable and "[core]" in cfg.text
    if head_ok or cfg_ok:
        parts = [p for p, ok in (("/.git/HEAD", head_ok), ("/.git/config", cfg_ok)) if ok]
        out.results.append(f"the .git folder is public ({', '.join(parts)} readable): source code and history "
                           "may be downloadable")
        out.severity = "high"
        out.manual.append("Confirm by hand. Do not dump the whole repository unless the program allows it; "
                          "report with HEAD/config as proof.")
    elif head.catch_all or cfg.catch_all:
        out.results.append("the host answers every path with the same page (catch-all), so .git checks were ignored")
    else:
        out.results.append(f"no public .git (HTTP {head.status or 'error'} / {cfg.status or 'error'})")
    return out


def _dir_listing(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    out = Outcome()
    r = probe.get(sig.value)
    if r.catch_all:
        out.results.append("catch-all page (same as a random path), ignored")
        return out
    if not r.usable:
        out.results.append(f"not listable (HTTP {r.status or (r.error or 'error')[:60]})")
        return out
    found, links = scan_body(r.text, r.url)
    r.analyzed = True
    for name, detail in found:
        out.results.append(f"{detail}" + (" at this folder" if name == "dir_listing" else ""))
        out.severity = _worse(out.severity, FINDING_SEVERITY.get(name, "info"))
    for link in links:
        out.signals.append(Signal("url_dir" if link.endswith("/") else "url", link, f"listing at {sig.value}"))
    if not found:
        out.results.append("folder answers, but it is not a listing")
    elif any(n == "dir_listing" for n, _ in found):
        out.manual.append("Directory listing: look through the files for backups, configs and private data.")
    return out


# NTLM type-1 (negotiate) message: a fixed protocol constant. The answer (type 2) carries
# the server's internal NetBIOS/DNS names. No user name or password is sent.
NTLM_NEGOTIATE = base64.b64encode(struct.pack("<8sII8s8s8s", b"NTLMSSP\x00", 1, 0xA2088207, b"\x00" * 8, b"\x00" * 8,
                                              b"\x0a\x00\x61\x4a\x00\x00\x00\x0f")).decode()
_NTLM_AV = {1: "netbios_computer", 2: "netbios_domain", 3: "dns_computer", 4: "dns_domain", 5: "dns_tree"}


def parse_ntlm_challenge(b64: str) -> Dict[str, str]:
    """Names from an NTLM type-2 (challenge) message; {} when it is not one."""
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
        if raw[:8] != b"NTLMSSP\x00" or struct.unpack("<I", raw[8:12])[0] != 2 or len(raw) < 48:
            return {}
        tlen, _, toff = struct.unpack("<HHI", raw[12:20])
        ilen, _, ioff = struct.unpack("<HHI", raw[40:48])
        out: Dict[str, str] = {}
        if tlen and toff + tlen <= len(raw):
            out["target"] = raw[toff:toff + tlen].decode("utf-16le", "replace")
        pos, end = ioff, min(len(raw), ioff + ilen)
        while pos + 4 <= end:
            av_id, av_len = struct.unpack("<HH", raw[pos:pos + 4])
            pos += 4
            if av_id == 0:
                break
            if av_id in _NTLM_AV:
                out[_NTLM_AV[av_id]] = raw[pos:pos + av_len].decode("utf-16le", "replace")
            pos += av_len
        return out
    except (ValueError, struct.error, UnicodeDecodeError):
        return {}


def _http_auth(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    out = Outcome()
    r = probe.get(sig.path or "/")
    www = r.headers.get("www-authenticate", "")
    if r.status != 401 or not www:
        out.results.append(f"no login prompt here (HTTP {r.status or (r.error or 'error')[:60]})")
        return out
    schemes = sorted({m.lower() for m in re.findall(r"(?:^|[,\s])(Basic|Digest|NTLM|Negotiate|Bearer)\b", www, re.I)})
    realm = re.search(r'realm="([^"]{0,200})"', www, re.I)
    out.results.append(f"HTTP login ({', '.join(schemes) or 'unknown scheme'})"
                       + (f", realm \"{realm.group(1)}\"" if realm else ""))
    if "basic" in schemes and sig.origin.startswith("http://"):
        out.results.append("Basic login over plain http: passwords travel unencrypted")
        out.severity = _worse(out.severity, "low")
    out.manual.append("Test the login only with accounts the program gives you. Never guess passwords.")
    if "ntlm" in schemes or "negotiate" in schemes:
        r2 = probe.get(sig.path or "/", headers={"Authorization": "NTLM " + NTLM_NEGOTIATE})
        m = re.search(r"NTLM\s+([A-Za-z0-9+/=]{20,})", r2.headers.get("www-authenticate", ""))
        info = parse_ntlm_challenge(m.group(1)) if m else {}
        if info:
            shown = ", ".join(f"{k}={v}" for k, v in info.items() if v)
            out.results.append(f"NTLM reveals internal names: {shown[:300]}")
            out.severity = _worse(out.severity, "low")
            for k in ("dns_computer", "dns_domain", "dns_tree"):
                v = (info.get(k) or "").strip().lower().rstrip(".")
                if v and "." in v and re.match(r"^[a-z0-9._-]+$", v):
                    out.signals.append(Signal("host", v, f"NTLM challenge from {sig.origin}", host=v))
    return out


def _iis_shortname(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    """Classic IIS 8.3 short-name check: a wildcard that matches some file vs one that cannot."""
    out = Outcome()
    a = probe.get("/*~1*/a.aspx")
    b = probe.get("/bbzq9w7x*~1*/a.aspx")
    if a.status and b.status and a.status != b.status and b.status == 400:
        out.results.append(f"IIS short (8.3) names look readable: '/*~1*/' answers {a.status}, a made-up name "
                           f"answers {b.status}")
        out.severity = "low"
        out.signals.append(Signal("iis_shortname", sig.origin, f"rule iis_shortname ({sig.host})",
                                  host=sig.host, origin=sig.origin))
    else:
        out.results.append(f"no short-name difference (HTTP {a.status or 'error'} / {b.status or 'error'})")
    return out


def _iis_shortname_enum(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    tool = shutil.which("shortscan")
    cmd = f"shortscan {sig.origin}/"
    return Outcome(queued=True, command=cmd, severity="low",
                   results=[f"short-name enumeration queued for a human"
                            + ("" if tool else " (shortscan is not installed)")],
                   manual=[f"Enumerate the short names by hand (for example: {cmd}), only if the program allows "
                           "brute forcing. Bugbro never brute forces by itself."])


_FINDING_TEXT = {"dir_listing": "Directory listing", "stack_trace": "Stack trace / debug page",
                 "java_serialized": "Serialized Java object", "dotnet_serialized": "Serialized .NET object",
                 "viewstate_unencrypted": "Unencrypted ViewState"}
_FINDING_MANUAL = {
    "dir_listing": "Look through the listed files for backups, configs and private data.",
    "stack_trace": "Trigger the error by hand and note what it leaks (paths, versions, queries).",
    "java_serialized": "Serialized Java in requests or responses can mean insecure deserialization; test by hand.",
    "dotnet_serialized": "BinaryFormatter data can mean insecure deserialization; test by hand.",
    "viewstate_unencrypted": "Check whether ViewState MAC validation is on; decode it to look for data.",
}


def _body_finding(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    name = sig.kind.split(":", 1)[1]
    return Outcome(results=[f"{_FINDING_TEXT.get(name, name)}: {sig.note or name} at {sig.value}"],
                   severity=FINDING_SEVERITY.get(name, "info"),
                   manual=[_FINDING_MANUAL.get(name, "Check by hand.")])


_PARAM_MANUAL = {
    "redirect": "Open redirect: try your own domain in these parameters (redirect checks in step 11 use only these URLs).",
    "ssrf": "SSRF: with an OAST domain (--oast-root), step 10 sends callbacks only through these parameters.",
    "lfi": "File inclusion: step 10's traversal probe uses only these parameters; also try encodings by hand.",
    "idor": "IDOR: change IDs to another account's objects (use two test accounts you own).",
    "rce": "Command injection: test by hand with harmless commands (like sleep), only if the program allows it.",
    "sqli": "SQL/NoSQL injection: step 10's NoSQL probe and sqlmap focus on these parameters.",
}


def _params(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    cls = sig.value
    return Outcome(results=[f"{PARAM_CLASS_TEXT.get(cls, cls)} candidates: {sig.note}"],
                   manual=[_PARAM_MANUAL.get(cls, "Test by hand.")])


def _exposed_service(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    return Outcome(results=[f"{sig.note or 'service'} is open at {sig.value}"],
                   severity="low",
                   manual=[f"{sig.note or 'This service'} is reachable: check by hand whether it needs login and "
                           "is meant to be public. Never brute force passwords."])


def _not_in_scope(s: Signal) -> bool:
    return not s.host or s.distance > 0


RULES: Tuple[Rule, ...] = (
    # -- traffic rules, in priority order (they share the request budget) --
    Rule("wordpress", "WordPress checks", ("tech:wordpress",), "light",
         "WordPress was detected, so check the usual WordPress leaks", _wordpress,
         max_requests=4, max_targets=5, per="host", path_checks=True),
    Rule("spring_actuator", "Spring Boot actuator checks", ("tech:spring",), "light",
         "Spring Boot was detected, so check whether actuator endpoints are public", _spring_actuator,
         max_requests=3, max_targets=5, per="host", path_checks=True),
    Rule("graphql", "GraphQL introspection", ("graphql_endpoint",), "active",
         "A GraphQL endpoint was found, so check whether its schema is open", _graphql,
         max_requests=1, max_targets=10, per="endpoint"),
    Rule("git_exposure", "Public .git folder", ("web",), "light",
         "A live website was found, so check once whether its .git folder is public", _git_exposure,
         max_requests=2, max_targets=25, per="hostport", path_checks=True),
    Rule("cloud_bucket", "Bucket takeover check", ("bucket", "tech:cloud-storage"), "light",
         "An in-scope name points at cloud storage, so check whether the bucket still exists", _cloud_bucket,
         max_requests=1, max_targets=10, per="host", accepts=lambda s: bool(s.host) and s.distance == 0),
    Rule("http_auth", "HTTP login prompt", ("status:401",), "light",
         "A page asks for HTTP login, so note the method and realm (and NTLM names); no password is sent",
         _http_auth, max_requests=2, max_targets=10, per="hostport"),
    Rule("iis_shortname", "IIS short-name check", ("tech:iis",), "light",
         "IIS was detected, so check whether 8.3 short file names leak", _iis_shortname,
         max_requests=2, max_targets=5, per="hostport"),
    Rule("iis_shortname_enum", "IIS short-name enumeration (queued)", ("iis_shortname",), "active",
         "Short names look readable, so queue a short-name enumeration for a human", _iis_shortname_enum,
         max_requests=0, max_targets=5, per="hostport"),
    Rule("dir_listing", "Directory listing check", ("url_dir",), "light",
         "A folder URL was found, so check whether it lists its files", _dir_listing,
         max_requests=1, max_targets=20, per="endpoint", path_checks=True),
    # -- notes rules: no requests --
    Rule("jwt", "JWT review (offline)", ("jwt",), "notes",
         "A JWT showed up, so decode it and test weak secrets offline (no request needed)", _jwt,
         max_targets=30),
    Rule("body_finding", "Leak in a response body", ("finding:*",), "notes",
         "A response body showed a listing, stack trace or serialized object, so record it", _body_finding,
         max_targets=40, per="event"),
    Rule("params", "Parameter routing", ("params:*",), "notes",
         "Parameter names suggest specific bugs, so route them to the matching checks", _params,
         max_targets=10),
    Rule("exposed_service", "Open service note", ("service:*",), "notes",
         "A non-web service is open on an in-scope host, so note it (never brute forced)", _exposed_service,
         max_targets=40),
    Rule("login_form", "Auth testing checklist", ("login_form",), "notes",
         "A login page was found, so add a manual auth-testing checklist (no request)", _login_form,
         max_targets=10, per="endpoint"),
    Rule("cloud_bucket_note", "Bucket note (outside scope)", ("bucket",), "notes",
         "A bucket outside your scope is referenced, so note it for a manual check (no request)", _bucket_note,
         max_targets=30, accepts=_not_in_scope, max_distance=1),
)


def describe_rules(max_tier: str, rules: Iterable[Rule] = RULES) -> List[str]:
    """One line per rule that may run at this tier (used in approval dialogs)."""
    out = []
    for r in rules:
        if TIER_RANK[r.tier] <= TIER_RANK.get(max_tier, 0):
            if r.tier == "notes" or r.max_requests == 0:
                cost = "no requests"
            else:
                cost = (f"up to {r.max_requests} {'GET/POST' if r.tier == 'active' else 'GET'} request(s) on each of "
                        f"up to {r.max_targets} in-scope target(s)")
            out.append(f"{r.id} ({r.tier}): {r.title}, {cost}")
    return out


# ============================================================================
# Report files
# ============================================================================

def _cell(text: str, n: int = 300) -> str:
    """One markdown table cell: no newlines or pipes from target data."""
    t = re.sub(r"[\r\n\t]+", " ", str(text)).replace("|", "\\|")
    return t if len(t) <= n else t[: n - 3] + "..."


def write_report(folder: Path, brain: Brain) -> List[Tuple[Path, int]]:
    """Write decisions.jsonl, decisions.md, manual_tests.md, queue.md, signals.txt and
    summary.json. Returns [(path, line_count)] so the caller can announce the files."""
    folder.mkdir(parents=True, exist_ok=True)
    written: List[Tuple[Path, int]] = []
    s = brain.summary()

    p = folder / "decisions.jsonl"
    p.write_text("".join(json.dumps(asdict(d), ensure_ascii=False) + "\n" for d in brain.decisions), encoding="utf-8")
    written.append((p, len(brain.decisions)))

    md = ["# Smart follow-ups (rule brain)", "",
          f"Tier ceiling: **{s['tier']}** | signals: {s['signals']} ({s['signals_out_of_scope']} outside scope, "
          f"reported only) | checks run: {s['checks_run']} | reused: {s['reused']} | queued: {s['queued']} | "
          f"needs approval: {s['needs_approval']} | requests: {s['requests']}/{s['budget']} | findings: {s['findings']}",
          "", "| # | Seen | Where | Rule | Verdict and reason | Result | Severity |", "|---|---|---|---|---|---|---|"]
    for d in brain.decisions:
        res = "; ".join(d.results) or "-"
        md.append(f"| {d.id} | {_cell(d.signal + ' ' + d.seen, 120)} | {_cell(d.source, 80)} | {d.rule} | "
                  f"{_cell(d.action + ': ' + d.reason, 200)} | {_cell(res, 400)} | {d.severity} |")
    tags = s["host_tags"]
    if tags:
        md += ["", "## Host health and tags", ""]
        md += [f"- {_cell(h, 120)}: {', '.join(t)}" + (f" ({_cell(s['paused_hosts'][h], 80)})" if h in s["paused_hosts"] else "")
               for h, t in sorted(tags.items())]
    if brain.leftover:
        md += ["", f"{brain.leftover} signal(s) were left after {MAX_ROUNDS} rounds and not processed."]
    p = folder / "decisions.md"
    p.write_text("\n".join(md) + "\n", encoding="utf-8")
    written.append((p, len(md)))

    man = ["# Manual test ideas", "",
           "Bugbro found these leads but did not test them automatically. Check each one by hand, "
           "and only inside the program's rules.", ""]
    by_rule: Dict[str, List[Decision]] = {}
    for d in brain.decisions:
        if d.manual:
            by_rule.setdefault(d.rule, []).append(d)
    for rule_id, ds in by_rule.items():
        man.append(f"## {ds[0].title}")
        man.append("")
        man.append("Targets: " + ", ".join(_cell(d.target, 160) for d in ds[:30]))
        man.append("")
        for m in dict.fromkeys(m for d in ds for m in d.manual):
            man.append(f"- [ ] {_cell(m, 500)}")
        man.append("")
    if not by_rule:
        man.append("Nothing to add this time.")
    p = folder / "manual_tests.md"
    p.write_text("\n".join(man) + "\n", encoding="utf-8")
    written.append((p, len(man)))

    q = ["# Waiting for a human", "",
         "Work the brain did not do by itself. Approve it (CLI: `--brain <tier> --resume`; agent: the "
         "`smart` / `smart_active` step) or run it by hand, only inside the program's rules.", "",
         "| Id | Rule | Tier | Target | How to unlock | Command |", "|---|---|---|---|---|---|"]
    q += [f"| {i['id']} | {i['rule']} | {i['tier']} | {_cell(i['target'], 160)} | {_cell(i['unlock'], 120)} | "
          f"{_cell(i['command'] or '-', 160)} |" for i in brain.queue]
    if not brain.queue:
        q.append("| - | nothing waiting | | | | |")
    p = folder / "queue.md"
    p.write_text("\n".join(q) + "\n", encoding="utf-8")
    written.append((p, len(q)))

    lines = [f"{sig.kind}\t{sig.shown(200)}\tdistance {sig.distance}\t{sig.source}"
             + (f"\tfrom {sig.parent}" if sig.parent else "") for sig in brain.signals]
    p = folder / "signals.txt"
    p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    written.append((p, len(lines)))

    p = folder / "summary.json"
    p.write_text(json.dumps(s, indent=2, ensure_ascii=False), encoding="utf-8")
    written.append((p, len(s) + 2))
    return written
