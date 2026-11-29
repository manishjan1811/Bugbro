#!/usr/bin/env python3
"""bugbro_brain.py - Bugbro's rule "brain": it picks follow-up checks from what
the earlier steps found. No AI model, no pip packages.

How it works:

  1. Sensors read the files that earlier steps wrote and turn them into
     *signals*: "WordPress on blog.example.com", "a JWT in a response",
     "an S3 bucket name in a JavaScript file". Reading files sends nothing.
  2. Every *rule* says which signal kinds it watches, its traffic tier
     (notes < light < active) and how many requests it may send.
  3. The engine matches signals to rules and makes a *decision* for each
     match: run it, or skip it and say why. A rule's check can produce new
     signals, which go through the same loop again (at most MAX_ROUNDS).

Safety is enforced here, not left to each rule:

  * A rule never gets network access of its own. It gets a Probe. The Probe
    only talks to the origin of the signal that triggered the rule, only when
    the scope check passes for that host (bugbro.py passes ctx.traffic_ok:
    the ScopeGuard with DNS), only with methods the rule's tier allows (POST
    needs "active"), and only within the rule's per-target cap, the run's
    request budget and the rate limit.
  * The engine never goes above the tier ceiling it was started with
    (--brain, or the tier a human approved in bugbro_agent.py).
  * This module imports no networking library. bugbro.py hands it a fetch
    function that already goes through the pinned scope guard.

The design borrows ideas (no code) from bbot's event-driven modules: rules
declare what they watch, and every signal remembers where it came from, so
the summary can say *why* each check ran.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from scope_guard import parse_url

TIERS = ("off", "notes", "light", "active")
TIER_RANK = {t: i for i, t in enumerate(TIERS)}
SEVERITIES = ("info", "low", "medium", "high")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
MAX_ROUNDS = 3
DEFAULT_BUDGET = 150
MAX_BODY_TEXT = 300_000

# What each decision "action" means, for people reading the summary.
ACTION_TEXT = {
    "ran": "ran",
    "reused": "reused an earlier result (no new request)",
    "skipped_tier": "skipped: needs a higher --brain tier",
    "skipped_scope": "skipped: host not allowed by the scope check",
    "skipped_budget": "skipped: request budget used up",
    "skipped_limit": "skipped: rule's target limit reached",
    "error": "error inside the rule (nothing else affected)",
}


def _worse(a: str, b: str) -> str:
    return a if SEV_RANK.get(a, 0) >= SEV_RANK.get(b, 0) else b


def token_label(token: str) -> str:
    """Short, non-secret name for a token: never print a whole JWT in a summary."""
    return f"JWT {token[:10]}...#{hashlib.sha256(token.encode()).hexdigest()[:8]}"


# ============================================================================
# Data types
# ============================================================================

@dataclass(frozen=True)
class Signal:
    """Something Bugbro saw that may deserve a follow-up check."""
    kind: str            # "tech:wordpress", "graphql_endpoint", "jwt", "bucket", "login_form", ...
    value: str           # what was seen: an origin, a URL, a token, "s3:bucket-name"
    source: str          # where it was seen, e.g. "04_visual: subdomains/httpx_profile.txt"
    host: str = ""       # in-scope host it belongs to ("" = none, or not in scope)
    origin: str = ""     # scheme://host[:port] that follow-ups may contact ("" = none)
    path: str = ""       # where on that origin to look (default "/")
    parent: str = ""     # id of the decision that produced this signal (chains)

    @property
    def key(self) -> Tuple[str, str]:
        return (self.kind, self.value)

    def shown(self, n: int = 90) -> str:
        v = token_label(self.value) if self.kind == "jwt" else self.value
        return v if len(v) <= n else v[: n - 3] + "..."


@dataclass
class Response:
    status: int
    headers: Dict[str, str] = field(default_factory=dict)  # lower-case names
    body: bytes = b""
    error: Optional[str] = None

    @property
    def text(self) -> str:
        return (self.body or b"")[:MAX_BODY_TEXT].decode("utf-8", "replace")

    def json(self) -> Any:
        try:
            return json.loads(self.text)
        except ValueError:
            return None


@dataclass
class Outcome:
    """What a rule's check reports back."""
    results: List[str] = field(default_factory=list)   # what it found, one short line each
    severity: str = "info"                              # info | low | medium | high
    manual: List[str] = field(default_factory=list)    # ideas for a human to test by hand
    signals: List[Signal] = field(default_factory=list)  # new signals (they get their own decisions)
    reused: bool = False                                # True = answered from earlier output, no request


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    watches: Tuple[str, ...]           # signal kinds this rule reacts to
    tier: str                          # notes (no traffic) | light (GET/HEAD) | active (may POST)
    why: str                           # one line: why this follow-up makes sense
    check: Callable[["Signal", "Probe", "Facts"], Outcome]
    max_requests: int = 0              # requests per target (0 for notes rules)
    max_targets: int = 10              # how many targets this rule may handle per run
    per: str = "value"                 # dedup on "value" or on "host"
    accepts: Optional[Callable[[Signal], bool]] = None

    def target_key(self, sig: Signal) -> str:
        return sig.host if self.per == "host" and sig.host else sig.value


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
    why: str
    requests: List[str] = field(default_factory=list)   # "GET https://x/y -> 200"
    results: List[str] = field(default_factory=list)
    severity: str = "info"
    manual: List[str] = field(default_factory=list)
    parent: str = ""

    def line(self) -> str:
        head = f"{self.signal} {self.seen} ({self.source}) -> {self.rule}"
        if self.action in ("ran", "reused"):
            res = self.results[0] if self.results else "nothing found"
            more = f" (+{len(self.results) - 1} more)" if len(self.results) > 1 else ""
            n = len([r for r in self.requests if not r.startswith("REFUSED")])
            cost = "no request" if self.tier == "notes" else f"{n} request(s)"
            if self.action == "reused":
                cost = "reused earlier result"
            return f"{head}: {cost} -> {res}{more}"
        return f"{head}: {ACTION_TEXT.get(self.action, self.action)}" + (
            f" ({self.results[0]})" if self.results else "")

    def event(self) -> dict:
        return {"id": self.id, "rule": self.rule, "title": self.title, "tier": self.tier, "action": self.action,
                "signal": self.signal, "seen": self.seen[:200], "source": self.source[:200],
                "target": self.target[:300], "why": self.why[:300],
                "requests": len([r for r in self.requests if not r.startswith("REFUSED")]),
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


# ============================================================================
# Sensors: turn earlier output files into signals
# ============================================================================

# file -> the step that writes it (shown as the signal's "source")
SOURCE_STEP = {
    "subdomains/httpx_profile.txt": "04_visual",
    "subdomains/subdomains_alive.txt": "03_liveness",
    "directories.txt": "06_dirs",
    "parameter_files/all_parameters.txt": "07_params/08_enrich",
    "secrets_grep/findings.json": "08_enrich",
    "regex/secrets_hits.json": "09_regex",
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
    def __init__(self, in_scope: Callable[[str], bool]):
        self.in_scope = in_scope
        self.found: Dict[Tuple[str, str], Signal] = {}

    def add(self, sig: Signal) -> None:
        self.found.setdefault(sig.key, sig)

    def host_signal(self, kind: str, url: str, source: str) -> None:
        p = split_url(url)
        if p and self.in_scope(p[1]):
            self.add(Signal(kind, p[0], source, host=p[1], origin=p[0]))

    def url_signal(self, kind: str, url: str, source: str) -> None:
        ep = endpoint_of(url)
        p = split_url(ep) if ep else None
        if p and self.in_scope(p[1]):
            self.add(Signal(kind, ep, source, host=p[1], origin=p[0], path=p[2]))

    def bucket_signals(self, text: str, source: str) -> None:
        for provider, name, url, path in bucket_refs(text):
            p = split_url(url) if url else None
            if p and self.in_scope(p[1]):  # only when the scope itself covers the bucket's host
                self.add(Signal("bucket", f"{provider}:{name}", source, host=p[1], origin=p[0], path=path))
            else:  # outside scope (the usual case): a note, never a request
                self.add(Signal("bucket", f"{provider}:{name}", source))

    def jwt_signals(self, text: str, source: str) -> None:
        for tok in _JWT_RE.findall(text):
            self.add(Signal("jwt", tok, source))

    def url_line(self, url: str, source: str) -> None:
        p = split_url(url.split("#", 1)[0])
        if not p:
            return
        path = p[2].split("?", 1)[0]
        if _WP_PATH.search(path):
            self.host_signal("tech:wordpress", url, source)
        if _GRAPHQL_PATH.search(path):
            self.url_signal("graphql_endpoint", url, source)
        if _ACTUATOR_PATH.search(path):
            self.host_signal("tech:spring", url, source)
        if _LOGIN_PATH.search(path):
            self.url_signal("login_form", url, source)
        if "eyJ" in url:
            self.jwt_signals(url, source)
        if "amazonaws.com" in url or "googleapis.com" in url or "windows.net" in url or "s3://" in url:
            self.bucket_signals(url, source)


def collect_signals(workdir: Path, in_scope: Callable[[str], bool]) -> List[Signal]:
    """Read earlier output files and return the signals found in them (no traffic)."""
    facts = Facts(workdir)
    c = _Collector(in_scope)

    def src(rel: str) -> str:
        return f"{SOURCE_STEP.get(rel, '?')}: {rel}"

    # httpx -tech-detect / -title / -server profile lines: "URL [200] [Title] [Tech,Tech] [server]"
    rel = "subdomains/httpx_profile.txt"
    for ln in facts.lines(rel):
        ln = _ANSI.sub("", ln)
        m = _URL_RE.match(ln)
        if not m:
            continue
        rest = ln[m.end():].lower()
        items = {i.strip() for grp in _BRACKETS.findall(rest) for i in grp.split(",")}
        if re.search(r"\bwordpress\b", rest):
            c.host_signal("tech:wordpress", m.group(0), src(rel))
        if items & {"spring", "spring boot", "spring framework"} or "whitelabel error page" in rest:
            c.host_signal("tech:spring", m.group(0), src(rel))
        if any(mk in rest for mk in CLOUD_STORAGE_MARKERS):
            c.host_signal("tech:cloud-storage", m.group(0), src(rel))

    # URL lists (and feroxbuster lines, which have the URL at the end)
    for rel in ("subdomains/subdomains_alive.txt", "directories.txt", "parameter_files/all_parameters.txt"):
        for ln in facts.lines(rel):
            for url in _URL_RE.findall(ln):
                c.url_line(url, src(rel))

    # secret-shape matches taken from in-scope response bodies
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

    rel = "jwt_tokens.txt"
    for ln in facts.lines(rel):
        c.jwt_signals(ln, src(rel))

    rel = "graphql/notes.txt"
    for ln in facts.lines(rel):
        url = ln.rpartition(": ")[0]
        if url:
            c.url_signal("graphql_endpoint", url, src(rel))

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
        return Response(0, {}, b"", error=f"refused: {why}")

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
        if not b.scope_ok(p[1]):
            b._blocked(url, "refused by the scope check")
            return self._refuse(method, url, "refused by the scope check")
        if self.sent >= rule.max_requests:
            return self._refuse(method, url, f"rule limit of {rule.max_requests} request(s) per target reached")
        if not b._take_budget():
            return self._refuse(method, url, "the run's request budget is used up")
        b._wait_turn()
        self.sent += 1
        try:
            r = b.fetch(method, url, headers, data)
        except Exception as e:  # noqa: BLE001 - a broken fetch must not break the run
            r = Response(0, {}, b"", error=f"fetch failed: {e}")
        self._log.append(f"{method} {url[:300]} -> {r.status or (r.error or 'error')[:80]}")
        return r


# ============================================================================
# Engine
# ============================================================================

class Brain:
    def __init__(self, rules: Iterable[Rule], max_tier: str = "light",
                 fetch: Optional[Callable[[str, str, dict, Optional[bytes]], Response]] = None,
                 scope_ok: Optional[Callable[[str], bool]] = None,
                 budget: int = DEFAULT_BUDGET, rate: Optional[float] = None,
                 facts: Optional[Facts] = None,
                 on_decision: Optional[Callable[[Decision], None]] = None,
                 on_blocked: Optional[Callable[[str, str], None]] = None,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 should_stop: Optional[Callable[[], bool]] = None):
        if max_tier not in TIERS:
            raise ValueError(f"max_tier must be one of {TIERS}")
        self.rules = list(rules)
        self.max_tier = max_tier
        self.fetch = fetch or (lambda *a: Response(0, {}, b"", error="no fetch function"))
        self.scope_ok = scope_ok or (lambda host: False)  # fail closed
        self.budget = max(0, int(budget))
        self.rate = float(rate) if rate else None
        self.facts = facts or Facts(None)
        self.on_decision = on_decision
        self.on_blocked = on_blocked
        self._clock, self._sleep = clock, sleep
        self.should_stop = should_stop or (lambda: False)  # e.g. the step's timeout was hit
        self.stopped = False
        self._lock = threading.Lock()
        self._last_request: Optional[float] = None
        self.spent = 0
        self.signals: List[Signal] = []
        self.decisions: List[Decision] = []
        self.leftover = 0
        self._done: set = set()
        self._targets: Dict[str, int] = {}
        self._limit_decision: Dict[str, Decision] = {}

    # -- budget / rate (shared by every probe) ------------------------------------
    def _take_budget(self) -> bool:
        with self._lock:
            if self.spent >= self.budget:
                return False
            self.spent += 1
            return True

    def _wait_turn(self) -> None:
        """Global requests-per-second cap (the same meaning as bugbro.py --rate-limit)."""
        if not self.rate:
            return
        with self._lock:
            gap = 1.0 / self.rate
            if self._last_request is not None:
                wait = self._last_request + gap - self._clock()
                if wait > 0:
                    self._sleep(wait)
            self._last_request = self._clock()

    def _blocked(self, url: str, why: str) -> None:
        if self.on_blocked:
            try:
                self.on_blocked(url, why)
            except Exception:  # noqa: BLE001
                pass

    # -- main loop ------------------------------------------------------------------
    def run(self, signals: Iterable[Signal]) -> "Brain":
        seen = set()
        queue: List[Signal] = []
        for s in signals:
            if s.key not in seen:
                seen.add(s.key)
                self.signals.append(s)
                queue.append(s)
        rounds = 0
        while queue and rounds < MAX_ROUNDS:
            rounds += 1
            nxt: List[Signal] = []
            for sig in queue:
                if self.should_stop():
                    self.stopped = True
                    break
                for rule in self.rules:
                    if sig.kind not in rule.watches or (rule.accepts and not rule.accepts(sig)):
                        continue
                    for ns in self._decide(rule, sig):
                        if ns.key not in seen:
                            seen.add(ns.key)
                            self.signals.append(ns)
                            nxt.append(ns)
            queue = nxt
        self.leftover = len(queue)
        return self

    def _record(self, d: Decision) -> Decision:
        self.decisions.append(d)
        if self.on_decision:
            try:
                self.on_decision(d)
            except Exception:  # noqa: BLE001 - showing a decision must never stop the run
                pass
        return d

    def _decide(self, rule: Rule, sig: Signal) -> List[Signal]:
        tkey = (rule.id, rule.target_key(sig))
        if tkey in self._done:
            return []
        self._done.add(tkey)
        d = Decision(id=f"d{len(self.decisions) + 1}", rule=rule.id, title=rule.title, tier=rule.tier,
                     action="ran", signal=sig.kind, seen=sig.shown(), source=sig.source,
                     target=(sig.origin + (sig.path if sig.path not in ("", "/") else "")) if sig.origin
                     else sig.shown(), why=rule.why, parent=sig.parent)
        if self._targets.get(rule.id, 0) >= rule.max_targets:
            prev = self._limit_decision.get(rule.id)
            if prev is not None:
                n = int(prev.results[0].split()[0]) + 1
                prev.results[0] = f"{n} more target(s) not checked (limit {rule.max_targets})"
                return []
            d.action = "skipped_limit"
            d.results = [f"1 more target(s) not checked (limit {rule.max_targets})"]
            self._limit_decision[rule.id] = self._record(d)
            return []
        if TIER_RANK[rule.tier] > TIER_RANK[self.max_tier]:
            d.action = "skipped_tier"
            d.results = [f"needs --brain {rule.tier}; this run allows '{self.max_tier}'"]
            self._record(d)
            return []
        if rule.tier != "notes":
            if not sig.host or not sig.origin or not self.scope_ok(sig.host):
                d.action = "skipped_scope"
                d.results = [f"{sig.host or sig.shown()} did not pass the scope check; nothing was sent"]
                self._blocked(sig.origin or sig.value, "brain: host refused by the scope check")
                self._record(d)
                return []
            if self.spent >= self.budget:
                d.action = "skipped_budget"
                d.results = [f"all {self.budget} brain requests are used (raise --brain-budget)"]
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
            d.results = [f"{type(e).__name__}: {str(e)[:200]}"]
            self._record(d)
            return []
        d.action = "reused" if out.reused else "ran"
        d.results = [str(r)[:500] for r in out.results]
        d.severity = out.severity if out.severity in SEV_RANK else "info"
        d.manual = [str(m)[:500] for m in out.manual]
        self._record(d)
        return [Signal(s.kind, s.value, s.source, s.host, s.origin, s.path, parent=d.id) for s in out.signals]

    # -- reporting ------------------------------------------------------------------
    def summary(self) -> dict:
        acted = [d for d in self.decisions if d.action in ("ran", "reused")]
        found = [d for d in acted if d.severity != "info"]
        order = sorted(acted, key=lambda d: -SEV_RANK.get(d.severity, 0))
        return {
            "tier": self.max_tier,
            "signals": len(self.signals),
            "decisions": len(self.decisions),
            "checks_run": sum(1 for d in self.decisions if d.action == "ran"),
            "reused": sum(1 for d in self.decisions if d.action == "reused"),
            "requests": self.spent,
            "budget": self.budget,
            "findings": len(found),
            "manual_notes": sum(1 for d in self.decisions if d.manual),
            "skipped_tier": sum(1 for d in self.decisions if d.action == "skipped_tier"),
            "skipped_scope": sum(1 for d in self.decisions if d.action == "skipped_scope"),
            "skipped_budget": sum(1 for d in self.decisions if d.action == "skipped_budget"),
            "errors": sum(1 for d in self.decisions if d.action == "error"),
            "unprocessed_signals": self.leftover,
            "stopped_early": self.stopped,
            "top": [f"[{d.severity}] {d.line()}" for d in order[:10]],
        }


# ============================================================================
# Rules
# ============================================================================

def _wordpress(sig: Signal, probe: Probe, facts: Facts) -> Outcome:
    out = Outcome()
    r = probe.get("/wp-json/wp/v2/users")
    users = r.json() if r.status == 200 else None
    if isinstance(users, list) and users and all(isinstance(u, dict) for u in users):
        slugs = [str(u.get("slug") or u.get("name") or "?")[:40] for u in users[:10]]
        out.results.append(f"user list is public at /wp-json/wp/v2/users: {len(users)} user(s): {', '.join(slugs)}")
        out.severity = _worse(out.severity, "medium")
        out.manual.append("Usernames are public. If the program allows login testing, check whether "
                          "wp-login.php and xmlrpc.php limit password guesses.")
    r = probe.get("/xmlrpc.php")
    if "xml-rpc server accepts post requests only" in r.text.lower():
        out.results.append("xmlrpc.php is enabled (many password guesses per request, pingbacks)")
        out.severity = _worse(out.severity, "low")
        out.manual.append("xmlrpc.php: check system.multicall and pingback.ping by hand, only if the program allows it.")
    r = probe.get("/readme.html")
    if r.status == 200 and "wordpress" in r.text.lower():
        m = re.search(r"version\s+(\d+\.\d+(?:\.\d+)?)", r.text, re.I)
        out.results.append(f"/readme.html is public" + (f" and shows WordPress {m.group(1)}" if m else ""))
    r = probe.get("/wp-content/debug.log")
    if r.status == 200 and re.search(r"PHP (?:Notice|Warning|Fatal error|Deprecated|Parse error)", r.text):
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


def _b64json(part: str) -> Any:
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None


def decode_jwt(token: str) -> Tuple[Optional[dict], Optional[dict]]:
    parts = token.split(".")
    if len(parts) < 2:
        return None, None
    h, p = _b64json(parts[0]), _b64json(parts[1])
    return (h if isinstance(h, dict) else None), (p if isinstance(p, dict) else None)


def _jwt(sig: Signal, probe: Probe, facts: Facts, now: Optional[float] = None) -> Outcome:
    out = Outcome()
    header, payload = decode_jwt(sig.value)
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
        out.results.append(f"signed with a shared secret ({alg})")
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
    exp = payload.get("exp")
    if exp is None:
        out.results.append("no 'exp' claim: the token never expires")
        out.severity = _worse(out.severity, "medium")
    elif isinstance(exp, (int, float)):
        start = payload.get("iat") if isinstance(payload.get("iat"), (int, float)) else now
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
    data = r.json() if r.status == 200 else None
    if isinstance(data, dict) and isinstance(data.get("_links"), dict):
        names = sorted(str(k) for k in data["_links"] if k != "self")
        risky = [n for n in names if n.lower() in ACTUATOR_RISKY]
        out.results.append(f"/actuator lists {len(names)} endpoint(s)" + (f", including {', '.join(risky)}" if risky else ""))
        out.severity = _worse(out.severity, "medium" if risky else "low")
        if "heapdump" in risky:
            out.manual.append("heapdump is listed: it can be huge and hold user data. Check the program rules "
                              "before downloading it.")
    r = probe.get("/actuator/env")
    if r.status == 200 and ("propertySources" in r.text or "activeProfiles" in r.text):
        out.results.append("/actuator/env is public: configuration values, maybe secrets")
        out.severity = _worse(out.severity, "high")
    r = probe.get("/actuator/health")
    if r.status == 200 and '"status"' in r.text:
        out.results.append("/actuator/health is public (fine on its own)")
    if not out.results:
        out.results.append("no public actuator endpoints found")
    return out


RULES: Tuple[Rule, ...] = (
    Rule("wordpress", "WordPress checks", ("tech:wordpress",), "light",
         "WordPress was detected, so check the usual WordPress leaks", _wordpress,
         max_requests=4, max_targets=5, per="host"),
    Rule("graphql", "GraphQL introspection", ("graphql_endpoint",), "active",
         "A GraphQL endpoint was found, so check whether its schema is open", _graphql,
         max_requests=1, max_targets=10),
    Rule("jwt", "JWT review (offline)", ("jwt",), "notes",
         "A JWT showed up, so decode it and look for weak settings (no request needed)", _jwt,
         max_targets=30),
    Rule("cloud_bucket", "Bucket takeover check", ("bucket", "tech:cloud-storage"), "light",
         "An in-scope name points at cloud storage, so check whether the bucket still exists", _cloud_bucket,
         max_requests=1, max_targets=10, per="host", accepts=lambda s: bool(s.host)),
    Rule("cloud_bucket_note", "Bucket note (outside scope)", ("bucket",), "notes",
         "A bucket outside your scope is referenced, so note it for a manual check (no request)", _bucket_note,
         max_targets=30, accepts=lambda s: not s.host),
    Rule("login_form", "Auth testing checklist", ("login_form",), "notes",
         "A login page was found, so add a manual auth-testing checklist (no request)", _login_form,
         max_targets=10),
    Rule("spring_actuator", "Spring Boot actuator checks", ("tech:spring",), "light",
         "Spring Boot was detected, so check whether actuator endpoints are public", _spring_actuator,
         max_requests=3, max_targets=5, per="host"),
)


def describe_rules(max_tier: str, rules: Iterable[Rule] = RULES) -> List[str]:
    """One line per rule that may run at this tier (used in approval dialogs and --help-like output)."""
    out = []
    for r in rules:
        if TIER_RANK[r.tier] <= TIER_RANK.get(max_tier, 0):
            cost = "no requests" if r.tier == "notes" else (
                f"up to {r.max_requests} {'GET/POST' if r.tier == 'active' else 'GET'} request(s) on each of "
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
    """Write decisions.jsonl, decisions.md, manual_tests.md, signals.txt and summary.json.
    Returns [(path, line_count)] so the caller can announce the files."""
    folder.mkdir(parents=True, exist_ok=True)
    written: List[Tuple[Path, int]] = []
    s = brain.summary()

    p = folder / "decisions.jsonl"
    p.write_text("".join(json.dumps(asdict(d), ensure_ascii=False) + "\n" for d in brain.decisions), encoding="utf-8")
    written.append((p, len(brain.decisions)))

    md = ["# Smart follow-ups (rule brain)", "",
          f"Tier ceiling: **{s['tier']}** | signals: {s['signals']} | checks run: {s['checks_run']} | "
          f"reused: {s['reused']} | requests: {s['requests']}/{s['budget']} | findings: {s['findings']}", "",
          "| # | Seen | Where | Rule | What happened | Result | Severity |", "|---|---|---|---|---|---|---|"]
    for d in brain.decisions:
        n = len([r for r in d.requests if not r.startswith("REFUSED")])
        what = ACTION_TEXT.get(d.action, d.action) + (f", {n} request(s)" if n else "")
        res = "; ".join(d.results) or "-"
        md.append(f"| {d.id} | {_cell(d.signal + ' ' + d.seen, 120)} | {_cell(d.source, 80)} | {d.rule} | "
                  f"{_cell(what, 80)} | {_cell(res, 400)} | {d.severity} |")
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

    lines = [f"{sig.kind}\t{sig.shown(200)}\t{sig.source}" + (f"\tfrom {sig.parent}" if sig.parent else "")
             for sig in brain.signals]
    p = folder / "signals.txt"
    p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    written.append((p, len(lines)))

    p = folder / "summary.json"
    p.write_text(json.dumps(s, indent=2, ensure_ascii=False), encoding="utf-8")
    written.append((p, len(s) + 2))
    return written
