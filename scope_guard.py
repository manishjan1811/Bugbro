#!/usr/bin/env python3
"""scope_guard.py - the one place that decides "may we touch this target?".

Used by bugbro.py (``--scope-file``) and by bugbro_agent.py (the MCP server
for AI agents). Standard library only, Python 3.9+.

A scope file is plain text, the way bug bounty programs write scope:

    # + means IN scope, - means OUT of scope. A - rule always wins.
    + example.com            exactly this host
    + *.example.com          any subdomain of example.com (not the apex)
    + 203.0.113.0/24         an IP range (single IPs work too)
    - admin.example.com      blocks this host AND everything under it
    - 203.0.113.7

    # optional settings
    light       = allow      # GET/HEAD requests and HTTP probes: allow | ask | deny
    active      = ask        # port scans, fuzzing, vuln scanners, other methods: ask | allow | deny
    rate        = 5          # max requests per second, per host
    budget      = 5000       # max requests per agent session
    private_ips = deny       # names that resolve to private/internal IPs: deny | allow
    resolved_ips = public    # public: any public IP is fine | listed: must be inside a + IP range

    # optional hard limits: nothing, not even a human approval, can widen these
    ports       = 80,443,8443          # only these ports (ranges like 8000-8100 work too)
    not_before  = 2026-12-01T09:00Z    # the engagement window, in UTC
    not_after   = 2026-12-14T18:00Z
    prohibited  = takeover,deep        # action classes that are never allowed (see ACTION_CLASSES)

Decisions are made on the *name* first (rules), then on the *addresses the
name resolves to*: an in-scope name that resolves to 127.0.0.1, 10.x,
169.254.169.254 or another non-public address is blocked unless that range
is explicitly listed with a + rule. That stops a hostile or misconfigured DNS
record from turning "scan app.example.com" into "scan your own router".
"""
from __future__ import annotations

import concurrent.futures as cf
import calendar
import hashlib
import ipaddress
import re
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Tuple, Union
from urllib.parse import urlsplit

IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPAddr = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOST_RE = re.compile(r"^(?=.{1,253}$)(?:%s\.)*%s$" % (_LABEL, _LABEL))
_LEGACY_V4_RE = re.compile(r"^[0-9a-fx.]+$")

TIER_SETTINGS = ("allow", "ask", "deny")
DEFAULT_SETTINGS = {
    "light": "allow",
    "active": "ask",
    "rate": 5.0,
    "budget": 5000,
    "private_ips": "deny",
    "resolved_ips": "public",
    "ports": None,         # None = any port; else a tuple of (low, high) ranges
    "not_before": None,    # epoch seconds (UTC) or None
    "not_after": None,
    "prohibited": (),      # action classes that are never allowed
}

# Action classes a scope file can prohibit, and the Bugbro pipeline steps each one covers.
# The names match bugbro_agent.py's run_bugbro steps; "http_write" is POST/PUT/PATCH/DELETE
# through http_request; "probe_hosts" and "http_request" are those agent tools.
ACTION_CLASSES = {
    "nmap": ("01_nmap",), "subdomains": ("02_subdomains",), "liveness": ("03_liveness",),
    "ports": ("05_ports",), "dirs": ("06_dirs",), "params": ("07_params",), "enrich": ("08_enrich",),
    "crawl": (), "regex": ("09_regex",), "active_checks": ("10_tierA",), "deep": ("11_deep",),
    "secretfinder": ("12_secretfinder",), "takeover": ("13_takeover",), "smart": ("13b_brain",),
    "smart_active": (), "http_write": (), "probe_hosts": (), "http_request": (),
}

# Stable reason codes for refusals (Decision.code, and the agent's "rule" field).
REASON_CODES = ("ok", "invalid_target", "out_of_scope", "private_ip", "dns_failure", "port_not_allowed",
                "outside_window", "prohibited")


class ScopeError(ValueError):
    """The scope file itself is invalid."""


@dataclass
class Rule:
    allow: bool
    kind: str          # "host" | "wildcard" | "net"
    value: str         # normalized host, base domain (for wildcard), or CIDR string
    line: int
    net: Optional[IPNet] = None

    def __str__(self) -> str:
        sign = "+" if self.allow else "-"
        if self.kind == "net" and self.net is not None and self.net.prefixlen == self.net.max_prefixlen:
            return f"{sign} {self.net.network_address}"
        return f"{sign} {'*.' + self.value if self.kind == 'wildcard' else self.value}"


@dataclass
class Decision:
    allowed: bool
    target: str
    host: str
    reason: str
    rule: Optional[str] = None
    ips: List[str] = field(default_factory=list)
    code: str = ""   # stable reason code (REASON_CODES); "ok" when allowed

    def __post_init__(self) -> None:
        if not self.code:
            self.code = "ok" if self.allowed else "out_of_scope"

    def as_dict(self) -> dict:
        return {"target": self.target, "host": self.host, "allowed": self.allowed,
                "reason": self.reason, "rule": self.rule, "ips": self.ips, "code": self.code}


# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------

def _as_ip(text: str) -> Optional[IPAddr]:
    """Parse an IP literal, including the legacy IPv4 spellings that OS
    resolvers accept ("127.1", "2130706433", "0x7f.0.0.1"). Treating those
    as names would let them dodge the IP rules."""
    t = text.strip("[]")
    try:
        ip = ipaddress.ip_address(t)
    except ValueError:
        if not _LEGACY_V4_RE.match(t) or not any(c.isdigit() for c in t):
            return None
        try:
            ip = ipaddress.IPv4Address(socket.inet_aton(t))
        except (OSError, ValueError):
            return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


_NAT64 = [ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48")]
_V4_TRANSLATED = ipaddress.ip_network("::ffff:0:0:0/96")


def _embedded_v4(ip: IPAddr) -> Optional[ipaddress.IPv4Address]:
    """The IPv4 address hidden inside an IPv6 one (NAT64, 6to4, Teredo,
    IPv4-translated), so 64:ff9b::a00:5 is treated like 10.0.0.5."""
    if not isinstance(ip, ipaddress.IPv6Address):
        return None
    if any(ip in n for n in _NAT64) or ip in _V4_TRANSLATED:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if ip.sixtofour is not None:
        return ip.sixtofour
    if ip.teredo is not None:
        return ip.teredo[1]
    return None


def normalize_host(raw: str) -> str:
    """Lower-case, strip trailing dots, IDNA-encode. Raises ValueError if the
    result is not a valid hostname or IP literal."""
    h = (raw or "").strip().lower().rstrip(".")
    if not h:
        raise ValueError("empty host")
    ip = _as_ip(h)
    if ip is not None:
        return str(ip)
    if any(ord(c) > 127 for c in h):
        try:
            h = h.encode("idna").decode("ascii")
        except UnicodeError as e:
            raise ValueError(f"invalid international domain name: {raw!r}") from e
    if not _HOST_RE.match(h):
        raise ValueError(f"not a valid hostname: {raw!r}")
    return h


def parse_url(url: str) -> Tuple[str, str, int, str]:
    """Strictly split an http(s) URL into (scheme, host, port, path?query).

    Rejects the shapes that different parsers disagree on (backslashes,
    whitespace/control characters, user:pass@ credentials), so the host we
    check is the host every downstream tool will actually connect to."""
    if not isinstance(url, str) or not url:
        raise ValueError("empty URL")
    if any(c in url for c in "\\\t\r\n ") or any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise ValueError("URL contains whitespace, control characters or backslashes")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"only http/https URLs are allowed, got {parts.scheme or 'none'!r}")
    if "@" in parts.netloc:
        raise ValueError("URLs with user:password@ are not allowed (ambiguous host)")
    if not parts.hostname:
        raise ValueError("URL has no host")
    try:
        port = parts.port
    except ValueError as e:
        raise ValueError(f"invalid port in URL: {e}") from e
    host = normalize_host(parts.hostname)
    if port is None:
        port = 443 if scheme == "https" else 80
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return scheme, host, port, path


def host_of_target(target: str) -> str:
    """Accept a bare host, host:port, or URL and return the normalized host."""
    t = (target or "").strip()
    if "://" in t:
        return parse_url(t)[1]
    if t.startswith("["):  # [v6]:port
        return normalize_host(t.split("]", 1)[0] + "]")
    if t.count(":") == 1:
        t = t.split(":", 1)[0]
    return normalize_host(t.split("/", 1)[0])


# ---------------------------------------------------------------------------
# Scope file parsing
# ---------------------------------------------------------------------------

def _parse_rule(sign: str, pattern: str, lineno: int) -> Rule:
    allow = sign == "+"
    p = pattern.strip()
    if "://" in p:  # tolerate a pasted URL, but only when it names a whole host
        parts = urlsplit(p)
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise ScopeError(f"line {lineno}: scope rules work per host, not per path: {p!r}. "
                             f"Write the host (+ {parts.hostname}) only if the whole host is in scope.")
        p = parts.hostname or ""
    elif "/" in p and not _looks_like_cidr(p):
        raise ScopeError(f"line {lineno}: scope rules work per host, not per path: {p!r}")
    p = p.strip().lower().rstrip(".")
    if not p:
        raise ScopeError(f"line {lineno}: empty pattern after '{sign}'")
    if p in ("*", "*.*"):
        raise ScopeError(f"line {lineno}: '{p}' would match the whole internet")
    if _looks_like_cidr(p) or _as_ip(p) is not None:
        try:
            net = ipaddress.ip_network(p, strict=False) if "/" in p else ipaddress.ip_network(str(_as_ip(p)))
        except ValueError as e:
            raise ScopeError(f"line {lineno}: bad IP range {p!r}: {e}") from e
        if allow and net.prefixlen < (8 if net.version == 4 else 32):
            raise ScopeError(f"line {lineno}: {p} is too broad to allow (smaller than /8)")
        return Rule(allow, "net", str(net), lineno, net)
    if p.startswith("*."):
        base = p[2:]
        if "*" in base:
            raise ScopeError(f"line {lineno}: only a leading '*.' wildcard is supported: {p!r}")
        try:
            base = normalize_host(base)
        except ValueError as e:
            raise ScopeError(f"line {lineno}: {e}") from e
        if allow and base.count(".") < 1:
            raise ScopeError(f"line {lineno}: '*.{base}' is too broad (a whole top-level domain)")
        return Rule(allow, "wildcard", base, lineno)
    if "*" in p:
        raise ScopeError(f"line {lineno}: only a leading '*.' wildcard is supported: {p!r}")
    try:
        return Rule(allow, "host", normalize_host(p), lineno)
    except ValueError as e:
        raise ScopeError(f"line {lineno}: {e}") from e


def _looks_like_cidr(p: str) -> bool:
    return "/" in p and bool(re.match(r"^[0-9a-f:.]+/\d{1,3}$", p))


def _parse_setting(key: str, value: str, lineno: int):
    key = key.strip().lower()
    value = value.strip().lower()
    if key not in DEFAULT_SETTINGS:
        raise ScopeError(f"line {lineno}: unknown setting {key!r} (known: {', '.join(DEFAULT_SETTINGS)})")
    if key in ("light", "active"):
        if value not in TIER_SETTINGS:
            raise ScopeError(f"line {lineno}: {key} must be one of {TIER_SETTINGS}")
        return key, value
    if key == "private_ips":
        if value not in ("deny", "allow"):
            raise ScopeError(f"line {lineno}: private_ips must be deny or allow")
        return key, value
    if key == "resolved_ips":
        if value not in ("public", "listed"):
            raise ScopeError(f"line {lineno}: resolved_ips must be public or listed")
        return key, value
    if key == "ports":
        ranges = []
        for part in value.replace(" ", "").split(","):
            if not part:
                continue
            m = re.match(r"^(\d{1,5})(?:-(\d{1,5}))?$", part)
            lo, hi = (int(m.group(1)), int(m.group(2) or m.group(1))) if m else (0, 0)
            if not m or not 1 <= lo <= hi <= 65535:
                raise ScopeError(f"line {lineno}: ports must look like 80,443,8000-8100 (got {part!r})")
            ranges.append((lo, hi))
        if not ranges:
            raise ScopeError(f"line {lineno}: ports needs at least one port")
        return key, tuple(ranges)
    if key in ("not_before", "not_after"):
        return key, _parse_utc(value, lineno, end_of_day=(key == "not_after"))
    if key == "prohibited":
        names = tuple(sorted({x.strip() for x in value.split(",") if x.strip()}))
        bad = [x for x in names if x not in ACTION_CLASSES]
        if bad or not names:
            raise ScopeError(f"line {lineno}: unknown prohibited action class(es) {bad or value!r}; "
                             f"known: {', '.join(sorted(ACTION_CLASSES))}")
        return key, names
    if key == "rate":
        try:
            r = float(value)
        except ValueError:
            raise ScopeError(f"line {lineno}: rate must be a number") from None
        if not 0 < r <= 100:
            raise ScopeError(f"line {lineno}: rate must be between 0 and 100 requests/second")
        return key, r
    try:  # budget
        b = int(value)
    except ValueError:
        raise ScopeError(f"line {lineno}: budget must be a whole number") from None
    if b < 1:
        raise ScopeError(f"line {lineno}: budget must be at least 1")
    return key, b


def _parse_utc(value: str, lineno: int, end_of_day: bool = False) -> float:
    """'2026-12-01T09:00Z', '2026-12-01 09:00' (UTC) or '2026-12-01' -> epoch seconds.
    A bare date means the start of that day, or for not_after the end of it."""
    v = value.strip().upper().replace("T", " ").rstrip("Z").strip()
    for fmt, is_date in (("%Y-%m-%d %H:%M:%S", False), ("%Y-%m-%d %H:%M", False), ("%Y-%m-%d", True)):
        try:
            t = time.strptime(v, fmt)
        except ValueError:
            continue
        secs = float(calendar.timegm(t))
        return secs + 86400 if (is_date and end_of_day) else secs
    raise ScopeError(f"line {lineno}: dates must look like 2026-12-01T09:00Z or 2026-12-01 (UTC), got {value!r}")


def _fmt_utc(secs: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(secs))


# ---------------------------------------------------------------------------
# The guard
# ---------------------------------------------------------------------------

class ScopeGuard:
    DNS_TIMEOUT = 4.0
    DNS_TTL = 300.0
    DNS_FAIL_TTL = 30.0   # retry failed lookups sooner, so one slow answer doesn't block a host for 5 min
    PREFETCH_WORKERS = 48  # must stay below the lookup pool size (64), see prefetch()

    def __init__(self, rules: List[Rule], settings: dict, source: str = "<text>", sha256: str = "",
                 text: str = ""):
        if not any(r.allow for r in rules):
            raise ScopeError("the scope has no '+' (in scope) rules")
        if settings.get("resolved_ips") == "listed" and not any(r.allow and r.kind == "net" for r in rules):
            raise ScopeError("resolved_ips = listed needs at least one '+' IP range")
        if settings.get("not_before") and settings.get("not_after") and settings["not_before"] >= settings["not_after"]:
            raise ScopeError("not_before must be earlier than not_after")
        self.text = text
        self.rules = rules
        self.settings = dict(DEFAULT_SETTINGS, **settings)
        self.source = source
        self.sha256 = sha256
        self._dns_cache: dict = {}
        self._dns_lock = threading.Lock()
        self._dns_pool = cf.ThreadPoolExecutor(max_workers=64, thread_name_prefix="scope-dns")
        self.resolver = self._system_resolve  # replaceable in tests

    # -- construction ------------------------------------------------------
    @classmethod
    def from_text(cls, text: str, source: str = "<text>") -> "ScopeGuard":
        rules: List[Rule] = []
        settings: dict = {}
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line[0] in "+-":
                rules.append(_parse_rule(line[0], line[1:], lineno))
            elif "=" in line:
                k, v = _parse_setting(*line.split("=", 1), lineno=lineno)
                settings[k] = v
            else:
                raise ScopeError(f"line {lineno}: expected '+ target', '- target' or 'setting = value', got {raw.strip()!r}")
        return cls(rules, settings, source, hashlib.sha256(text.encode()).hexdigest(), text)

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> "ScopeGuard":
        p = Path(path).expanduser().resolve()
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as e:
            raise ScopeError(f"cannot read scope file {p}: {e}") from e
        return cls.from_text(text, str(p))

    @classmethod
    def from_apex(cls, apex: str, deny: Iterable[str] = ()) -> "ScopeGuard":
        """Bugbro's classic scope (apex + all subdomains, minus --deny)."""
        lines = [f"+ {apex}", f"+ *.{apex}"] + [f"- {d}" for d in deny if d]
        return cls.from_text("\n".join(lines), f"apex:{apex}")

    # -- rule matching (no network) -----------------------------------------
    def _match_name(self, host: str) -> Tuple[Optional[bool], Optional[Rule]]:
        for r in self.rules:  # deny wins: check every '-' rule first
            if not r.allow and r.kind in ("host", "wildcard") and (host == r.value or host.endswith("." + r.value)):
                return False, r
        for r in self.rules:
            if r.allow and ((r.kind == "host" and host == r.value) or
                            (r.kind == "wildcard" and host.endswith("." + r.value))):
                return True, r
        return None, None

    def _match_ip(self, ip: IPAddr) -> Tuple[Optional[bool], Optional[Rule]]:
        for r in self.rules:
            if not r.allow and r.kind == "net" and r.net is not None and ip.version == r.net.version and ip in r.net:
                return False, r
        for r in self.rules:
            if r.allow and r.kind == "net" and r.net is not None and ip.version == r.net.version and ip in r.net:
                return True, r
        return None, None

    def _ip_verdict(self, ip: IPAddr) -> Tuple[bool, str, Optional[Rule]]:
        ok, why, rule, _code = self._ip_verdict_code(ip)
        return ok, why, rule

    def _ip_verdict_code(self, ip: IPAddr) -> Tuple[bool, str, Optional[Rule], str]:
        inner = _embedded_v4(ip)
        if inner is not None:  # judge the IPv4 address it really reaches
            ok, why, rule, code = self._ip_verdict_code(inner)
            return ok, f"{ip} embeds {why}", rule, code
        verdict, rule = self._match_ip(ip)
        if verdict is False:
            return False, f"{ip} is listed as out of scope", rule, "out_of_scope"
        if verdict is True:
            return True, f"{ip} is inside an in-scope range", rule, "ok"
        if self.settings["resolved_ips"] == "listed":
            return False, f"{ip} is not inside any in-scope IP range (resolved_ips = listed)", None, "out_of_scope"
        if not ip.is_global and self.settings["private_ips"] == "deny":
            return False, (f"{ip} is a private/internal/reserved address; requests would hit your own "
                           f"network or cloud metadata, not the target (list it with a + rule if intended)"), None, \
                "private_ip"
        return True, f"{ip} is a public address", None, "ok"

    # -- hard limits: ports, engagement window, prohibited actions ---------------
    def port_allowed(self, port: int) -> bool:
        ranges = self.settings.get("ports")
        return not ranges or any(lo <= int(port) <= hi for lo, hi in ranges)

    def ports_text(self) -> str:
        ranges = self.settings.get("ports") or ()
        return ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ranges) or "any"

    def allowed_ports(self, wanted: Iterable[int]) -> List[int]:
        return [p for p in wanted if self.port_allowed(p)]

    def window_problem(self, now: Optional[float] = None) -> Optional[str]:
        """None inside the engagement window, else a sentence saying why not."""
        now = time.time() if now is None else now
        nb, na = self.settings.get("not_before"), self.settings.get("not_after")
        if nb and now < nb:
            return f"the engagement window starts at {_fmt_utc(nb)}"
        if na and now >= na:
            return f"the engagement window ended at {_fmt_utc(na)}"
        return None

    def prohibited(self, action_class: str) -> bool:
        return action_class in (self.settings.get("prohibited") or ())

    def prohibited_tags(self) -> set:
        return {t for c in (self.settings.get("prohibited") or ()) for t in ACTION_CLASSES.get(c, ())}

    # -- DNS ----------------------------------------------------------------
    @staticmethod
    def _system_resolve(host: str) -> List[str]:
        # Trailing dot = fully qualified: the resolver must not append search domains
        # (app.example.com -> app.example.com.corp.local) when the real name fails.
        infos = socket.getaddrinfo(host + ".", None, proto=socket.IPPROTO_TCP)
        out: List[str] = []
        for info in infos:
            a = info[4][0].split("%", 1)[0]
            if a not in out:
                out.append(a)
        return out

    def resolve(self, host: str) -> Tuple[List[str], Optional[str]]:
        now = time.monotonic()
        with self._dns_lock:
            hit = self._dns_cache.get(host)
            if hit and now - hit[0] < (self.DNS_TTL if hit[1] else self.DNS_FAIL_TTL):
                return hit[1], hit[2]
        try:
            ips = self._dns_pool.submit(self.resolver, host).result(timeout=self.DNS_TIMEOUT)
            err = None
        except cf.TimeoutError:
            ips, err = [], "DNS lookup timed out"
        except (OSError, UnicodeError) as e:
            ips, err = [], f"DNS lookup failed: {e}"
        with self._dns_lock:
            self._dns_cache[host] = (now, ips, err)
        return ips, err

    # -- public API ---------------------------------------------------------
    def check_host(self, target: str, resolve: bool = True) -> Decision:
        """resolve=False: is the NAME in scope (data filtering, no DNS, no time window).
        resolve=True: may traffic go there NOW (DNS checked, engagement window enforced)."""
        if resolve:
            closed = self.window_problem()
            if closed:
                try:
                    host = host_of_target(target)
                except ValueError:
                    host = ""
                return Decision(False, target, host, f"outside the engagement window: {closed}", code="outside_window")
        try:
            host = host_of_target(target)
        except ValueError as e:
            return Decision(False, target, "", f"invalid target: {e}", code="invalid_target")
        ip = _as_ip(host)
        if ip is not None:
            ok, why, rule, code = self._ip_verdict_code(ip)
            if ok and rule is None and not any(r.kind == "net" and r.allow for r in self.rules):
                return Decision(False, target, host, "raw IP addresses are only in scope when an IP range is listed")
            if ok and rule is None:
                return Decision(False, target, host, f"{ip} is not inside any in-scope IP range")
            return Decision(ok, target, host, why, str(rule) if rule else None, [str(ip)], code=code)
        verdict, rule = self._match_name(host)
        if verdict is False:
            return Decision(False, target, host, "matches an out-of-scope rule", str(rule))
        if verdict is None:
            return Decision(False, target, host, "not covered by any in-scope rule")
        if not resolve:
            return Decision(True, target, host, "name is in scope (DNS not checked)", str(rule))
        ips, err = self.resolve(host)
        if not ips:  # fail closed: we cannot verify where this name points
            return Decision(False, target, host,
                            f"name is in scope but {err or 'it has no DNS records'}; refusing because the "
                            f"address cannot be verified", str(rule), code="dns_failure")
        for a in ips:
            ipa = _as_ip(a)
            if ipa is None:
                continue
            ok, why, _, code = self._ip_verdict_code(ipa)
            if not ok:
                return Decision(False, target, host, f"name is in scope but resolves to a blocked address: {why}",
                                str(rule), ips, code=code)
        return Decision(True, target, host, "in scope; all resolved addresses allowed", str(rule), ips)

    def check_url(self, url: str, resolve: bool = True) -> Decision:
        try:
            _, _, port, _ = parse_url(url)
        except ValueError as e:
            return Decision(False, url, "", f"invalid URL: {e}", code="invalid_target")
        d = self.check_host(url, resolve=resolve)
        d.target = url
        if d.allowed and not self.port_allowed(port):
            return Decision(False, url, d.host, f"port {port} is not allowed (ports = {self.ports_text()})",
                            d.rule, d.ips, code="port_not_allowed")
        return d

    def prefetch(self, hosts: Iterable[str]) -> None:
        """Warm the DNS cache for many hosts in parallel."""
        uniq = []
        for h in hosts:
            try:
                n = host_of_target(h)
            except ValueError:
                continue
            if _as_ip(n) is None and n not in uniq and self._match_name(n)[0]:
                uniq.append(n)
        if not uniq:
            return
        # resolve() hands each lookup to _dns_pool and waits on it. Running these
        # waiters on _dns_pool itself starved it (every worker waiting for a
        # lookup that had no free worker), so big batches "timed out" and were
        # then refused. The waiters get their own, smaller pool.
        with cf.ThreadPoolExecutor(max_workers=min(self.PREFETCH_WORKERS, len(uniq)),
                                   thread_name_prefix="scope-prefetch") as pool:
            list(pool.map(self.resolve, uniq))

    def filter(self, targets: Iterable[str], resolve: bool = True) -> Tuple[List[str], List[Decision]]:
        targets = list(targets)
        if resolve:
            self.prefetch(targets)
        keep: List[str] = []
        drop: List[Decision] = []
        for t in targets:
            d = self.check_url(t, resolve) if "://" in t else self.check_host(t, resolve)
            (keep.append(t) if d.allowed else drop.append(d))
        return keep, drop

    def describe(self) -> dict:
        return {
            "source": self.source,
            "sha256": self.sha256,
            "in_scope": [str(r) for r in self.rules if r.allow],
            "out_of_scope": [str(r) for r in self.rules if not r.allow],
            "settings": {k: v for k, v in self.settings.items() if k not in ("ports", "not_before", "not_after")},
            "hard_limits": {
                "ports": self.ports_text(),
                "not_before": _fmt_utc(self.settings["not_before"]) if self.settings.get("not_before") else None,
                "not_after": _fmt_utc(self.settings["not_after"]) if self.settings.get("not_after") else None,
                "window_now": self.window_problem() or "open",
                "prohibited": list(self.settings.get("prohibited") or ()),
                "note": "Hard limits cannot be widened by any approval.",
            },
            "notes": [
                "'*.example.com' covers subdomains only; list 'example.com' separately for the apex.",
                "A '-' rule also blocks every subdomain under it, and always wins over '+'.",
                "Names that resolve to private/internal addresses are blocked unless that range is listed.",
                "Names whose DNS lookup fails are refused (fail closed); passive lookups do not need DNS.",
            ],
        }


SCOPE_TEMPLATE = """\
# Bugbro Agent scope file
# Copy the program's scope here. Only what is listed with + can be touched.
#   +  in scope          -  out of scope (always wins, also blocks subdomains)
#   example.com    exactly this host
#   *.example.com  any subdomain of example.com (not example.com itself)
#   203.0.113.0/24 an IP range, or a single IP

+ example.com
+ *.example.com
- admin.example.com

# Settings (optional)
light       = allow   # GET/HEAD requests and HTTP probes: allow | ask | deny
active      = ask     # port scans, fuzzing, vuln scanners, POST/PUT/DELETE: ask | allow | deny
rate        = 5       # max requests per second, per host
budget      = 5000    # max requests per agent session
private_ips = deny    # in-scope names resolving to private/internal IPs: deny | allow
resolved_ips = public # public: any public IP | listed: resolved IPs must be inside a + IP range

# Hard limits (optional). Nothing, not even a human approval, can widen these.
# ports      = 80,443,8443          # only these ports (ranges like 8000-8100 work too)
# not_before = 2026-12-01T09:00Z    # engagement window start, UTC
# not_after  = 2026-12-14T18:00Z    # engagement window end, UTC
# prohibited = takeover,deep        # never: nmap ports dirs params crawl active_checks deep takeover
#                                   #        smart_active http_write ... (see ACTION_CLASSES)
"""


if __name__ == "__main__":  # tiny CLI: python3 scope_guard.py scope.txt host-or-url ...
    import json
    import sys
    if len(sys.argv) < 3:
        print("usage: python3 scope_guard.py SCOPE_FILE TARGET [TARGET ...]", file=sys.stderr)
        sys.exit(2)
    try:
        g = ScopeGuard.from_file(sys.argv[1])
    except ScopeError as e:
        print(f"scope error: {e}", file=sys.stderr)
        sys.exit(2)
    results = [(g.check_url(t) if "://" in t else g.check_host(t)).as_dict() for t in sys.argv[2:]]
    print(json.dumps(results, indent=2))
    sys.exit(0 if all(r["allowed"] for r in results) else 1)
