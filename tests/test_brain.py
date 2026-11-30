"""Tests for the rule brain (bugbro_brain.py) and its hooks in bugbro.py and
bugbro_agent.py: every rule (unit tests with a fake fetch AND live tests against a
stdlib http.server on 127.0.0.1 through the real ScopeGuard with a fake resolver),
a golden multi-hop scope test, the sensors, the safety gates (scope, tier, budget,
rate limit, per-target caps, own-origin only), the circuit breakers, and the
step_tierA fixes.

No test sends traffic anywhere except 127.0.0.1. Run from the repo root:
    python3 -m unittest discover -s tests -v
"""
import ast
import base64
import contextlib
import hashlib
import hmac
import io
import json
import struct
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import bugbro_brain as brain  # noqa: E402
from scope_guard import ScopeGuard  # noqa: E402

# Every rule must have a unit test class here AND a live test in LiveRules (RuleCoverage checks both).
RULE_TESTS = {
    "wordpress": "WordPressRule",
    "spring_actuator": "SpringActuatorRule",
    "graphql": "GraphQLRule",
    "git_exposure": "GitExposureRule",
    "cloud_bucket": "CloudBucketRule",
    "http_auth": "HttpAuthRule",
    "iis_shortname": "IISRules",
    "iis_shortname_enum": "IISRules",
    "dir_listing": "DirListingRule",
    "jwt": "JWTRule",
    "body_finding": "BodyFindingRule",
    "params": "ParamsRule",
    "exposed_service": "ExposedServiceRule",
    "login_form": "LoginFormRule",
    "cloud_bucket_note": "CloudBucketNoteRule",
}


def in_example(host):
    return host == "example.com" or host.endswith(".example.com")


def make_jwt(header, payload, sig="c2lnbmF0dXJlLXZhbHVl", secret=None):
    def enc(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    head = f"{enc(header)}.{enc(payload)}"
    if secret is not None:
        sig = base64.urlsafe_b64encode(hmac.new(secret.encode(), head.encode(), hashlib.sha256).digest()).decode().rstrip("=")
    return f"{head}.{sig}"


def ntlm_type2(names):
    """A minimal NTLM challenge message carrying the given AV pairs (test fixture)."""
    av = b""
    for av_id, value in names:
        v = value.encode("utf-16le")
        av += struct.pack("<HH", av_id, len(v)) + v
    av += struct.pack("<HH", 0, 0)
    target = "CORP".encode("utf-16le")
    head_len = 56
    msg = struct.pack("<8sIHHIIQQHHI", b"NTLMSSP\x00", 2, len(target), len(target), head_len, 0xA2898205,
                      0x1122334455667788, 0, len(av), len(av), head_len + len(target))
    msg += b"\x0a\x00\x61\x4a\x00\x00\x00\x0f"
    return base64.b64encode(msg + target + av).decode()


class FakeWeb:
    """Stands in for bugbro.py's fetch. Records every call; answers from a table
    keyed by (method, url) or url. Unknown URLs get `default` (a 404 unless set)."""

    def __init__(self, table=None, default=(404, "not found")):
        self.table = table or {}
        self.default = default
        self.calls = []

    def __call__(self, method, url, headers, data):
        self.calls.append((method, url, data))
        hit = self.table.get((method, url), self.table.get(url, self.default))
        status, body = hit[0], hit[1]
        hdrs = hit[2] if len(hit) > 2 else {}
        return brain.Response(status, hdrs, body.encode() if isinstance(body, str) else body)


def run(signals, max_tier="active", web=None, scope=in_example, facts=None, rules=brain.RULES, **kw):
    web = web if web is not None else FakeWeb()
    b = brain.Brain(rules, max_tier=max_tier, fetch=web, scope_ok=scope, facts=facts,
                    random_path=lambda: "/random-baseline", **kw)
    b.run(signals)
    return b, web


def host_signal(kind, origin, source="test"):
    _, host, _ = brain.split_url(origin)
    return brain.Signal(kind, origin, source, host=host, origin=origin)


def url_signal(kind, url, source="test"):
    origin, host, path = brain.split_url(url)
    return brain.Signal(kind, url, source, host=host, origin=origin, path=path)


def of_rule(b, rule):
    return [d for d in b.decisions if d.rule == rule]


# ============================================================================
# Unit tests, one class per rule (fake fetch)
# ============================================================================

class WordPressRule(unittest.TestCase):
    O = "https://blog.example.com"

    def table(self):
        return {f"{self.O}/wp-json/wp/v2/users": (200, '[{"slug":"admin"},{"slug":"editor"}]'),
                f"{self.O}/xmlrpc.php": (405, "XML-RPC server accepts POST requests only."),
                f"{self.O}/readme.html": (200, "<h1>WordPress</h1><br/> Version 6.4.2"),
                f"{self.O}/wp-content/debug.log": (200, "[01-Jan] PHP Warning: foo in /var/www/a.php")}

    def test_finds_leaks_and_chains_to_the_login_note(self):
        b, web = run([host_signal("tech:wordpress", self.O, "04_visual: subdomains/httpx_profile.txt")],
                     max_tier="light", web=FakeWeb(self.table()))
        wp = of_rule(b, "wordpress")[0]
        self.assertEqual(wp.action, "ran")
        self.assertEqual(wp.severity, "high")  # public debug.log
        self.assertTrue(wp.reason.startswith("fired: tech:wordpress seen in 04_visual"))
        text = " ".join(wp.results)
        for want in ("admin, editor", "xmlrpc.php is enabled", "WordPress 6.4.2", "debug.log is public"):
            self.assertIn(want, text)
        self.assertEqual([c[1] for c in web.calls][0], self.O + "/random-baseline")  # catch-all baseline first
        self.assertEqual(len(web.calls), 5)
        self.assertTrue(all(c[1].startswith(self.O + "/") and c[0] == "GET" for c in web.calls))
        login = of_rule(b, "login_form")[0]  # a second decision, triggered by the first
        self.assertEqual(login.parent, wp.id)
        self.assertIn("rule wordpress", login.source)
        self.assertEqual(login.target, f"{self.O}/wp-login.php")

    def test_catch_all_host_does_not_fake_findings(self):
        page = "<html>Welcome to our WordPress site Version 6.4.2 PHP Warning: x</html>"
        b, _ = run([host_signal("tech:wordpress", self.O)], max_tier="light", web=FakeWeb(default=(200, page)))
        wp = of_rule(b, "wordpress")[0]
        self.assertEqual(wp.results, ["no common WordPress leaks found"])
        self.assertIn("catch-all", b.host_tags["blog.example.com"])

    def test_quiet_site_is_not_a_finding(self):
        b, _ = run([host_signal("tech:wordpress", self.O)], max_tier="light")
        wp = of_rule(b, "wordpress")[0]
        self.assertEqual(wp.results, ["no common WordPress leaks found"])
        self.assertEqual(wp.severity, "info")
        self.assertEqual(b.summary()["findings"], 0)

    def test_one_run_per_host(self):
        b, web = run([host_signal("tech:wordpress", "https://blog.example.com"),
                      host_signal("tech:wordpress", "http://blog.example.com:8080")], max_tier="light")
        self.assertEqual(len(of_rule(b, "wordpress")), 1)
        self.assertEqual(len(web.calls), 5)

    def test_notes_ceiling_sends_nothing_and_queues(self):
        b, web = run([host_signal("tech:wordpress", self.O)], max_tier="notes")
        self.assertEqual(web.calls, [])
        d = of_rule(b, "wordpress")[0]
        self.assertEqual(d.action, "needs_approval")
        self.assertEqual(d.queue_id, "q1")
        self.assertIn("--brain light", d.reason)
        self.assertEqual(b.queue[0]["rule"], "wordpress")


class SpringActuatorRule(unittest.TestCase):
    O = "https://app.example.com:8443"

    def test_public_actuator(self):
        links = {"_links": {"self": {}, "health": {}, "env": {}, "heapdump": {}}}
        web = FakeWeb({f"{self.O}/actuator": (200, json.dumps(links)),
                       f"{self.O}/actuator/env": (200, '{"activeProfiles":[],"propertySources":[]}'),
                       f"{self.O}/actuator/health": (200, '{"status":"UP"}')})
        b, web = run([host_signal("tech:spring", self.O)], max_tier="light", web=web)
        d = of_rule(b, "spring_actuator")[0]
        text = " ".join(d.results)
        self.assertIn("lists 3 endpoint(s), including env, heapdump", text)
        self.assertIn("/actuator/env is public", text)
        self.assertEqual(d.severity, "high")
        self.assertTrue(any("heapdump" in m for m in d.manual))
        self.assertEqual(len(web.calls), 4)  # baseline + 3

    def test_sensor_spots_spring_boot(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "subdomains").mkdir()
            (Path(td) / "subdomains" / "httpx_profile.txt").write_text(
                "\x1b[32mhttps://app.example.com:8443\x1b[0m [404] [Whitelabel Error Page] [Java]\n"
                "https://shop.example.com [200] [Shop] [Spring,Java]\n"
                "https://www.example.com [200] [Spring sale] [Nginx]\n")
            sigs = brain.collect_signals(Path(td), in_example)
        self.assertEqual(sorted(s.value for s in sigs if s.kind == "tech:spring"),
                         ["https://app.example.com:8443", "https://shop.example.com"])


class GraphQLRule(unittest.TestCase):
    EP = "https://api.example.com/graphql"

    def test_introspection_on(self):
        body = json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": {"name": "M"},
                                                 "types": [{"name": "User"}, {"name": "Query"}]}}})
        b, web = run([url_signal("graphql_endpoint", self.EP)], web=FakeWeb({("POST", self.EP): (200, body)}))
        d = of_rule(b, "graphql")[0]
        self.assertEqual(d.action, "ran")
        self.assertIn("introspection is ON: 2 types, with mutations", d.results[0])
        self.assertEqual(d.severity, "low")
        method, url, data = web.calls[0]
        self.assertEqual((method, url), ("POST", self.EP))
        self.assertIn(b"__schema", data)

    def test_introspection_off(self):
        b, _ = run([url_signal("graphql_endpoint", self.EP)],
                   web=FakeWeb({("POST", self.EP): (400, '{"errors":[{"message":"introspection disabled"}]}')}))
        self.assertIn("introspection is off (HTTP 400)", of_rule(b, "graphql")[0].results[0])

    def test_reuses_what_tierA_already_checked(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "graphql").mkdir()
            (Path(td) / "graphql" / "notes.txt").write_text(f"{self.EP}?x=1: INTROSPECTION-ENABLED\n")
            b, web = run([url_signal("graphql_endpoint", self.EP)], facts=brain.Facts(Path(td)))
        d = of_rule(b, "graphql")[0]
        self.assertEqual(d.action, "reused")
        self.assertEqual(web.calls, [])
        self.assertIn("answered from earlier output", d.reason)

    def test_needs_approval_on_light(self):
        b, web = run([url_signal("graphql_endpoint", self.EP)], max_tier="light")
        d = of_rule(b, "graphql")[0]
        self.assertEqual(d.action, "needs_approval")
        self.assertIn("--brain active", d.reason)
        self.assertIn("smart_active", b.queue[0]["unlock"])
        self.assertEqual(web.calls, [])

    def test_query_variants_are_one_endpoint(self):
        b, web = run([url_signal("graphql_endpoint", self.EP + "?a=1"), url_signal("graphql_endpoint", self.EP + "?a=2")])
        self.assertEqual(len(of_rule(b, "graphql")), 1)


class GitExposureRule(unittest.TestCase):
    O = "https://app.example.com"

    def test_public_git(self):
        web = FakeWeb({f"{self.O}/.git/HEAD": (200, "ref: refs/heads/main\n"),
                       f"{self.O}/.git/config": (200, "[core]\n\trepositoryformatversion = 0\n")})
        b, web = run([host_signal("web", self.O)], max_tier="light", web=web)
        d = of_rule(b, "git_exposure")[0]
        self.assertEqual(d.severity, "high")
        self.assertIn("/.git/HEAD, /.git/config", d.results[0])

    def test_catch_all_is_not_a_git_folder(self):
        b, _ = run([host_signal("web", self.O)], max_tier="light", web=FakeWeb(default=(200, "<html>home</html>")))
        self.assertIn("catch-all", of_rule(b, "git_exposure")[0].results[0])

    def test_once_per_host_port(self):
        b, web = run([host_signal("web", self.O), url_signal("web", self.O + "/other")], max_tier="light")
        self.assertEqual(len(of_rule(b, "git_exposure")), 1)


class CloudBucketRule(unittest.TestCase):
    def test_in_scope_name_with_missing_bucket(self):
        o = "https://files.example.com"
        b, web = run([host_signal("tech:cloud-storage", o)], max_tier="light",
                     web=FakeWeb({o + "/": (404, "<Error><Code>NoSuchBucket</Code></Error>")}))
        d = of_rule(b, "cloud_bucket")[0]
        self.assertEqual(d.severity, "high")
        self.assertIn("possible takeover", d.results[0])
        self.assertEqual(len(web.calls), 1)

    def test_open_listing(self):
        o = "https://files.example.com"
        b, _ = run([host_signal("tech:cloud-storage", o)], max_tier="light",
                   web=FakeWeb({o + "/": (200, "<ListBucketResult><Contents/></ListBucketResult>")}))
        self.assertIn("list its files", of_rule(b, "cloud_bucket")[0].results[0])

    def test_bucket_host_only_checked_when_the_scope_lists_it(self):
        refs = json.dumps({"s3_bucket_url": ["https://acme-assets.s3.amazonaws.com/app.js"]})
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "regex").mkdir()
            (Path(td) / "regex" / "secrets_hits.json").write_text(refs)
            g = ScopeGuard.from_text("+ *.example.com\n+ acme-assets.s3.amazonaws.com\n")
            listed = lambda h: g.check_host(h, resolve=False).allowed  # noqa: E731
            sigs = brain.collect_signals(Path(td), listed)
        self.assertEqual((sigs[0].host, sigs[0].distance), ("acme-assets.s3.amazonaws.com", 0))
        b, web = run(sigs, max_tier="light", scope=listed)
        self.assertEqual([c[1] for c in web.calls], ["https://acme-assets.s3.amazonaws.com/"])
        self.assertEqual(of_rule(b, "cloud_bucket_note"), [])


class HttpAuthRule(unittest.TestCase):
    O = "https://intranet.example.com"

    def test_basic_realm_is_a_note(self):
        web = FakeWeb({f"{self.O}/": (401, "", {"www-authenticate": 'Basic realm="Staff area"'})})
        b, web = run([host_signal("status:401", self.O)], max_tier="light", web=web)
        d = of_rule(b, "http_auth")[0]
        self.assertIn('basic), realm "Staff area"', d.results[0])
        self.assertEqual(len(web.calls), 1)
        self.assertTrue(all("authorization" not in str(c).lower() for c in web.calls))

    def test_ntlm_reveals_internal_names_at_distance_one(self):
        t2 = ntlm_type2([(2, "CORP"), (3, "web01.corp.local"), (4, "corp.local")])

        def fetch(method, url, headers, data):
            if headers.get("Authorization", "").startswith("NTLM "):
                return brain.Response(401, {"www-authenticate": "NTLM " + t2})
            return brain.Response(401, {"www-authenticate": "Negotiate, NTLM"})
        b = brain.Brain(brain.RULES, max_tier="light", fetch=fetch, scope_ok=in_example)
        b.run([host_signal("status:401", self.O)])
        d = of_rule(b, "http_auth")[0]
        self.assertIn("dns_computer=web01.corp.local", " ".join(d.results))
        hosts = {s.value: s.distance for s in b.signals if s.kind == "host"}
        self.assertEqual(hosts, {"web01.corp.local": 1, "corp.local": 1})

    def test_parse_ntlm_rejects_garbage(self):
        self.assertEqual(brain.parse_ntlm_challenge("bm90IG50bG0="), {})
        self.assertEqual(brain.parse_ntlm_challenge("%%%"), {})
        self.assertEqual(brain.parse_ntlm_challenge(brain.NTLM_NEGOTIATE), {})  # a type 1, not a type 2


class IISRules(unittest.TestCase):
    O = "https://legacy.example.com"

    def web(self):
        return FakeWeb({f"{self.O}/*~1*/a.aspx": (404, "nf"), f"{self.O}/bbzq9w7x*~1*/a.aspx": (400, "bad")})

    def test_short_names_then_queue_enumeration_for_a_human(self):
        b, web = run([host_signal("tech:iis", self.O)], max_tier="active", web=self.web())
        self.assertIn("look readable", of_rule(b, "iis_shortname")[0].results[0])
        enum = of_rule(b, "iis_shortname_enum")[0]
        self.assertEqual(enum.action, "queued")
        self.assertEqual(enum.queue_id, "q1")
        self.assertEqual(b.queue[0]["command"], f"shortscan {self.O}/")
        self.assertEqual(len(web.calls), 2)  # the brute force itself is never sent

    def test_enumeration_needs_approval_on_light(self):
        b, _ = run([host_signal("tech:iis", self.O)], max_tier="light", web=self.web())
        self.assertEqual(of_rule(b, "iis_shortname_enum")[0].action, "needs_approval")

    def test_no_difference_no_queue(self):
        b, _ = run([host_signal("tech:iis", self.O)], max_tier="active")
        self.assertEqual(of_rule(b, "iis_shortname_enum"), [])
        self.assertEqual(b.queue, [])


class DirListingRule(unittest.TestCase):
    URL = "https://files.example.com/pub/"

    def listing(self):
        return ('<html><title>Index of /pub</title><h1>Index of /pub</h1><a href="?C=N;O=D">Name</a>'
                '<a href="../">Parent</a><a href="docs/">docs/</a><a href="backup.zip">backup.zip</a>'
                '<a href="https://cdn.other.org/x.js">x</a></html>')

    def test_listing_links_become_signals(self):
        b, web = run([url_signal("url_dir", self.URL)], max_tier="light",
                     web=FakeWeb({self.URL: (200, self.listing())}))
        d = of_rule(b, "dir_listing")[0]
        self.assertIn("directory listing with 3 entries", d.results[0])
        got = {(s.kind, s.value, s.distance) for s in b.signals}
        self.assertIn(("url_dir", "https://files.example.com/pub/docs/", 0), got)
        self.assertIn(("url", "https://files.example.com/pub/backup.zip", 0), got)
        self.assertIn(("url", "https://cdn.other.org/x.js", 1), got)
        self.assertFalse(any("cdn.other.org" in c[1] for c in web.calls))

    def test_not_a_listing(self):
        b, _ = run([url_signal("url_dir", self.URL)], max_tier="light", web=FakeWeb({self.URL: (200, "<p>hi</p>")}))
        self.assertIn("not a listing", of_rule(b, "dir_listing")[0].results[0])


class JWTRule(unittest.TestCase):
    NOW = 1_800_000_000

    def check(self, token):
        return brain._jwt(brain.Signal("jwt", token, "test"), None, brain.Facts(None), now=self.NOW)

    def test_unsigned_token_is_high(self):
        out = self.check(make_jwt({"alg": "none"}, {"sub": "1", "exp": self.NOW + 60}, sig=""))
        self.assertEqual(out.severity, "high")
        self.assertIn("not signed", out.results[0])

    def test_weak_secret_found_offline(self):
        out = self.check(make_jwt({"alg": "HS256"}, {"sub": "1", "exp": self.NOW + 60}, secret="secret"))
        self.assertIn("the secret is 'secret'", out.results[0])
        self.assertEqual(out.severity, "high")
        self.assertIsNone(brain.weak_jwt_secret(make_jwt({"alg": "HS256"}, {"a": 1}, secret="Long-Random-Secret-1")))

    def test_hs256_without_expiry_and_with_a_password(self):
        out = self.check(make_jwt({"alg": "HS256"}, {"sub": "1", "password": "x", "role": "user"}))
        text = " ".join(out.results)
        self.assertIn("never expires", text)
        self.assertIn("sensitive-looking fields: password", text)
        self.assertEqual(out.severity, "medium")
        self.assertTrue(any("hashcat" in m for m in out.manual))

    def test_key_headers_and_long_life(self):
        out = self.check(make_jwt({"alg": "RS256", "jku": "https://x/keys", "kid": "1"},
                                  {"iat": self.NOW, "exp": self.NOW + 90 * 86400}))
        self.assertIn("valid for 90 days", " ".join(out.results))
        self.assertEqual(out.severity, "low")

    def test_expired_and_garbage(self):
        out = self.check(make_jwt({"alg": "RS256"}, {"iat": self.NOW - 7200, "exp": self.NOW - 3600}))
        self.assertTrue(any(r.startswith("expired on") for r in out.results))
        self.assertIn("does not decode", self.check("eyJnotbase64!!.eyJalsonot.x").results[0])

    def test_sends_nothing_and_never_prints_the_token(self):
        tok = make_jwt({"alg": "none"}, {"sub": "1"}, sig="")
        b, web = run([brain.Signal("jwt", tok, "09_regex: regex/secrets_hits.json")], scope=lambda h: True)
        self.assertEqual(web.calls, [])
        with tempfile.TemporaryDirectory() as td:
            for path, _ in brain.write_report(Path(td), b):
                self.assertNotIn(tok, path.read_text(), path.name)


class BodyFindingRule(unittest.TestCase):
    def test_scan_body_finds_each_kind(self):
        java = "java.lang.NullPointerException: boom\n\tat com.acme.web.Handler.run(Handler.java:42)\n"
        self.assertEqual(brain.scan_body(java)[0], [("stack_trace", "Java stack trace or debug page")])
        self.assertEqual(brain.scan_body("Traceback (most recent call last):\n  File x")[0][0][0], "stack_trace")
        self.assertEqual(brain.scan_body("Server Error in '/' Application.")[0][0][1], ".NET stack trace or debug page")
        names = [n for n, _ in brain.scan_body('x rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA== y '
                                               '<input name="__VIEWSTATE" value="/wEPDwUKLTEyMzQ1Njc4OQ==">')[0]]
        self.assertEqual(names, ["java_serialized", "viewstate_unencrypted"])
        self.assertEqual(brain.scan_body("<p>plain page</p>"), ([], []))

    def test_findings_from_earlier_steps_become_decisions(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "regex").mkdir()
            (Path(td) / "regex" / "body_findings.json").write_text(json.dumps({
                "stack_trace": [{"url": "https://app.example.com/x?id=1", "detail": "Java stack trace or debug page"}],
                "dir_listing": [{"url": "https://app.example.com/up/", "detail": "listing",
                                 "links": ["https://app.example.com/up/a.sql", "https://evil.org/z"]}]}))
            sigs = brain.collect_signals(Path(td), in_example)
        b, web = run(sigs, max_tier="notes")
        self.assertEqual(web.calls, [])
        found = of_rule(b, "body_finding")
        self.assertEqual(sorted(d.signal for d in found), ["finding:dir_listing", "finding:stack_trace"])
        self.assertIn(("url", "https://evil.org/z", 1), {(s.kind, s.value, s.distance) for s in b.signals})


class ParamsRule(unittest.TestCase):
    def test_routing(self):
        urls = ["https://a.example.com/go?next=FUZZ", "https://a.example.com/v?file=FUZZ",
                "https://a.example.com/u?user_id=FUZZ&x=1", "https://a.example.com/p?color=FUZZ",
                "https://a.example.com/r?cmd=FUZZ"]
        r = brain.route_params(urls)
        self.assertEqual(r["redirect"], [urls[0]])
        self.assertEqual(r["lfi"], [urls[1]])
        self.assertEqual(r["idor"], [urls[2]])
        self.assertEqual(r["rce"], [urls[4]])
        self.assertNotIn(urls[3], sum(r.values(), []))
        self.assertIn(urls[0], r["ssrf"])

    def test_one_note_per_class(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "fuzz.txt").write_text("https://a.example.com/u?id=FUZZ\nhttps://a.example.com/o?order_id=FUZZ\n")
            sigs = brain.collect_signals(Path(td), in_example)
        b, web = run(sigs, max_tier="notes")
        d = next(d for d in of_rule(b, "params") if d.signal == "params:idor")
        self.assertIn("2 URL(s); parameters: id, order_id", d.results[0])
        self.assertEqual(web.calls, [])


class ExposedServiceRule(unittest.TestCase):
    def test_open_ports_become_notes_only(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "port_scanning").mkdir()
            (Path(td) / "port_scanning" / "naabu.txt").write_text(
                "db.example.com:6379\ndb.example.com:443\nevil.org:22\n")
            (Path(td) / "port_scanning" / "rustscan.txt").write_text("Open example.com:22\n")
            sigs = brain.collect_signals(Path(td), in_example)
        b, web = run(sigs, max_tier="active", scope=lambda h: True)
        got = sorted(d.results[0] for d in of_rule(b, "exposed_service"))
        self.assertEqual(got, ["Redis is open at db.example.com:6379", "SSH is open at example.com:22"])
        self.assertEqual(web.calls, [])
        self.assertTrue(all("brute force" in d.manual[0] for d in of_rule(b, "exposed_service")))


class LoginFormRule(unittest.TestCase):
    def test_checklist_note_without_requests(self):
        b, web = run([url_signal("login_form", "https://www.example.com/account/login")])
        d = of_rule(b, "login_form")[0]
        self.assertEqual(web.calls, [])
        self.assertTrue(any("lockout" in m for m in d.manual))

    def test_sensor_finds_login_pages_only(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "parameter_files").mkdir()
            (Path(td) / "parameter_files" / "all_parameters.txt").write_text(
                "https://www.example.com/account/login?next=/home\n"
                "https://www.example.com/users/sign_in\n"
                "https://www.example.com/blog/login-tips\n"
                "https://evil.org/login\n")
            sigs = brain.collect_signals(Path(td), in_example)
        self.assertEqual(sorted(s.value for s in sigs if s.kind == "login_form" and s.distance == 0),
                         ["https://www.example.com/account/login", "https://www.example.com/users/sign_in"])

    def test_manual_list_is_grouped_once(self):
        b, _ = run([url_signal("login_form", "https://a.example.com/login"),
                    url_signal("login_form", "https://b.example.com/signin")])
        with tempfile.TemporaryDirectory() as td:
            brain.write_report(Path(td), b)
            man = (Path(td) / "manual_tests.md").read_text()
        self.assertEqual(man.count("lockout"), 1)


class CloudBucketNoteRule(unittest.TestCase):
    def test_out_of_scope_buckets_are_noted_not_contacted(self):
        refs = {"s3_bucket_url": ["https://acme-assets.s3.amazonaws.com/a.js", "s3://acme-backup/db.sql"],
                "gcs_bucket_url": ["https://storage.googleapis.com/acme-media/x.png", "gs://acme-logs/y"],
                "azure_blob_url": ["https://acmestore.blob.core.windows.net/public/z.png"]}
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "regex").mkdir()
            (Path(td) / "regex" / "secrets_hits.json").write_text(json.dumps(refs))
            sigs = brain.collect_signals(Path(td), in_example)
        self.assertEqual(sorted(s.value for s in sigs if s.kind == "bucket"),
                         ["azure:acmestore/public", "gcs:acme-logs", "gcs:acme-media", "s3:acme-assets", "s3:acme-backup"])
        self.assertTrue(all(s.origin == "" and s.distance == 1 for s in sigs))
        b, web = run(sigs, max_tier="active", scope=lambda h: True)  # even with everything allowed
        self.assertEqual(web.calls, [])
        notes = of_rule(b, "cloud_bucket_note")
        self.assertEqual(len(notes), 5)
        self.assertTrue(all("did not contact it" in d.results[0] for d in notes))
        self.assertEqual(of_rule(b, "cloud_bucket"), [])


class RuleCoverage(unittest.TestCase):
    def test_every_rule_has_unit_and_live_tests(self):
        self.assertEqual(sorted(RULE_TESTS), sorted(r.id for r in brain.RULES))
        for cls in set(RULE_TESTS.values()):
            self.assertTrue(any(n.startswith("test_") for n in dir(globals()[cls])), cls)
        live = {n[len("test_live_"):] for n in dir(LiveRules) if n.startswith("test_live_")}
        self.assertEqual(live, set(RULE_TESTS))

    def test_rules_are_well_formed(self):
        ids = [r.id for r in brain.RULES]
        self.assertEqual(len(ids), len(set(ids)))
        for r in brain.RULES:
            self.assertIn(r.tier, ("notes", "light", "active"), r.id)
            self.assertIn(r.per, brain.DEDUP_LEVELS, r.id)
            self.assertTrue(r.watches and r.why and r.title, r.id)
            if r.tier == "notes":
                self.assertEqual(r.max_requests, 0, r.id)
            self.assertLessEqual(r.max_distance, 1, r.id)
            if r.tier != "notes":
                self.assertEqual(r.max_distance, 0, r.id)  # only notes may look past the scope

    def test_describe_rules_follows_the_tier(self):
        light = " ".join(brain.describe_rules("light"))
        self.assertNotIn("graphql", light)
        self.assertIn("graphql", " ".join(brain.describe_rules("active")))
        self.assertEqual(brain.describe_rules("off"), [])


# ============================================================================
# Safety gates (fake fetch)
# ============================================================================

def probe_rule(fn, tier="light", max_requests=5, watches=("x",), **kw):
    return brain.Rule("probe_test", "test rule", watches, tier, "test", fn, max_requests=max_requests, **kw)


class Safety(unittest.TestCase):
    def test_module_imports_no_network_library(self):
        tree = ast.parse((ROOT / "bugbro_brain.py").read_text())
        mods = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                mods.add(node.module or "")
            elif isinstance(node, ast.Name):
                self.assertNotEqual(node.id, "http_fetch")
        bad = {m for m in mods if m.split(".")[0] in {"socket", "http", "ssl", "subprocess", "requests", "asyncio",
                                                      "bugbro", "urllib"} and m != "urllib.parse"}
        self.assertEqual(bad, set())

    def test_probe_only_reaches_its_own_origin(self):
        def fn(sig, probe, facts):
            probe.get("https://other.example.com/x")
            probe.get("http://app.example.com/x")
            probe.get("https://evil.org/")
            probe.get("https://app.example.com.evil.org/")
            return brain.Outcome(results=["done"])
        b, web = run([host_signal("x", "https://app.example.com")], rules=[probe_rule(fn)], scope=lambda h: True)
        self.assertEqual(web.calls, [])
        self.assertEqual(len([r for r in b.decisions[0].requests if r.startswith("REFUSED")]), 4)

    def test_out_of_scope_signal_is_blocked(self):
        blocked = []
        b, web = run([host_signal("tech:wordpress", "https://lan.example.com")], scope=lambda h: h != "lan.example.com",
                     on_blocked=lambda u, w: blocked.append(u))
        self.assertEqual(web.calls, [])
        d = of_rule(b, "wordpress")[0]
        self.assertEqual(d.action, "blocked_scope")
        self.assertIn("failed the scope check", d.reason)
        self.assertEqual(blocked, ["https://lan.example.com"])

    def test_distance_is_bookkeeping_not_permission(self):
        far = brain.Signal("tech:wordpress", "https://blog.other.org", "x", host="blog.other.org",
                           origin="https://blog.other.org", distance=1)
        b, web = run([far], scope=lambda h: True)  # even a permissive traffic check is never reached
        self.assertEqual(web.calls, [])
        self.assertEqual(b.decisions, [])
        self.assertEqual(b.summary()["signals_out_of_scope"], 1)

    def test_scope_is_checked_again_for_every_request(self):
        answers = iter([True, True, False])  # decide, 1st request ok (baseline + request), then DNS changes
        b, web = run([host_signal("tech:wordpress", "https://blog.example.com")], max_tier="light",
                     scope=lambda h: next(answers, False))
        self.assertEqual(len(web.calls), 2)
        self.assertTrue(any("scope check" in r for r in of_rule(b, "wordpress")[0].requests))

    def test_light_rule_cannot_post_and_notes_rule_cannot_send(self):
        def post(sig, probe, facts):
            probe.post_json("/x", {"a": 1})
            return brain.Outcome()

        def get(sig, probe, facts):
            probe.get("/")
            return brain.Outcome()
        b, web = run([host_signal("x", "https://app.example.com")], rules=[probe_rule(post, tier="light")])
        self.assertIn("needs an active-tier rule", b.decisions[0].requests[0])
        b, web2 = run([host_signal("x", "https://app.example.com")], rules=[probe_rule(get, tier="notes", max_requests=0)])
        self.assertIn("only writes notes", b.decisions[0].requests[0])
        self.assertEqual(web.calls + web2.calls, [])

    def test_tier_ceiling(self):
        sigs = [host_signal("tech:wordpress", "https://blog.example.com"),
                host_signal("tech:spring", "https://app.example.com"),
                url_signal("graphql_endpoint", "https://api.example.com/graphql"),
                url_signal("login_form", "https://www.example.com/login")]
        b, web = run(sigs, max_tier="notes")
        self.assertEqual(web.calls, [])
        self.assertEqual({d.rule for d in b.decisions if d.action == "ran"}, {"login_form"})
        self.assertEqual(b.summary()["needs_approval"], 3)
        b, web = run(sigs, max_tier="light")
        self.assertNotIn("POST", {c[0] for c in web.calls})
        b, web = run(sigs, max_tier="active")
        self.assertIn("POST", {c[0] for c in web.calls})

    def test_total_budget(self):
        sigs = [host_signal("tech:wordpress", "https://blog.example.com"),
                host_signal("tech:spring", "https://app.example.com")]
        b, web = run(sigs, max_tier="light", budget=2)
        self.assertEqual(len(web.calls), 2)
        d = of_rule(b, "spring_actuator")[0]
        self.assertEqual(d.action, "over_budget")
        self.assertIn("--brain-budget", d.reason)

    def test_per_target_request_cap(self):
        def fn(sig, probe, facts):
            for _ in range(3):
                probe.get("/")
            return brain.Outcome()
        b, web = run([host_signal("x", "https://app.example.com")], rules=[probe_rule(fn, max_requests=1)])
        self.assertEqual(len(web.calls), 1)

    def test_rate_limit_and_slower_waf_hosts(self):
        now = [100.0]
        slept = []

        def sleep(s):
            slept.append(round(s, 3))
            now[0] += s
        b, web = run([host_signal("tech:wordpress", "https://blog.example.com")], max_tier="light",
                     rate=2, clock=lambda: now[0], sleep=sleep)
        self.assertEqual(len(web.calls), 5)
        self.assertEqual(slept, [0.5] * 4)
        slept.clear()
        b, web = run([host_signal("tech:wordpress", "https://blog.example.com")], max_tier="light",
                     rate=2, clock=lambda: now[0], sleep=sleep, host_tags={"blog.example.com": {"waf"}})
        self.assertEqual(slept, [1.0] * 4)  # half the rate behind a WAF/CDN

    def test_429_and_retry_after_pause_the_host(self):
        o = "https://blog.example.com"
        web = FakeWeb({f"{o}/wp-json/wp/v2/users": (429, "slow down", {"retry-after": "120"})})
        b, web = run([host_signal("tech:wordpress", o), host_signal("tech:spring", o)], max_tier="light", web=web)
        self.assertEqual(len(web.calls), 2)  # baseline + the 429; nothing after it
        self.assertEqual(of_rule(b, "spring_actuator")[0].action, "skipped_host")
        self.assertIn("Retry-After 120", b.summary()["paused_hosts"]["blog.example.com"])

    def test_repeated_timeouts_pause_the_host(self):
        def fetch(method, url, headers, data):
            return brain.Response(0, {}, b"", error="<urlopen error timed out>")
        b = brain.Brain(brain.RULES, max_tier="light", fetch=fetch, scope_ok=in_example)
        b.run([host_signal("tech:wordpress", "https://slow.example.com")])
        self.assertEqual(b.paused("slow.example.com"), "3 timeouts in a row")
        refused = [r for r in of_rule(b, "wordpress")[0].requests if "paused" in r]
        self.assertTrue(refused)

    def test_external_pause_is_respected(self):
        b, web = run([host_signal("tech:wordpress", "https://blog.example.com")],
                     host_paused=lambda h: "HTTP 429" if h == "blog.example.com" else None)
        self.assertEqual(web.calls, [])
        self.assertEqual(of_rule(b, "wordpress")[0].action, "skipped_host")

    def test_target_limit(self):
        sigs = [host_signal("tech:wordpress", f"https://b{i}.example.com") for i in range(8)]
        b, _ = run(sigs, max_tier="light")
        self.assertEqual(len([d for d in of_rule(b, "wordpress") if d.action == "ran"]), 5)
        limited = [d for d in of_rule(b, "wordpress") if d.action == "skipped_limit"]
        self.assertIn("3 more target(s)", limited[0].results[0])

    def test_rounds_are_capped(self):
        def fn(sig, probe, facts):
            return brain.Outcome(signals=[brain.Signal("x", sig.value + "+", "loop")])
        rule = brain.Rule("loop", "loop", ("x",), "notes", "test", fn, max_targets=100)
        b, _ = run([brain.Signal("x", "a", "seed")], rules=[rule])
        self.assertEqual(len(b.decisions), brain.MAX_ROUNDS)
        self.assertEqual(b.summary()["unprocessed_signals"], 1)

    def test_a_broken_rule_does_not_stop_the_others(self):
        def boom(sig, probe, facts):
            raise RuntimeError("bug in rule")
        rules = [brain.Rule("boom", "boom", ("login_form",), "notes", "test", boom)] + list(brain.RULES)
        b, _ = run([url_signal("login_form", "https://www.example.com/login")], rules=rules)
        self.assertEqual(of_rule(b, "boom")[0].action, "error")
        self.assertEqual(of_rule(b, "login_form")[0].action, "ran")

    def test_stop_signal_bad_tier_and_fail_closed(self):
        b, _ = run([host_signal("tech:wordpress", "https://blog.example.com")], should_stop=lambda: True)
        self.assertEqual(b.decisions, [])
        self.assertTrue(b.summary()["stopped_early"])
        with self.assertRaises(ValueError):
            brain.Brain(brain.RULES, max_tier="everything")
        b = brain.Brain(brain.RULES, max_tier="active", fetch=FakeWeb())
        b.run([host_signal("tech:wordpress", "https://blog.example.com")])
        self.assertEqual(b.decisions[0].action, "blocked_scope")

    def test_dedup_levels(self):
        r = brain.Rule("t", "t", ("x",), "notes", "t", lambda *a: brain.Outcome())
        s1 = url_signal("url_dir", "https://a.example.com:8443/x/?q=1")
        self.assertEqual(brain.signal_identity(s1), "https://a.example.com:8443/x/")
        self.assertEqual(brain.signal_identity(host_signal("tech:wordpress", "https://a.example.com")),
                         "a.example.com:443:wordpress")
        f = brain.Signal("finding:stack_trace", "https://a.example.com/e?id=1", "s")
        self.assertEqual(brain.signal_identity(f), "stack_trace|https://a.example.com/e")
        for per, want in (("host", "a.example.com"), ("hostport", "a.example.com:8443"),
                          ("endpoint", "https://a.example.com:8443/x/"), ("domain", "example.com")):
            self.assertEqual(brain.Rule("t", "t", ("x",), "notes", "t", r.check, per=per).target_key(s1), want)


class ResumeState(unittest.TestCase):
    def test_final_verdicts_survive_and_retryable_ones_run_again(self):
        sigs = [host_signal("tech:wordpress", "https://blog.example.com"),
                url_signal("graphql_endpoint", "https://api.example.com/graphql")]
        b1, web1 = run(sigs, max_tier="light")
        state = json.loads(json.dumps(b1.export_state()))
        prior = [json.loads(json.dumps(__import__("dataclasses").asdict(d))) for d in b1.decisions]
        b2 = brain.Brain(brain.RULES, max_tier="active", fetch=FakeWeb(), scope_ok=in_example)
        b2.load_state(state, prior)
        b2.run(sigs)
        self.assertEqual(len(of_rule(b2, "wordpress")), 1)                  # not repeated
        self.assertEqual([d.action for d in of_rule(b2, "graphql")], ["ran"])  # was needs_approval
        self.assertEqual(b2.spent, b1.spent + 1)                             # budget carries over


class Sensors(unittest.TestCase):
    def test_signals_from_every_source(self):
        with tempfile.TemporaryDirectory() as td:
            w = Path(td)
            for d in ("subdomains", "parameter_files", "regex", "graphql"):
                (w / d).mkdir()
            (w / "subdomains" / "httpx_profile.txt").write_text(
                "https://blog.example.com [200] [Blog] [Nginx,PHP,WordPress]\n"
                "https://files.example.com [403] [] [AmazonS3]\n"
                "https://old.example.com [401] [] [Microsoft-IIS/8.5,ASP.NET]\n"
                "https://evil.org [200] [WordPress]\n")
            (w / "subdomains" / "subdomains_alive.txt").write_text("https://blog.example.com\n")
            (w / "directories.txt").write_text("200      GET       10l       20w      300c https://www.example.com/actuator/health\n"
                                               "200      GET        5l        9w      120c https://www.example.com/uploads/\n")
            (w / "parameter_files" / "all_parameters.txt").write_text(
                "https://shop.example.com/wp-content/themes/x/style.css\n"
                "https://api.example.com/v1/graphql?query=x\n")
            (w / "regex" / "secrets_hits.json").write_text(json.dumps({"jwt_like": [make_jwt({"alg": "HS256"}, {})]}))
            (w / "graphql" / "notes.txt").write_text("https://gql.example.com/graphql: no introspection\n")
            (w / "nuclei_findings.txt").write_text("[wordpress-readme-file] [http] [info] https://news.example.com/readme.html\n")
            sigs = brain.collect_signals(w, in_example)
        got = {(s.kind, s.value) for s in sigs if s.distance == 0}
        for want in [("tech:wordpress", "https://blog.example.com"), ("tech:wordpress", "https://shop.example.com"),
                     ("tech:wordpress", "https://news.example.com"), ("tech:cloud-storage", "https://files.example.com"),
                     ("tech:spring", "https://www.example.com"), ("graphql_endpoint", "https://api.example.com/v1/graphql"),
                     ("graphql_endpoint", "https://gql.example.com/graphql"), ("tech:iis", "https://old.example.com"),
                     ("status:401", "https://old.example.com"), ("web", "https://blog.example.com"),
                     ("url_dir", "https://www.example.com/uploads/")]:
            self.assertIn(want, got)
        far = [s for s in sigs if "evil.org" in s.value]
        self.assertTrue(far and all(s.distance == 1 for s in far))
        self.assertEqual(sum(1 for s in sigs if s.kind == "jwt"), 1)
        src = {s.kind + " " + s.value: s.source for s in sigs}
        self.assertTrue(src["tech:wordpress https://blog.example.com"].startswith("04_visual:"))
        self.assertTrue(src["tech:wordpress https://news.example.com"].startswith("13_takeover:"))

    def test_host_tags_and_empty_workdir(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(brain.collect_signals(Path(td), in_example), [])
            (Path(td) / "subdomains").mkdir()
            (Path(td) / "subdomains" / "httpx_profile.txt").write_text(
                "https://cdn.example.com [200] [Shop] [Cloudflare,React]\nhttps://app.example.com [200] [App] [Nginx]\n")
            self.assertEqual(brain.collect_host_tags(Path(td)), {"cdn.example.com": {"waf", "waf:cloudflare"}})

    def test_bucket_reference_forms(self):
        refs = brain.bucket_refs("https://a-b.s3.us-east-1.amazonaws.com/x https://s3.amazonaws.com/path-bkt/y "
                                 "https://cdn-bkt.storage.googleapis.com/z https://acct1.blob.core.windows.net/box/q")
        self.assertEqual([(p, n, path) for p, n, _, path in refs],
                         [("s3", "a-b", "/"), ("s3", "path-bkt", "/path-bkt/"), ("gcs", "cdn-bkt", "/"),
                          ("azure", "acct1/box", "/box?restype=container&comp=list")])

    def test_report_files_and_cells(self):
        def fn(sig, probe, facts):
            return brain.Outcome(results=["a\n| injected | row |\n# heading"], severity="low")
        b, _ = run([brain.Signal("x", "v", "seed")], rules=[brain.Rule("r", "r", ("x",), "notes", "t", fn)])
        with tempfile.TemporaryDirectory() as td:
            files = brain.write_report(Path(td), b)
            self.assertEqual(sorted(p.name for p, _ in files),
                             ["decisions.jsonl", "decisions.md", "manual_tests.md", "queue.md", "signals.txt",
                              "summary.json"])
            md = (Path(td) / "decisions.md").read_text().splitlines()
            row = json.loads((Path(td) / "decisions.jsonl").read_text().splitlines()[0])
        self.assertFalse(any(ln.startswith("| injected") or ln.startswith("# heading") for ln in md))
        for k in ("action", "reason", "key", "distance", "queue_id", "requests", "results"):
            self.assertIn(k, row)


# ============================================================================
# Live tests: a stdlib http.server on 127.0.0.1, the real ScopeGuard with a fake
# resolver, and bugbro.build_brain (the same wiring the pipeline step uses)
# ============================================================================

def fake_dns(table, seen):
    def resolve(host):
        seen.append(host)
        if host not in table:
            raise OSError("NXDOMAIN")
        return table[host]
    return resolve


class LiveSite:
    """routes: {(host, method, path): (status, [(header, value)], body) or a function(headers) -> that}.
    defaults: {host: response} for hosts that answer every path (catch-all)."""

    def __init__(self, routes=None, defaults=None):
        self.routes, self.defaults, self.hits = routes or {}, defaults or {}, []
        site = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _go(self, method):
                host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                site.hits.append((host, method, self.path, self.headers.get("Authorization", ""), body))
                r = (site.routes.get((host, method, self.path)) or site.routes.get((host, "*", self.path))
                     or site.defaults.get(host) or (404, [], "not found"))
                if callable(r):
                    r = r(self.headers)
                status, headers, payload = r
                payload = payload.encode() if isinstance(payload, str) else payload
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                self._go("GET")

            def do_POST(self):
                self._go("POST")

            def do_HEAD(self):
                self._go("HEAD")

        class Quiet(ThreadingHTTPServer):
            def handle_error(self, request, client_address):  # clients that time out on purpose
                pass
        self.srv = Quiet(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def origin(self, host):
        return f"http://{host}:{self.port}"

    def hosts(self):
        return {h for h, *_ in self.hits}

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class LiveBase(unittest.TestCase):
    NAMES = ("blog", "app", "api", "files", "intranet", "legacy", "a", "web", "auth")

    def setUp(self):
        import bugbro
        self.bugbro = bugbro
        self.td = tempfile.TemporaryDirectory()
        self.site = LiveSite()
        self.lookups = []
        bugbro.reset_host_state()

    def tearDown(self):
        self.bugbro.set_pin_guard(None)
        self.bugbro.reset_host_state()
        self.site.close()
        self.td.cleanup()

    def ctx(self, *extra, dns=None, apex=False, scope_extra=""):
        sp = Path(self.td.name) / "scope.txt"
        sp.write_text("+ *.example.com\n+ 127.0.0.1\n" + ("+ example.com\n" if apex else "") + scope_extra)
        args = self.bugbro.build_parser().parse_args(["example.com", "--scope-file", str(sp), "--yes", *extra])
        work = Path(self.td.name) / "work"
        work.mkdir(exist_ok=True)
        ctx = self.bugbro.Ctx(args, "example.com", work)
        table = {f"{n}.example.com": ["127.0.0.1"] for n in self.NAMES}
        table.update(dns or {})
        ctx.guard.resolver = fake_dns(table, self.lookups)
        return ctx

    def engine(self, tier="active", ctx=None):
        ctx = ctx or self.ctx()
        e = self.bugbro.build_brain(ctx, tier)
        e.on_decision = None
        return e

    def run_live(self, signals, tier="active"):
        e = self.engine(tier)
        with contextlib.redirect_stdout(io.StringIO()):
            e.run(signals)
        return e

    def o(self, name):
        return self.site.origin(f"{name}.example.com")


class LiveRules(LiveBase):
    def test_live_wordpress(self):
        h = "blog.example.com"
        self.site.routes = {(h, "GET", "/wp-json/wp/v2/users"): (200, [("Content-Type", "application/json")], '[{"slug":"admin"}]'),
                            (h, "GET", "/xmlrpc.php"): (405, [], "XML-RPC server accepts POST requests only.")}
        e = self.run_live([host_signal("tech:wordpress", self.o("blog"))], "light")
        d = of_rule(e, "wordpress")[0]
        self.assertIn("user list is public", d.results[0])
        self.assertEqual(self.site.hosts(), {h})
        self.assertEqual(len(self.site.hits), 5)

    def test_live_spring_actuator(self):
        h = "app.example.com"
        self.site.routes = {(h, "GET", "/actuator"): (200, [], '{"_links":{"self":{},"env":{}}}'),
                            (h, "GET", "/actuator/env"): (200, [], '{"propertySources":[]}'),
                            (h, "GET", "/actuator/health"): (
                                200, [], "java.lang.IllegalStateException: db down\n\tat com.acme.Health.check(Health.java:9)\n")}
        e = self.run_live([host_signal("tech:spring", self.o("app"))], "light")
        self.assertEqual(of_rule(e, "spring_actuator")[0].severity, "high")
        self.assertEqual(self.site.hosts(), {h})

    def test_live_body_finding(self):
        # the stack trace in /actuator/health above is picked up by the response watcher
        self.test_live_spring_actuator()
        e = self.run_live([host_signal("tech:spring", self.o("app"))], "light")
        found = of_rule(e, "body_finding")
        self.assertEqual([d.signal for d in found], ["finding:stack_trace"])
        self.assertIn("/actuator/health", found[0].results[0])

    def test_live_graphql(self):
        schema = json.dumps({"data": {"__schema": {"queryType": {"name": "Q"}, "types": [{"name": "Q"}]}}})
        self.site.routes = {("api.example.com", "POST", "/graphql"): (200, [], schema)}
        e = self.run_live([url_signal("graphql_endpoint", self.o("api") + "/graphql")], "active")
        self.assertIn("introspection is ON", of_rule(e, "graphql")[0].results[0])
        self.assertEqual([(m, p) for _, m, p, _, _ in self.site.hits], [("POST", "/graphql")])
        self.assertIn(b"__schema", self.site.hits[0][4])

    def test_live_git_exposure(self):
        self.site.routes = {("web.example.com", "GET", "/.git/HEAD"): (200, [], "ref: refs/heads/main\n")}
        self.site.defaults = {"a.example.com": (200, [], "<html>same page for every path</html>")}
        e = self.run_live([host_signal("web", self.o("web")), host_signal("web", self.o("a"))], "light")
        by_host = {d.target.split("//")[1].split(".")[0]: d for d in of_rule(e, "git_exposure")}
        self.assertEqual(by_host["web"].severity, "high")
        self.assertIn("catch-all", by_host["a"].results[0])
        self.assertIn("catch-all", e.host_tags["a.example.com"])

    def test_live_cloud_bucket(self):
        self.site.routes = {("files.example.com", "GET", "/"): (404, [], "<Error><Code>NoSuchBucket</Code></Error>")}
        e = self.run_live([host_signal("tech:cloud-storage", self.o("files"))], "light")
        self.assertIn("possible takeover", of_rule(e, "cloud_bucket")[0].results[0])

    def test_live_http_auth(self):
        t2 = ntlm_type2([(3, "srv01.corp.local"), (4, "corp.local")])

        def answer(headers):
            if headers.get("Authorization", "").startswith("NTLM "):
                return 401, [("WWW-Authenticate", "NTLM " + t2)], ""
            return 401, [("WWW-Authenticate", "Negotiate"), ("WWW-Authenticate", "NTLM")], ""
        self.site.routes = {("auth.example.com", "GET", "/"): answer}
        e = self.run_live([host_signal("status:401", self.o("auth"))], "light")
        d = of_rule(e, "http_auth")[0]
        self.assertIn("negotiate, ntlm", d.results[0])  # both headers kept (merged), not just the last one
        self.assertIn("corp.local", " ".join(d.results))
        self.assertEqual({s.value: s.distance for s in e.signals if s.kind == "host"},
                         {"srv01.corp.local": 1, "corp.local": 1})
        self.assertEqual(self.site.hosts(), {"auth.example.com"})
        self.assertNotIn("corp.local", self.lookups)
        self.assertTrue(self.site.hits[1][3].startswith("NTLM TlRMTVNTUAAB"))  # a type-1 message, no credentials

    def test_live_iis_shortname(self):
        self.site.routes = {("legacy.example.com", "GET", "/*~1*/a.aspx"): (404, [], "nf"),
                            ("legacy.example.com", "GET", "/bbzq9w7x*~1*/a.aspx"): (400, [], "bad request")}
        e = self.run_live([host_signal("tech:iis", self.o("legacy"))], "active")
        self.assertIn("look readable", of_rule(e, "iis_shortname")[0].results[0])
        self.assertEqual(len(self.site.hits), 2)

    def test_live_iis_shortname_enum(self):
        self.test_live_iis_shortname()
        e = self.run_live([host_signal("tech:iis", self.o("legacy"))], "active")
        self.assertEqual(of_rule(e, "iis_shortname_enum")[0].action, "queued")
        self.assertEqual(len(self.site.hits), 4)  # 2 + 2: the enumeration itself is never sent

    def test_live_dir_listing(self):
        listing = '<title>Index of /pub</title><a href="../">..</a><a href="notes.txt">notes.txt</a>'
        self.site.routes = {("files.example.com", "GET", "/pub/"): (200, [], listing)}
        e = self.run_live([url_signal("url_dir", self.o("files") + "/pub/")], "light")
        self.assertIn("directory listing", of_rule(e, "dir_listing")[0].results[0])

    def _notes_only(self, signals):
        e = self.run_live(signals, "active")
        self.assertEqual(self.site.hits, [])
        self.assertEqual(self.lookups, [])  # notes rules do not even look up DNS
        return e

    def test_live_jwt(self):
        e = self._notes_only([brain.Signal("jwt", make_jwt({"alg": "HS256"}, {"sub": 1}, secret="changeme"), "t")])
        self.assertIn("'changeme'", of_rule(e, "jwt")[0].results[0])

    def test_live_params(self):
        e = self._notes_only([brain.Signal("params:rce", "rce", "t", note="1 URL(s); parameters: cmd")])
        self.assertIn("command injection", of_rule(e, "params")[0].results[0])

    def test_live_exposed_service(self):
        e = self._notes_only([brain.Signal("service:6379", "db.example.com:6379", "t", host="db.example.com", note="Redis")])
        self.assertEqual(of_rule(e, "exposed_service")[0].action, "ran")

    def test_live_login_form(self):
        e = self._notes_only([url_signal("login_form", self.o("app") + "/login")])
        self.assertEqual(of_rule(e, "login_form")[0].action, "ran")

    def test_live_cloud_bucket_note(self):
        e = self._notes_only([brain.Signal("bucket", "s3:acme-private", "t", host="acme-private.s3.amazonaws.com",
                                           distance=1)])
        self.assertEqual(of_rule(e, "cloud_bucket_note")[0].action, "ran")


class GoldenScope(LiveBase):
    """Host A links to B, B links to C. Only A is in scope (B even resolves to an in-scope IP)."""

    def test_multi_hop(self):
        a, b, c = "a.example.com", "b.other.org", "c.third.org"
        pa, pb = self.site.origin(a), self.site.origin(b)
        self.site.routes = {
            (a, "GET", "/files/"): (200, [], f'<title>Index of /files</title><a href="sub/">sub/</a>'
                                             f'<a href="{pb}/next/">next</a>'),
            (a, "GET", "/files/sub/"): (200, [], "<title>Index of /files/sub</title><a href=\"x.txt\">x</a>"),
            (b, "GET", "/next/"): (200, [], f'<title>Index of /next</title><a href="{self.site.origin(c)}/">c</a>'),
        }
        ctx = self.ctx(dns={b: ["127.0.0.1"], c: ["127.0.0.1"]})
        self.assertFalse(ctx.guard.check_host(b).allowed)  # an in-scope A record does not promote a name
        e = self.bugbro.build_brain(ctx, "active")
        e.on_decision = None
        e.run([url_signal("url_dir", pa + "/files/")])
        dist = {s.value: s.distance for s in e.signals if s.kind in ("url", "url_dir")}
        self.assertEqual(dist[pa + "/files/"], 0)
        self.assertEqual(dist[pa + "/files/sub/"], 0)
        self.assertEqual(dist[pa + "/files/sub/x.txt"], 0)
        self.assertEqual(dist[pb + "/next/"], 1)
        self.assertFalse(any(c in s.value for s in e.signals))       # C is never even learned
        self.assertEqual(self.site.hosts(), {a})                      # zero requests to B or C
        self.assertNotIn(b, self.lookups)
        self.assertNotIn(c, self.lookups)
        fetched = {p for _, _, p, _, _ in self.site.hits if not p.startswith("/bugbro-baseline-")}
        self.assertEqual(fetched, {"/files/", "/files/sub/"})


# ============================================================================
# bugbro.py: the 13b_brain step, the host circuit breaker, and the step fixes
# ============================================================================

class PipelineStep(LiveBase):
    def prepare(self, work, light_only=False):
        (work / "subdomains").mkdir(exist_ok=True)
        (work / "regex").mkdir(exist_ok=True)
        (work / "parameter_files").mkdir(exist_ok=True)
        (work / "subdomains" / "httpx_profile.txt").write_text(
            f"http://blog.example.com:{self.site.port} [200] [Blog] [WordPress]\n"
            f"http://lan.example.com:{self.site.port} [200] [Intranet] [WordPress]\n")
        if not light_only:
            (work / "parameter_files" / "all_parameters.txt").write_text(f"http://api.example.com:{self.site.port}/graphql\n")
        (work / "regex" / "secrets_hits.json").write_text(
            json.dumps({"s3_bucket_url": ["https://acme-private.s3.amazonaws.com/backup.zip"]}))
        self.site.routes = {("blog.example.com", "GET", "/wp-json/wp/v2/users"): (200, [], '[{"slug":"admin"}]'),
                            ("api.example.com", "POST", "/graphql"): (200, [], '{"data":{"__schema":{"types":[]}}}')}

    def test_step_runs_rules_inside_scope_only(self):
        ctx = self.ctx("--brain", "light", dns={"lan.example.com": ["10.0.0.5"]})
        self.prepare(ctx.workdir)
        with contextlib.redirect_stdout(io.StringIO()):
            r = self.bugbro.step_brain(ctx)
        self.assertEqual(r.status, "OK", r.detail)
        self.assertIn("need approval (see brain/queue.md)", r.detail)
        self.assertEqual(self.site.hosts(), {"blog.example.com"})  # never lan (10.0.0.5), never S3
        self.assertNotIn("acme-private.s3.amazonaws.com", self.lookups)
        rows = [json.loads(x) for x in (ctx.workdir / "brain" / "decisions.jsonl").read_text().splitlines()]
        actions = {(d["rule"], d["target"].split("//")[-1].split(":")[0]): d["action"] for d in rows}
        self.assertEqual(actions[("wordpress", "blog.example.com")], "ran")
        self.assertEqual(actions[("wordpress", "lan.example.com")], "blocked_scope")
        self.assertEqual(actions[("graphql", "api.example.com")], "needs_approval")
        self.assertIn("q1", (ctx.workdir / "brain" / "queue.md").read_text())
        self.assertIn("brain: http://lan.example.com", (ctx.workdir / "out_of_scope_skipped.txt").read_text())
        with contextlib.redirect_stdout(io.StringIO()):
            self.bugbro.step_summary(ctx)
        summary = json.loads((ctx.workdir / "summary.json").read_text())
        self.assertGreaterEqual(summary["smart_findings"], 1)
        self.assertEqual(summary["brain"]["needs_approval"], 1)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.bugbro.print_brain_decisions(ctx)
        self.assertIn("Smart decisions", buf.getvalue())
        self.assertIn("needs approval (q1)", buf.getvalue())

    def test_resume_keeps_dedup_state(self):
        ctx = self.ctx("--brain", "light", dns={"lan.example.com": ["10.0.0.5"]})
        self.prepare(ctx.workdir)
        with contextlib.redirect_stdout(io.StringIO()):
            self.bugbro.step_brain(ctx)
        wp_hits = len([h for h in self.site.hits if h[0] == "blog.example.com"])
        ctx2 = self.ctx("--brain", "active", "--resume", dns={"lan.example.com": ["10.0.0.5"]})
        with contextlib.redirect_stdout(io.StringIO()):
            self.bugbro.step_brain(ctx2)
        self.assertEqual(len([h for h in self.site.hits if h[0] == "blog.example.com"]), wp_hits)  # not repeated
        self.assertIn(("api.example.com", "POST", "/graphql"), {(h, m, p) for h, m, p, _, _ in self.site.hits})
        rows = [json.loads(x) for x in (ctx2.workdir / "brain" / "decisions.jsonl").read_text().splitlines()]
        self.assertEqual([d["action"] for d in rows if d["rule"] == "graphql"], ["ran"])
        self.assertEqual(len([d for d in rows if d["rule"] == "wordpress" and d["action"] == "ran"]), 1)

    def test_off_and_default_tiers(self):
        ctx = self.ctx("--brain", "off")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.bugbro.step_brain(ctx).status, "SKIP")
        ctx.args.brain = None
        ctx.mode = "quick"
        self.assertEqual(self.bugbro.brain_tier(ctx), "light")
        ctx.mode = "deep"
        self.assertEqual(self.bugbro.brain_tier(ctx), "active")

    def test_step_order_and_ui(self):
        tags = [t for t, _, _ in self.bugbro.STEPS]
        self.assertEqual(tags[-2:], ["13b_brain", "14_summary"])
        html = (ROOT / "ui" / "index.html").read_text()
        for tag in tags:
            self.assertIn(f'"{tag}":', html, tag)
        for action in brain.ACTION_TEXT:
            self.assertIn(f"a_{action}:", html, action)
        self.assertIn('case "decision"', html)
        self.assertIn('case "host_paused"', html)


class CircuitBreaker(LiveBase):
    def test_retry_after_is_honoured_then_a_second_429_pauses(self):
        self.ctx()
        h = "api.example.com"
        self.site.routes = {(h, "GET", "/x"): (429, [("Retry-After", "1")], "slow down")}
        f1 = self.bugbro.http_fetch(self.o("api") + "/x", timeout=5)
        self.assertEqual(f1.status, 429)
        self.assertIsNone(self.bugbro.host_paused(h))
        t0 = time.monotonic()
        f2 = self.bugbro.http_fetch(self.o("api") + "/x", timeout=5)  # waits out the short cool-down, then sends
        self.assertGreaterEqual(time.monotonic() - t0, 0.8)
        self.assertEqual((f2.status, len(self.site.hits)), (429, 2))
        self.assertIn("(again)", self.bugbro.host_paused(h))     # ...and a second 429 pauses for the run
        self.bugbro.http_fetch(self.o("api") + "/x", timeout=5)
        self.assertEqual(len(self.site.hits), 2)

    def test_long_retry_after_and_503(self):
        self.ctx()
        self.site.routes = {("app.example.com", "GET", "/"): (503, [("Retry-After", "3600")], "busy"),
                            ("blog.example.com", "GET", "/"): (503, [("Retry-After", "5")], "busy")}
        self.bugbro.http_fetch(self.o("app") + "/", timeout=5)
        self.assertEqual(self.bugbro.host_paused("app.example.com"), "HTTP 503, Retry-After 3600")
        self.bugbro.http_fetch(self.o("blog") + "/", timeout=5)
        self.assertIsNone(self.bugbro.host_paused("blog.example.com"))  # a short Retry-After: cool-down only
        self.assertEqual(self.bugbro._retry_after_seconds("120"), 120)
        self.assertEqual(self.bugbro._retry_after_seconds(None), self.bugbro.DEFAULT_COOLDOWN)
        self.assertGreater(self.bugbro._retry_after_seconds("Wed, 21 Oct 2099 07:28:00 GMT"), 300)

    def test_network_errors_in_a_row_pause_the_host(self):
        self.ctx("--max-host-errors", "3")

        def slow(headers):
            time.sleep(0.6)
            return 200, [], "late"
        self.site.routes[("blog.example.com", "GET", "/slow")] = slow
        for _ in range(3):
            self.bugbro.http_fetch(self.o("blog") + "/slow", timeout=0.2)
        self.assertIn("3 network errors in a row", self.bugbro.host_paused("blog.example.com"))
        n = len(self.site.hits)
        self.bugbro.http_fetch(self.o("blog") + "/slow", timeout=0.2)
        self.assertEqual(len(self.site.hits), n)
        self.assertIn("blog.example.com", self.bugbro.paused_hosts())

    def test_repeated_headers_are_kept(self):
        self.ctx()
        self.site.routes = {("auth.example.com", "GET", "/"): (401, [("WWW-Authenticate", "Negotiate"),
                                                                     ("WWW-Authenticate", "NTLM")], "")}
        f = self.bugbro.http_fetch(self.o("auth") + "/", timeout=5)
        self.assertEqual(f.headers.get("WWW-Authenticate"), "Negotiate, NTLM")

    def test_health_is_written_but_never_reloaded(self):
        ctx = self.ctx()
        with self.bugbro._HEALTH_LOCK:
            self.bugbro._HOST_HEALTH["x.example.com"] = {"errors": 0, "pushback": 1, "paused": "HTTP 429"}
        self.bugbro.save_host_health(ctx)
        self.assertTrue((ctx.workdir / "host_health.json").exists())  # a report of this run
        self.bugbro.reset_checkpoints(ctx)                               # --fresh
        self.assertFalse((ctx.workdir / "host_health.json").exists())
        self.assertFalse(hasattr(self.bugbro, "load_host_health"))      # an old pause can never come back


class TierAFixes(LiveBase):
    def run_tierA(self, ctx, **have):
        orig_have, orig_run = self.bugbro.have, self.bugbro.run_capture
        calls = []
        self.bugbro.have = lambda tool: have.get(tool, False)
        self.bugbro.run_capture = lambda cmd, **kw: calls.append(cmd) or self.bugbro.RunResult(cmd[0], 0, "", "", 0, False)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                r = self.bugbro.step_tierA(ctx)
        finally:
            self.bugbro.have, self.bugbro.run_capture = orig_have, orig_run
        return r, calls

    def test_graphql_candidates_are_deduped_per_endpoint(self):
        ctx = self.ctx()
        (ctx.workdir / "parameter_files").mkdir()
        lines = [f"{self.o('api')}/graphql?a={i}" for i in range(12)] + [f"{self.o('api')}/v2/graphql"]
        (ctx.workdir / "parameter_files" / "all_parameters.txt").write_text("\n".join(lines) + "\n")
        self.run_tierA(ctx)
        posts = [p for _, m, p, _, _ in self.site.hits if m == "POST"]
        self.assertEqual(sorted(posts), ["/graphql", "/v2/graphql"])
        self.assertEqual(len((ctx.workdir / "graphql" / "notes.txt").read_text().splitlines()), 2)

    def test_jwt_review_is_offline(self):
        ctx = self.ctx()
        (ctx.workdir / "regex").mkdir()
        tok = make_jwt({"alg": "HS256"}, {"sub": "1"}, secret="secret")
        (ctx.workdir / "regex" / "secrets_hits.json").write_text(json.dumps({"jwt_like": [tok]}))
        r, calls = self.run_tierA(ctx, jwt_tool=True, **{"jwt_tool.py": True})
        self.assertEqual(calls, [])  # no jwt_tool call (it used the token as the target URL and sent requests)
        self.assertIn("the secret is 'secret'", (ctx.workdir / "jwt_findings.txt").read_text())
        self.assertIn("1 with a weak secret", r.detail)

    def test_probes_follow_parameter_routing(self):
        ctx = self.ctx()
        base = self.o("app")
        (ctx.workdir / "fuzz.txt").write_text(f"{base}/view?file=FUZZ\n{base}/p?id=FUZZ\n{base}/c?color=FUZZ\n")
        self.run_tierA(ctx)
        hit = {p.split("?")[0]: [] for _, _, p, _, _ in self.site.hits}
        for _, _, p, _, _ in self.site.hits:
            hit[p.split("?")[0]].append(p)
        self.assertTrue(any("%2e%2e%2f" in p for p in hit.get("/view", [])))
        self.assertFalse(any("%2e%2e%2f" in p for p in hit.get("/p", []) + hit.get("/c", [])))
        self.assertTrue(any("%24ne" in p for p in hit.get("/p", [])))
        self.assertNotIn("/c", hit)  # color= matches no route: no probe at all
        self.site.hits.clear()
        ctx.args.fuzz_all = True
        self.run_tierA(ctx)
        self.assertIn("/c", {p.split("?")[0] for _, _, p, _, _ in self.site.hits})


class StepHooks(LiveBase):
    def test_waf_hosts_skip_port_scan_and_dir_fuzz(self):
        ctx = self.ctx(apex=True)
        w = ctx.workdir
        (w / "subdomains").mkdir()
        (w / "subdomains" / "httpx_profile.txt").write_text(
            "https://cdn.example.com [200] [Shop] [Cloudflare]\nhttps://example.com [200] [Home] [Cloudflare]\n"
            "https://app.example.com [200] [App] [Nginx]\n")
        (w / "subdomains" / "subdomains_alive.txt").write_text(
            "https://cdn.example.com\nhttps://app.example.com\nhttps://example.com\n")
        ctx.guard.resolver = fake_dns({h: ["93.184.215.14"] for h in ("cdn.example.com", "app.example.com", "example.com")},
                                      self.lookups)
        seen = {}
        orig_have, orig_run = self.bugbro.have, self.bugbro.run_capture

        def fake_run(cmd, **kw):
            if cmd[0] == "naabu":
                seen["naabu"] = Path(cmd[cmd.index("-list") + 1]).read_text().split()
            return self.bugbro.RunResult(cmd[0], 0, "", "", 0, False)
        self.bugbro.have = lambda tool: tool in ("naabu", "rustscan", "feroxbuster")
        self.bugbro.run_capture = fake_run
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                r = self.bugbro.step_ports(ctx)
                d = self.bugbro.step_dirs(ctx)
        finally:
            self.bugbro.have, self.bugbro.run_capture = orig_have, orig_run
        self.assertEqual(seen["naabu"], ["app.example.com"])
        self.assertIn("waf/cdn:2 host(s) kept to 80/443", r.detail)
        self.assertIn("rustscan:skipped (apex is behind a WAF/CDN)", r.detail)
        self.assertEqual(d.status, "SKIP")
        self.assertIn("WAF/CDN", d.detail)

    def test_catch_all_lines_are_dropped_from_dir_fuzz(self):
        ctx = self.ctx(apex=True, dns={"example.com": ["93.184.215.14"]})
        wl = Path(self.td.name) / "words.txt"
        wl.write_text("admin\n")
        out = ('{"type":"response","url":"https://example.com/aaa","status":200,"content_length":1000}\n'
               '{"type":"response","url":"https://example.com/bbb","status":200,"content_length":1004}\n'
               '{"type":"statistics","requests":3}\n'
               '{"type":"response","url":"https://example.com/admin","status":200,"content_length":5321}\n')
        orig = (self.bugbro.have, self.bugbro.run_capture, self.bugbro.http_fetch)
        self.bugbro.have = lambda tool: tool == "feroxbuster"
        self.bugbro.run_capture = lambda cmd, **kw: self.bugbro.RunResult(cmd[0], 0, out, "", 0, False)
        self.bugbro.http_fetch = lambda *a, **k: self.bugbro.Fetch(200, {}, b"x" * 1000)
        ctx.args.wordlist = str(wl)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                r = self.bugbro.step_dirs(ctx)
        finally:
            self.bugbro.have, self.bugbro.run_capture, self.bugbro.http_fetch = orig
        self.assertEqual((ctx.workdir / "directories.txt").read_text().split()[-1], "https://example.com/admin")
        self.assertIn("2 line(s) matching a random path's page dropped", r.detail)

    def test_reflection_check_feeds_dalfox_without_kxss(self):
        ctx = self.ctx()
        base = self.o("app")
        (ctx.workdir / "parameter_files").mkdir()
        (ctx.workdir / "parameter_files" / "all_parameters.txt").write_text("")
        (ctx.workdir / "fuzz.txt").write_text(f"{base}/search?q=FUZZ\n{base}/static?v=FUZZ\n")

        class Routes(dict):  # /search echoes its q= value back; /static does not
            def get(self, key, default=None):
                host, method, path = key
                if host == "app.example.com" and path.startswith("/search?q="):
                    return 200, [], f"<p>You searched for {path.split('=', 1)[1]}</p>"
                if host == "app.example.com" and path.startswith("/static?"):
                    return 200, [], "<p>static page</p>"
                return default
        self.site.routes = Routes()
        calls = []
        orig_have, orig_run = self.bugbro.have, self.bugbro.run_capture
        self.bugbro.have = lambda tool: tool == "dalfox"
        self.bugbro.run_capture = lambda cmd, **kw: calls.append(cmd) or self.bugbro.RunResult(cmd[0], 0, "", "", 0, False)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                r = self.bugbro.step_deep_scanners(ctx)
        finally:
            self.bugbro.have, self.bugbro.run_capture = orig_have, orig_run
        refl = (ctx.workdir / "parameter_files" / "reflections.txt").read_text().splitlines()
        self.assertEqual(len(refl), 1)
        self.assertIn("/search?q=bbr", refl[0])
        self.assertIn("reflections (built-in check, kxss missing):1", r.detail)
        dalfox = [c for c in calls if c[0] == "dalfox"]
        self.assertEqual(len(dalfox), 1)
        self.assertIn("/search?q=", (ctx.workdir / "xss_candidates.txt").read_text())


# ============================================================================
# bugbro_agent.py: smart steps keep the approved tier and land in the audit log
# ============================================================================

class AgentHooks(unittest.TestCase):
    def make(self, td, scope_text):
        import bugbro_agent
        sp = Path(td) / "scope.txt"
        sp.write_text(scope_text)
        return bugbro_agent.Agent(ScopeGuard.from_file(sp), sp, Path(td) / "state")

    def fake_bugbro(self, td, script):
        import bugbro_agent
        dummy = Path(td) / "fake_bugbro.py"
        dummy.write_text(script)
        real = bugbro_agent.BUGBRO
        bugbro_agent.BUGBRO = dummy
        self.addCleanup(setattr, bugbro_agent, "BUGBRO", real)

    def test_smart_steps_pass_the_approved_tier(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "argv.txt"
            self.fake_bugbro(td, "import sys\nsys.stdin.read()\nopen(%r, 'a').write(repr(sys.argv) + '\\n')\n" % str(out))
            a = self.make(td, "+ example.com\nbudget = 40\n")
            r, refused = a.call("run_bugbro", {"domain": "example.com", "steps": ["smart"]})
            self.assertFalse(refused, r)
            a._procs[r["job_id"]].wait(10)
            argv = out.read_text().splitlines()[-1]
            self.assertIn("'--brain', 'light'", argv)
            self.assertIn("'--brain-budget', '40'", argv)   # never more than the scope file's budget
            self.assertIn("'--only', '13b_brain'", argv)
            r, _ = a.call("run_bugbro", {"domain": "example.com", "steps": ["subdomains"]})
            a._procs[r["job_id"]].wait(10)
            self.assertIn("'--brain', 'off'", out.read_text().splitlines()[-1])
            r, _ = a.call("run_bugbro", {"domain": "example.com", "steps": ["smart_active"]})
            self.assertEqual(r["status"], "approval_required")
            self.assertIn("graphql (active)", a.approvals.pending()[-1].get("details", ""))

    def test_decisions_are_copied_to_the_audit_log(self):
        import bugbro_agent
        script = (
            "import sys, json, pathlib\nsys.stdin.read()\n"
            "w = pathlib.Path(sys.argv[sys.argv.index('--workdir') + 1]) / 'brain'\n"
            "w.mkdir(parents=True)\n"
            "rows = [{'rule': 'wordpress', 'action': 'ran', 'target': 'https://blog.example.com',\n"
            "         'requests': ['GET https://blog.example.com/xmlrpc.php -> 405', 'REFUSED GET x: no']},\n"
            "        {'rule': 'graphql', 'action': 'needs_approval', 'queue_id': 'q1',\n"
            "         'target': 'https://api.example.com/graphql', 'requests': []},\n"
            "        {'rule': 'login_form', 'action': 'ran', 'target': 'https://blog.example.com/login?token=abc123',\n"
            "         'requests': 'not-a-list'}]\n"
            "(w / 'decisions.jsonl').write_text(''.join(json.dumps(r) + '\\n' for r in rows))\n")
        with tempfile.TemporaryDirectory() as td:
            self.fake_bugbro(td, script)
            a = self.make(td, "+ example.com\n")
            r, refused = a.call("run_bugbro", {"domain": "example.com", "steps": ["smart"]})
            self.assertFalse(refused, r)
            a._procs[r["job_id"]].wait(10)
            entry = None
            deadline = time.time() + 5
            while entry is None and time.time() < deadline:
                entry = next((e for e in a.audit.entries() if e.get("event") == "brain_decisions"), None)
                time.sleep(0.05)
            self.assertIsNotNone(entry)
            self.assertEqual(entry["decisions"], 3)
            self.assertEqual(entry["requests"], 1)  # refused attempts are not counted as sent
            self.assertEqual(entry["waiting_for_human"], ["q1"])
            self.assertNotIn("abc123", json.dumps(entry))  # token-like query values are redacted
            self.assertTrue(a.audit.verify()["ok"])
        self.assertIn("bugbro_brain.py", bugbro_agent._code_hashes())


if __name__ == "__main__":
    unittest.main()
