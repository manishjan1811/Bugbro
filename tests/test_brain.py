"""Tests for the rule brain (bugbro_brain.py) and its hooks in bugbro.py and
bugbro_agent.py: every rule, the sensors, and the safety gates (scope, tier,
budget, rate limit, per-target caps, own-origin only).

No test sends traffic anywhere except 127.0.0.1. Run from the repo root:
    python3 -m unittest discover -s tests -v
"""
import ast
import base64
import contextlib
import io
import json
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

# Every rule must have a test class here; RuleCoverage fails when a new rule has none.
RULE_TESTS = {
    "wordpress": "WordPressRule",
    "graphql": "GraphQLRule",
    "jwt": "JWTRule",
    "cloud_bucket": "CloudBucketRule",
    "cloud_bucket_note": "CloudBucketNoteRule",
    "login_form": "LoginFormRule",
    "spring_actuator": "SpringActuatorRule",
}


def in_example(host):
    return host == "example.com" or host.endswith(".example.com")


def make_jwt(header, payload, sig="c2lnbmF0dXJlLXZhbHVl"):
    def enc(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc(header)}.{enc(payload)}.{sig}"


class FakeWeb:
    """Stands in for bugbro.py's fetch. Records every call; answers from a table
    keyed by (method, url) or url. Unknown URLs get a 404."""

    def __init__(self, table=None):
        self.table = table or {}
        self.calls = []

    def __call__(self, method, url, headers, data):
        self.calls.append((method, url, data))
        status, body = self.table.get((method, url), self.table.get(url, (404, "not found")))
        return brain.Response(status, {}, body.encode() if isinstance(body, str) else body)


def run(signals, max_tier="active", web=None, scope=in_example, facts=None, rules=brain.RULES, **kw):
    web = web if web is not None else FakeWeb()
    b = brain.Brain(rules, max_tier=max_tier, fetch=web, scope_ok=scope, facts=facts, **kw)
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
# One test class per rule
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
        text = " ".join(wp.results)
        for want in ("admin, editor", "xmlrpc.php is enabled", "WordPress 6.4.2", "debug.log is public"):
            self.assertIn(want, text)
        self.assertEqual([c[0] for c in web.calls], ["GET"] * 4)
        self.assertTrue(all(c[1].startswith(self.O + "/") for c in web.calls))
        login = of_rule(b, "login_form")[0]  # a second decision, triggered by the first
        self.assertEqual(login.parent, wp.id)
        self.assertIn("rule wordpress", login.source)
        self.assertEqual(login.target, f"{self.O}/wp-login.php")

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
        self.assertEqual(len(web.calls), 4)

    def test_notes_ceiling_sends_nothing(self):
        b, web = run([host_signal("tech:wordpress", self.O)], max_tier="notes")
        self.assertEqual(web.calls, [])
        self.assertEqual(of_rule(b, "wordpress")[0].action, "skipped_tier")
        self.assertIn("--brain light", of_rule(b, "wordpress")[0].results[0])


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
        self.assertTrue(d.manual)
        method, url, data = web.calls[0]
        self.assertEqual((method, url), ("POST", self.EP))
        self.assertIn(b"__schema", data)

    def test_introspection_off(self):
        b, _ = run([url_signal("graphql_endpoint", self.EP)],
                   web=FakeWeb({("POST", self.EP): (400, '{"errors":[{"message":"introspection disabled"}]}')}))
        d = of_rule(b, "graphql")[0]
        self.assertIn("introspection is off (HTTP 400)", d.results[0])
        self.assertEqual(d.severity, "info")

    def test_reuses_what_tierA_already_checked(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "graphql").mkdir()
            (Path(td) / "graphql" / "notes.txt").write_text(f"{self.EP}?x=1: INTROSPECTION-ENABLED\n")
            b, web = run([url_signal("graphql_endpoint", self.EP)], facts=brain.Facts(Path(td)))
        d = of_rule(b, "graphql")[0]
        self.assertEqual(d.action, "reused")
        self.assertEqual(web.calls, [])  # no second request for the same question
        self.assertIn("checked by 10_tierA", d.results[0])

    def test_needs_the_active_tier(self):
        b, web = run([url_signal("graphql_endpoint", self.EP)], max_tier="light")
        d = of_rule(b, "graphql")[0]
        self.assertEqual(d.action, "skipped_tier")
        self.assertIn("--brain active", d.results[0])
        self.assertEqual(web.calls, [])


class JWTRule(unittest.TestCase):
    NOW = 1_800_000_000

    def check(self, token):
        return brain._jwt(brain.Signal("jwt", token, "test"), None, brain.Facts(None), now=self.NOW)

    def test_unsigned_token_is_high(self):
        out = self.check(make_jwt({"alg": "none"}, {"sub": "1", "exp": self.NOW + 60}, sig=""))
        self.assertEqual(out.severity, "high")
        self.assertIn("not signed", out.results[0])

    def test_hs256_without_expiry_and_with_a_password(self):
        out = self.check(make_jwt({"alg": "HS256"}, {"sub": "1", "password": "x", "role": "user"}))
        text = " ".join(out.results)
        self.assertIn("HS256", text)
        self.assertIn("never expires", text)
        self.assertIn("sensitive-looking fields: password", text)
        self.assertEqual(out.severity, "medium")
        self.assertTrue(any("hashcat" in m for m in out.manual))
        self.assertTrue(any("role" in m for m in out.manual))

    def test_key_headers_and_long_life(self):
        out = self.check(make_jwt({"alg": "RS256", "jku": "https://x/keys", "kid": "1"},
                                  {"iat": self.NOW, "exp": self.NOW + 90 * 86400}))
        text = " ".join(out.results)
        self.assertIn("'jku'", text)
        self.assertIn("valid for 90 days", text)
        self.assertEqual(out.severity, "low")
        self.assertTrue(any("kid" in m for m in out.manual))

    def test_expired_token(self):
        out = self.check(make_jwt({"alg": "RS256"}, {"iat": self.NOW - 7200, "exp": self.NOW - 3600}))
        self.assertTrue(any(r.startswith("expired on") for r in out.results))
        self.assertEqual(out.severity, "info")

    def test_garbage_does_not_crash(self):
        out = self.check("eyJnotbase64!!.eyJalsonot.x")
        self.assertIn("does not decode", out.results[0])

    def test_sends_nothing_and_never_prints_the_token(self):
        tok = make_jwt({"alg": "none"}, {"sub": "1"}, sig="")
        b, web = run([brain.Signal("jwt", tok, "09_regex: regex/secrets_hits.json")], max_tier="active",
                     scope=lambda h: True)
        self.assertEqual(web.calls, [])
        d = of_rule(b, "jwt")[0]
        self.assertEqual(d.action, "ran")
        with tempfile.TemporaryDirectory() as td:
            for path, _ in brain.write_report(Path(td), b):
                self.assertNotIn(tok, path.read_text(), path.name)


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
        d = of_rule(b, "cloud_bucket")[0]
        self.assertEqual(d.severity, "medium")
        self.assertIn("list its files", d.results[0])

    def test_bucket_host_only_checked_when_the_scope_lists_it(self):
        refs = json.dumps({"s3_bucket_url": ["https://acme-assets.s3.amazonaws.com/app.js"]})
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "regex").mkdir()
            (Path(td) / "regex" / "secrets_hits.json").write_text(refs)
            g = ScopeGuard.from_text("+ *.example.com\n+ acme-assets.s3.amazonaws.com\n")
            listed = lambda h: g.check_host(h, resolve=False).allowed  # noqa: E731
            sigs = brain.collect_signals(Path(td), listed)
        self.assertEqual(sigs[0].host, "acme-assets.s3.amazonaws.com")
        b, web = run(sigs, max_tier="light", scope=listed)
        self.assertEqual([c[1] for c in web.calls], ["https://acme-assets.s3.amazonaws.com/"])
        self.assertEqual(of_rule(b, "cloud_bucket_note"), [])


class CloudBucketNoteRule(unittest.TestCase):
    def test_out_of_scope_buckets_are_noted_not_contacted(self):
        refs = {"s3_bucket_url": ["https://acme-assets.s3.amazonaws.com/a.js", "s3://acme-backup/db.sql"],
                "gcs_bucket_url": ["https://storage.googleapis.com/acme-media/x.png", "gs://acme-logs/y"],
                "azure_blob_url": ["https://acmestore.blob.core.windows.net/public/z.png"]}
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "regex").mkdir()
            (Path(td) / "regex" / "secrets_hits.json").write_text(json.dumps(refs))
            sigs = brain.collect_signals(Path(td), in_example)
        values = sorted(s.value for s in sigs if s.kind == "bucket")
        self.assertEqual(values, ["azure:acmestore/public", "gcs:acme-logs", "gcs:acme-media",
                                  "s3:acme-assets", "s3:acme-backup"])
        self.assertTrue(all(s.host == "" and s.origin == "" for s in sigs))
        # even with the highest tier and a scope check that says yes to everything:
        b, web = run(sigs, max_tier="active", scope=lambda h: True)
        self.assertEqual(web.calls, [])
        notes = of_rule(b, "cloud_bucket_note")
        self.assertEqual(len(notes), 5)
        self.assertTrue(all("did not contact it" in d.results[0] for d in notes))
        self.assertTrue(any("aws s3 ls s3://acme-backup" in d.manual[0] for d in notes))
        self.assertEqual(of_rule(b, "cloud_bucket"), [])


class LoginFormRule(unittest.TestCase):
    def test_checklist_note_without_requests(self):
        b, web = run([url_signal("login_form", "https://www.example.com/account/login")], max_tier="active")
        d = of_rule(b, "login_form")[0]
        self.assertEqual(web.calls, [])
        self.assertIn("checklist", d.results[0])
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
        self.assertEqual(sorted(s.value for s in sigs if s.kind == "login_form"),
                         ["https://www.example.com/account/login", "https://www.example.com/users/sign_in"])

    def test_manual_list_is_grouped_once(self):
        b, _ = run([url_signal("login_form", "https://a.example.com/login"),
                    url_signal("login_form", "https://b.example.com/signin")])
        with tempfile.TemporaryDirectory() as td:
            brain.write_report(Path(td), b)
            man = (Path(td) / "manual_tests.md").read_text()
        self.assertEqual(man.count("lockout"), 1)
        self.assertIn("https://a.example.com/login", man)
        self.assertIn("https://b.example.com/signin", man)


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
        self.assertEqual(len(web.calls), 3)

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


class RuleCoverage(unittest.TestCase):
    def test_every_rule_has_a_test_class(self):
        self.assertEqual(sorted(RULE_TESTS), sorted(r.id for r in brain.RULES))
        for cls in RULE_TESTS.values():
            self.assertTrue(any(n.startswith("test_") for n in dir(globals()[cls])), cls)

    def test_rules_are_well_formed(self):
        ids = [r.id for r in brain.RULES]
        self.assertEqual(len(ids), len(set(ids)))
        for r in brain.RULES:
            self.assertIn(r.tier, ("notes", "light", "active"), r.id)
            self.assertTrue(r.watches and r.why and r.title, r.id)
            if r.tier == "notes":
                self.assertEqual(r.max_requests, 0, r.id)
            else:
                self.assertGreater(r.max_requests, 0, r.id)

    def test_describe_rules_follows_the_tier(self):
        light = " ".join(brain.describe_rules("light"))
        active = " ".join(brain.describe_rules("active"))
        self.assertNotIn("graphql", light)
        self.assertIn("graphql", active)
        self.assertEqual(brain.describe_rules("off"), [])


# ============================================================================
# Safety gates
# ============================================================================

def probe_rule(fn, tier="light", max_requests=5, watches=("x",)):
    return brain.Rule("probe_test", "test rule", watches, tier, "test", fn, max_requests=max_requests)


class Safety(unittest.TestCase):
    def test_module_imports_no_network_library(self):
        tree = ast.parse((ROOT / "bugbro_brain.py").read_text())
        mods = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                mods.add((node.module or "").split(".")[0])
            elif isinstance(node, ast.Name):
                self.assertNotEqual(node.id, "http_fetch")
        self.assertFalse(mods & {"socket", "urllib", "http", "ssl", "subprocess", "requests", "asyncio", "bugbro"},
                         mods)

    def test_probe_only_reaches_its_own_origin(self):
        def fn(sig, probe, facts):
            probe.get("https://other.example.com/x")      # in scope, but not this signal's origin
            probe.get("http://app.example.com/x")         # same host, different origin (scheme)
            probe.get("https://evil.org/")
            probe.get("https://app.example.com.evil.org/")
            return brain.Outcome(results=["done"])
        b, web = run([host_signal("x", "https://app.example.com")], rules=[probe_rule(fn)], scope=lambda h: True)
        self.assertEqual(web.calls, [])
        self.assertEqual(len([r for r in b.decisions[0].requests if r.startswith("REFUSED")]), 4)

    def test_out_of_scope_signal_is_never_contacted(self):
        blocked = []
        b, web = run([host_signal("tech:wordpress", "https://lan.example.com")], max_tier="active",
                     scope=lambda h: h != "lan.example.com", on_blocked=lambda u, w: blocked.append(u))
        self.assertEqual(web.calls, [])
        self.assertEqual(of_rule(b, "wordpress")[0].action, "skipped_scope")
        self.assertEqual(blocked, ["https://lan.example.com"])

    def test_scope_is_checked_again_for_every_request(self):
        answers = iter([True, True, False])  # decide, 1st request ok, then DNS changes
        b, web = run([host_signal("tech:wordpress", "https://blog.example.com")], max_tier="light",
                     scope=lambda h: next(answers, False))
        self.assertEqual(len(web.calls), 1)
        self.assertTrue(any("scope check" in r for r in of_rule(b, "wordpress")[0].requests))

    def test_light_rule_cannot_post(self):
        def fn(sig, probe, facts):
            probe.post_json("/x", {"a": 1})
            return brain.Outcome()
        b, web = run([host_signal("x", "https://app.example.com")], rules=[probe_rule(fn, tier="light")])
        self.assertEqual(web.calls, [])
        self.assertIn("needs an active-tier rule", b.decisions[0].requests[0])

    def test_notes_rule_cannot_send(self):
        def fn(sig, probe, facts):
            probe.get("/")
            return brain.Outcome()
        b, web = run([host_signal("x", "https://app.example.com")], rules=[probe_rule(fn, tier="notes", max_requests=0)])
        self.assertEqual(web.calls, [])
        self.assertIn("only writes notes", b.decisions[0].requests[0])

    def test_tier_ceiling(self):
        sigs = [host_signal("tech:wordpress", "https://blog.example.com"),
                host_signal("tech:spring", "https://app.example.com"),
                url_signal("graphql_endpoint", "https://api.example.com/graphql"),
                url_signal("login_form", "https://www.example.com/login")]
        b, web = run(sigs, max_tier="notes")
        self.assertEqual(web.calls, [])
        self.assertEqual({d.rule for d in b.decisions if d.action == "ran"}, {"login_form"})
        b, web = run(sigs, max_tier="light")
        self.assertNotIn("POST", {c[0] for c in web.calls})
        b, web = run(sigs, max_tier="active")
        self.assertIn("POST", {c[0] for c in web.calls})

    def test_total_budget(self):
        sigs = [host_signal("tech:wordpress", "https://blog.example.com"),
                host_signal("tech:spring", "https://app.example.com")]
        b, web = run(sigs, max_tier="light", budget=2)
        self.assertEqual(len(web.calls), 2)
        self.assertEqual(of_rule(b, "spring_actuator")[0].action, "skipped_budget")
        self.assertEqual(b.summary()["requests"], 2)

    def test_per_target_request_cap(self):
        def fn(sig, probe, facts):
            for _ in range(3):
                probe.get("/")
            return brain.Outcome()
        b, web = run([host_signal("x", "https://app.example.com")], rules=[probe_rule(fn, max_requests=1)])
        self.assertEqual(len(web.calls), 1)

    def test_rate_limit(self):
        now = [100.0]
        slept = []

        def sleep(s):
            slept.append(round(s, 3))
            now[0] += s
        b, web = run([host_signal("tech:wordpress", "https://blog.example.com")], max_tier="light",
                     rate=2, clock=lambda: now[0], sleep=sleep)
        self.assertEqual(len(web.calls), 4)
        self.assertEqual(slept, [0.5, 0.5, 0.5])

    def test_target_limit(self):
        sigs = [host_signal("tech:wordpress", f"https://b{i}.example.com") for i in range(8)]
        b, web = run(sigs, max_tier="light")
        ran = [d for d in of_rule(b, "wordpress") if d.action == "ran"]
        limited = [d for d in of_rule(b, "wordpress") if d.action == "skipped_limit"]
        self.assertEqual(len(ran), 5)
        self.assertEqual(len(limited), 1)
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

    def test_stop_signal_and_bad_tier(self):
        b, web = run([host_signal("tech:wordpress", "https://blog.example.com")], should_stop=lambda: True)
        self.assertEqual(b.decisions, [])
        self.assertTrue(b.summary()["stopped_early"])
        with self.assertRaises(ValueError):
            brain.Brain(brain.RULES, max_tier="everything")

    def test_missing_scope_function_fails_closed(self):
        b = brain.Brain(brain.RULES, max_tier="active", fetch=FakeWeb())
        b.run([host_signal("tech:wordpress", "https://blog.example.com")])
        self.assertEqual(b.decisions[0].action, "skipped_scope")


# ============================================================================
# Sensors and report files
# ============================================================================

class Sensors(unittest.TestCase):
    def test_signals_from_every_source(self):
        with tempfile.TemporaryDirectory() as td:
            w = Path(td)
            for d in ("subdomains", "parameter_files", "regex", "graphql"):
                (w / d).mkdir()
            (w / "subdomains" / "httpx_profile.txt").write_text(
                "https://blog.example.com [200] [Blog] [Nginx,PHP,WordPress]\n"
                "https://files.example.com [403] [] [AmazonS3]\n"
                "https://evil.org [200] [WordPress]\n")
            (w / "directories.txt").write_text("200      GET       10l       20w      300c https://www.example.com/actuator/health\n")
            (w / "parameter_files" / "all_parameters.txt").write_text(
                "https://shop.example.com/wp-content/themes/x/style.css\n"
                "https://api.example.com/v1/graphql?query=x\n")
            (w / "regex" / "secrets_hits.json").write_text(json.dumps({"jwt_like": [make_jwt({"alg": "HS256"}, {})]}))
            (w / "graphql" / "notes.txt").write_text("https://gql.example.com/graphql: no introspection\n")
            (w / "nuclei_findings.txt").write_text("[wordpress-readme-file] [http] [info] https://news.example.com/readme.html\n")
            sigs = brain.collect_signals(w, in_example)
        got = {(s.kind, s.value) for s in sigs}
        for want in [("tech:wordpress", "https://blog.example.com"), ("tech:wordpress", "https://shop.example.com"),
                     ("tech:wordpress", "https://news.example.com"), ("tech:cloud-storage", "https://files.example.com"),
                     ("tech:spring", "https://www.example.com"), ("graphql_endpoint", "https://api.example.com/v1/graphql"),
                     ("graphql_endpoint", "https://gql.example.com/graphql")]:
            self.assertIn(want, got)
        self.assertFalse(any("evil.org" in v for _, v in got))
        self.assertEqual(sum(1 for s in sigs if s.kind == "jwt"), 1)
        src = {s.kind + " " + s.value: s.source for s in sigs}
        self.assertTrue(src["tech:wordpress https://blog.example.com"].startswith("04_visual:"))
        self.assertTrue(src["tech:wordpress https://news.example.com"].startswith("13_takeover:"))

    def test_empty_workdir(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(brain.collect_signals(Path(td), in_example), [])

    def test_bucket_reference_forms(self):
        refs = brain.bucket_refs("https://a-b.s3.us-east-1.amazonaws.com/x https://s3.amazonaws.com/path-bkt/y "
                                 "https://cdn-bkt.storage.googleapis.com/z https://acct1.blob.core.windows.net/box/q")
        self.assertEqual([(p, n, path) for p, n, _, path in refs],
                         [("s3", "a-b", "/"), ("s3", "path-bkt", "/path-bkt/"), ("gcs", "cdn-bkt", "/"),
                          ("azure", "acct1/box", "/box?restype=container&comp=list")])

    def test_report_cells_cannot_break_the_table(self):
        def fn(sig, probe, facts):
            return brain.Outcome(results=["a\n| injected | row |\n# heading"], severity="low")
        b, _ = run([brain.Signal("x", "v", "seed")], rules=[brain.Rule("r", "r", ("x",), "notes", "t", fn)])
        with tempfile.TemporaryDirectory() as td:
            files = brain.write_report(Path(td), b)
            self.assertEqual(sorted(p.name for p, _ in files),
                             ["decisions.jsonl", "decisions.md", "manual_tests.md", "signals.txt", "summary.json"])
            md = (Path(td) / "decisions.md").read_text().splitlines()
        self.assertFalse(any(ln.startswith("| injected") or ln.startswith("# heading") for ln in md))


# ============================================================================
# bugbro.py: the 13b_brain step, end to end against a local server
# ============================================================================

def fake_dns(table, seen):
    def resolve(host):
        seen.append(host)
        if host not in table:
            raise OSError("NXDOMAIN")
        return table[host]
    return resolve


class PipelineStep(unittest.TestCase):
    def setUp(self):
        self.hits = []
        hits = self.hits

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                hits.append((self.headers.get("Host", "").split(":")[0], self.path))
                body = {"/wp-json/wp/v2/users": b'[{"slug":"admin"}]'}.get(self.path, b"nope")
                self.send_response(200 if self.path in ("/wp-json/wp/v2/users",) else 404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        import bugbro
        bugbro.set_pin_guard(None)
        self.srv.shutdown()
        self.srv.server_close()

    def make_ctx(self, td, *extra):
        import bugbro
        sp = Path(td) / "scope.txt"
        sp.write_text("+ *.example.com\n+ 127.0.0.1\n")
        args = bugbro.build_parser().parse_args(["example.com", "--scope-file", str(sp), "--yes", *extra])
        work = Path(td) / "work"
        work.mkdir()
        ctx = bugbro.Ctx(args, "example.com", work)
        self.lookups = []
        ctx.guard.resolver = fake_dns({"blog.example.com": ["127.0.0.1"], "lan.example.com": ["10.0.0.5"]},
                                      self.lookups)
        (work / "subdomains").mkdir()
        (work / "regex").mkdir()
        (work / "subdomains" / "httpx_profile.txt").write_text(
            f"http://blog.example.com:{self.port} [200] [Blog] [WordPress]\n"
            f"http://lan.example.com:{self.port} [200] [Intranet] [WordPress]\n")
        (work / "regex" / "secrets_hits.json").write_text(
            json.dumps({"s3_bucket_url": ["https://acme-private.s3.amazonaws.com/backup.zip"]}))
        return bugbro, ctx, work

    def test_step_runs_rules_inside_scope_only(self):
        with tempfile.TemporaryDirectory() as td:
            bugbro, ctx, work = self.make_ctx(td, "--brain", "light")
            with contextlib.redirect_stdout(io.StringIO()):
                r = bugbro.step_brain(ctx)
            self.assertEqual(r.status, "OK", r.detail)
            self.assertIn("tier light", r.detail)
            self.assertEqual({h for h, _ in self.hits}, {"blog.example.com"})  # never lan (10.0.0.5), never S3
            self.assertIn(("blog.example.com", "/wp-json/wp/v2/users"), self.hits)
            self.assertNotIn("acme-private.s3.amazonaws.com", self.lookups)  # not even a DNS lookup
            rows = [json.loads(x) for x in (work / "brain" / "decisions.jsonl").read_text().splitlines()]
            actions = {(d["rule"], d["target"].split("//")[-1].split(":")[0]): d["action"] for d in rows}
            self.assertEqual(actions[("wordpress", "blog.example.com")], "ran")
            self.assertEqual(actions[("wordpress", "lan.example.com")], "skipped_scope")
            self.assertTrue(any(d["rule"] == "cloud_bucket_note" for d in rows))
            oos = (work / "out_of_scope_skipped.txt").read_text()
            self.assertIn("brain: http://lan.example.com", oos)
            # the summary step picks the brain's numbers up, and the terminal shows the decisions
            with contextlib.redirect_stdout(io.StringIO()):
                bugbro.step_summary(ctx)
            summary = json.loads((work / "summary.json").read_text())
            self.assertGreaterEqual(summary["smart_findings"], 1)
            self.assertEqual(summary["brain"]["tier"], "light")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                bugbro.print_brain_decisions(ctx)
            self.assertIn("Smart decisions", buf.getvalue())
            self.assertIn("wordpress", buf.getvalue())

    def test_off_and_default_tiers(self):
        with tempfile.TemporaryDirectory() as td:
            bugbro, ctx, work = self.make_ctx(td, "--brain", "off")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(bugbro.step_brain(ctx).status, "SKIP")
            self.assertEqual(self.hits, [])
            ctx.args.brain = None
            ctx.mode = "quick"
            self.assertEqual(bugbro.brain_tier(ctx), "light")
            ctx.mode = "deep"
            self.assertEqual(bugbro.brain_tier(ctx), "active")

    def test_step_order(self):
        import bugbro
        tags = [t for t, _, _ in bugbro.STEPS]
        self.assertEqual(tags[-2:], ["13b_brain", "14_summary"])
        self.assertIn("13b_brain", bugbro.STEP_TOOLS)

    def test_ui_names_every_step(self):
        import bugbro
        html = (ROOT / "ui" / "index.html").read_text()
        for tag, _, _ in bugbro.STEPS:
            self.assertIn(f'"{tag}":', html, tag)
        self.assertIn('case "decision"', html)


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
        self._real = bugbro_agent.BUGBRO
        bugbro_agent.BUGBRO = dummy
        self.addCleanup(setattr, bugbro_agent, "BUGBRO", self._real)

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
            pending = a.approvals.pending()[-1]
            self.assertIn("graphql (active)", pending.get("details", ""))

    def test_decisions_are_copied_to_the_audit_log(self):
        import bugbro_agent
        script = (
            "import sys, json, pathlib\nsys.stdin.read()\n"
            "w = pathlib.Path(sys.argv[sys.argv.index('--workdir') + 1]) / 'brain'\n"
            "w.mkdir(parents=True)\n"
            "rows = [{'rule': 'wordpress', 'action': 'ran', 'target': 'https://blog.example.com',\n"
            "         'requests': ['GET https://blog.example.com/xmlrpc.php -> 405', 'REFUSED GET x: no']},\n"
            "        {'rule': 'login_form', 'action': 'ran', 'target': 'https://blog.example.com/login?token=abc123',\n"
            "         'requests': []}]\n"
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
            self.assertEqual(entry["decisions"], 2)
            self.assertEqual(entry["requests"], 1)  # refused attempts are not counted as sent
            self.assertNotIn("abc123", json.dumps(entry))  # token-like query values are redacted
            self.assertTrue(a.audit.verify()["ok"])
        self.assertIn("bugbro_brain.py", bugbro_agent._code_hashes())


if __name__ == "__main__":
    unittest.main()
