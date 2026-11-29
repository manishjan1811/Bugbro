"""Scope guard tests: rules, tricky hosts and URLs, DNS-based blocking.

Run from the repo root:  python3 -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scope_guard import ScopeError, ScopeGuard, parse_url  # noqa: E402

SCOPE = """
+ example.com
+ *.example.com
+ 203.0.113.0/24
- admin.example.com
- *.corp.example.com
- 203.0.113.7
rate = 2
active = ask
"""


def fake_dns(table):
    def resolve(host):
        if host not in table:
            raise OSError("NXDOMAIN")
        return table[host]
    return resolve


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.g = ScopeGuard.from_text(SCOPE)
        self.g.resolver = fake_dns({
            "example.com": ["93.184.215.14"],
            "app.example.com": ["93.184.215.20"],
            "internal.example.com": ["10.0.0.5"],
            "meta.example.com": ["169.254.169.254"],
            "loop.example.com": ["127.0.0.1"],
            "v6loop.example.com": ["::1"],
            "mapped.example.com": ["::ffff:192.168.1.1"],
            "range.example.com": ["203.0.113.50"],
            "denied-ip.example.com": ["203.0.113.7"],
            "mixed.example.com": ["93.184.215.21", "10.1.1.1"],
        })

    def allowed(self, t, resolve=True):
        return (self.g.check_url(t, resolve) if "://" in t else self.g.check_host(t, resolve)).allowed

    def test_basic_allow(self):
        self.assertTrue(self.allowed("example.com"))
        self.assertTrue(self.allowed("app.example.com"))
        self.assertTrue(self.allowed("https://app.example.com/login?x=1"))
        self.assertTrue(self.allowed("deep.sub.example.com", resolve=False))

    def test_not_in_scope(self):
        for t in ("example.org", "evil.com", "example.com.evil.com", "notexample.com", "com"):
            self.assertFalse(self.allowed(t, resolve=False), t)

    def test_deny_wins_and_covers_subdomains(self):
        self.assertFalse(self.allowed("admin.example.com", resolve=False))
        self.assertFalse(self.allowed("api.admin.example.com", resolve=False))
        self.assertFalse(self.allowed("x.corp.example.com", resolve=False))
        self.assertFalse(self.allowed("https://ADMIN.Example.COM./", resolve=False))

    def test_case_and_trailing_dot(self):
        self.assertTrue(self.allowed("APP.EXAMPLE.COM.", resolve=False))

    def test_private_resolution_blocked(self):
        for h in ("internal.example.com", "meta.example.com", "loop.example.com",
                  "v6loop.example.com", "mapped.example.com", "mixed.example.com"):
            d = self.g.check_host(h)
            self.assertFalse(d.allowed, h)
            self.assertIn("resolves to", d.reason)

    def test_resolution_into_denied_ip(self):
        self.assertFalse(self.allowed("denied-ip.example.com"))

    def test_resolution_into_listed_range_allowed(self):
        # 203.0.113.0/24 is a documentation (non-global) range, but listing it makes it allowed
        self.assertTrue(self.allowed("range.example.com"))

    def test_unresolvable_name_fails_closed(self):
        d = self.g.check_host("nx.example.com")
        self.assertFalse(d.allowed)
        self.assertIn("cannot be verified", d.reason)
        self.assertTrue(self.g.check_host("nx.example.com", resolve=False).allowed)

    def test_resolved_ips_listed(self):
        g = ScopeGuard.from_text("+ *.example.com\n+ 198.51.100.0/24\nresolved_ips = listed")
        g.resolver = fake_dns({"in.example.com": ["198.51.100.9"], "saas.example.com": ["93.184.215.30"]})
        self.assertTrue(g.check_host("in.example.com").allowed)
        d = g.check_host("saas.example.com")
        self.assertFalse(d.allowed)
        self.assertIn("resolved_ips = listed", d.reason)
        with self.assertRaises(ScopeError):
            ScopeGuard.from_text("+ *.example.com\nresolved_ips = listed")

    def test_ip_targets(self):
        self.assertTrue(self.allowed("203.0.113.9"))
        self.assertFalse(self.allowed("203.0.113.7"))
        self.assertFalse(self.allowed("93.184.215.14"))  # public, but no rule lists it
        self.assertFalse(self.allowed("127.0.0.1"))
        self.assertFalse(self.allowed("http://169.254.169.254/latest/meta-data/"))

    def test_legacy_ip_spellings_are_treated_as_ips(self):
        for t in ("http://2130706433/", "http://0x7f.0.0.1/", "http://127.1/", "http://0177.0.0.1/"):
            d = self.g.check_url(t)
            self.assertFalse(d.allowed, t)
            self.assertEqual(d.host, "127.0.0.1", t)

    def test_url_parsing_tricks(self):
        bad = [
            "http://example.com@evil.com/",          # userinfo confusion
            "http://evil.com\\@app.example.com/",    # backslash
            "http://app.example.com /x",             # whitespace
            "javascript:alert(1)",
            "file:///etc/passwd",
            "gopher://app.example.com/",
            "http://app.example.com:99999/",
            "http:///nohost",
        ]
        for u in bad:
            self.assertFalse(self.g.check_url(u, resolve=False).allowed, u)

    def test_parse_url(self):
        self.assertEqual(parse_url("https://App.Example.com/a?b=1"), ("https", "app.example.com", 443, "/a?b=1"))
        self.assertEqual(parse_url("http://app.example.com:8080"), ("http", "app.example.com", 8080, "/"))

    def test_idn(self):
        g = ScopeGuard.from_text("+ *.bücher.example")
        self.assertTrue(g.check_host("shop.bücher.example", resolve=False).allowed)
        self.assertTrue(g.check_host("shop.xn--bcher-kva.example", resolve=False).allowed)

    def test_wildcard_does_not_cover_apex(self):
        g = ScopeGuard.from_text("+ *.example.com")
        self.assertFalse(g.check_host("example.com", resolve=False).allowed)
        self.assertTrue(g.check_host("a.example.com", resolve=False).allowed)

    def test_settings(self):
        self.assertEqual(self.g.settings["rate"], 2.0)
        self.assertEqual(self.g.settings["active"], "ask")
        self.assertEqual(self.g.settings["light"], "allow")

    def test_ipv6_forms_that_hide_private_ipv4(self):
        for ip in ("64:ff9b::a00:5", "2002:a00:5::1", "::ffff:0:a00:5"):
            g = ScopeGuard.from_text("+ *.example.com")
            g.resolver = lambda h, ip=ip: [ip]
            self.assertFalse(g.check_host("x.example.com").allowed, ip)

    def test_private_ips_allow_setting(self):
        g = ScopeGuard.from_text("+ *.example.com\nprivate_ips = allow")
        g.resolver = fake_dns({"internal.example.com": ["10.0.0.5"]})
        self.assertTrue(g.check_host("internal.example.com").allowed)


class DNSBehaviour(unittest.TestCase):
    def test_prefetch_many_hosts_does_not_starve(self):
        # Regression: prefetch used to run its waiters on the lookup pool itself, so batches
        # over 32 hosts timed out and were then refused (fail closed).
        import time
        g = ScopeGuard.from_text("+ *.example.com")
        g.DNS_TIMEOUT = 2.0
        g.resolver = lambda h: (time.sleep(0.05), ["93.184.215.14"])[1]
        hosts = [f"h{i}.example.com" for i in range(150)]
        g.prefetch(hosts)
        self.assertEqual([h for h in hosts if not g.check_host(h).allowed], [])

    def test_failed_lookup_is_retried_soon(self):
        import time
        g = ScopeGuard.from_text("+ *.example.com")
        g.DNS_FAIL_TTL = 0.1
        calls = []

        def flaky(h):
            calls.append(h)
            if len(calls) == 1:
                raise OSError("temporary failure")
            return ["93.184.215.14"]
        g.resolver = flaky
        self.assertFalse(g.check_host("a.example.com").allowed)
        time.sleep(0.15)
        self.assertTrue(g.check_host("a.example.com").allowed)


class ScopeFileErrors(unittest.TestCase):
    def test_rejects_bad_files(self):
        bad = {
            "no allow rules": "- example.com",
            "whole internet": "+ *",
            "tld wildcard": "+ *.com",
            "middle wildcard": "+ api.*.example.com",
            "huge range": "+ 0.0.0.0/0",
            "unknown setting": "+ example.com\nspeed = 9",
            "bad tier": "+ example.com\nactive = maybe",
            "bad rate": "+ example.com\nrate = 0",
            "garbage line": "+ example.com\nexample.org",
        }
        for name, text in bad.items():
            with self.assertRaises(ScopeError, msg=name):
                ScopeGuard.from_text(text)

    def test_pasted_urls_and_comments(self):
        g = ScopeGuard.from_text("+ https://app.example.com/   # the app\n- 10.0.0.0/8")
        for bad in ("+ https://app.example.com/api/", "+ app.example.com/api", "+ https://app.example.com/?x=1"):
            with self.assertRaises(ScopeError, msg=bad):  # a path must not silently widen to the whole host
                ScopeGuard.from_text(bad)
        self.assertTrue(g.check_host("app.example.com", resolve=False).allowed)
        self.assertEqual(g.describe()["out_of_scope"], ["- 10.0.0.0/8"])
        self.assertEqual(str(ScopeGuard.from_text("+ 192.0.2.4").rules[0]), "+ 192.0.2.4")

    def test_hash_changes_with_content(self):
        a = ScopeGuard.from_text("+ a.example.com")
        b = ScopeGuard.from_text("+ b.example.com")
        self.assertNotEqual(a.sha256, b.sha256)


class BugbroIntegration(unittest.TestCase):
    """bugbro.py --scope-file uses the same guard."""

    def test_ctx_uses_scope_file(self):
        import tempfile
        import bugbro
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "scope.txt"
            sp.write_text("+ *.example.com\n- admin.example.com\n")
            args = bugbro.build_parser().parse_args(["example.com", "--scope-file", str(sp), "--yes"])
            (Path(td) / "work").mkdir()
            ctx = bugbro.Ctx(args, "example.com", Path(td) / "work")
            ctx.guard.resolver = fake_dns({"app.example.com": ["93.184.215.20"], "lan.example.com": ["192.168.0.10"]})
            self.assertTrue(ctx.strict)
            self.assertIs(bugbro._PIN_GUARD, ctx.guard)  # pinning is on as soon as a Ctx has a scope file
            self.assertTrue(ctx.in_scope("app.example.com"))
            self.assertFalse(ctx.in_scope("admin.example.com"))
            self.assertTrue(ctx.in_scope("lan.example.com"))      # the NAME is in scope (data filter)...
            self.assertFalse(ctx.traffic_ok("lan.example.com"))   # ...but traffic to 192.168.0.10 is not
            self.assertTrue(ctx.traffic_ok("app.example.com"))
            self.assertFalse(ctx.in_scope("example.com"))  # wildcard only, apex not listed
            keep, drop = bugbro.scope_filter(ctx, ["https://app.example.com/a", "https://admin.example.com/b",
                                                   "https://other.org/"])
            self.assertEqual(keep, ["https://app.example.com/a"])
            self.assertEqual(len(drop), 2)

    def test_host_of_matches_what_clients_connect_to(self):
        import bugbro
        self.assertEqual(bugbro.host_of("http://127.0.0.1:8000?@app.example.com/x.js"), "127.0.0.1")
        self.assertEqual(bugbro.host_of("http://127.0.0.1:8000#@app.example.com/x.js"), "127.0.0.1")
        self.assertEqual(bugbro.host_of("http://app.example.com@127.0.0.1/"), "")  # credentials: refused
        self.assertEqual(bugbro.host_of("https://App.Example.com:8443/a"), "app.example.com")

    def test_pipeline_http_is_pinned_and_guarded(self):
        import threading
        import tempfile
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import bugbro
        seen = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                seen.append((self.path, self.headers.get("Host")))
                if self.path == "/out":
                    self.send_response(302)
                    self.send_header("Location", "http://other.example.org/")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        g = ScopeGuard.from_text("+ *.example.com\n+ 127.0.0.1\n")
        g.resolver = fake_dns({"app.example.com": ["127.0.0.1"], "lan.example.com": ["10.9.9.9"]})
        bugbro.set_pin_guard(g)
        try:
            f = bugbro.http_fetch(f"http://app.example.com:{port}/")  # no scope_check passed on purpose
            self.assertEqual(f.status, 200)
            self.assertEqual(seen[-1], ("/", f"app.example.com:{port}"))  # pinned socket, real Host header
            f = bugbro.http_fetch(f"http://lan.example.com:{port}/")
            self.assertIn("refused by scope guard", f.error or "")
            f = bugbro.http_fetch(f"http://evil.org:{port}/")
            self.assertIn("refused by scope guard", f.error or "")
            n = len(seen)
            f = bugbro.http_fetch(f"http://app.example.com:{port}/out", allow_redirects=True)
            self.assertEqual(len(seen), n + 1)  # the off-scope redirect hop was never requested
        finally:
            bugbro.set_pin_guard(None)
            srv.shutdown()
            srv.server_close()

    def test_passive_sources_bypass_only_for_allowlisted_hosts(self):
        import bugbro
        g = ScopeGuard.from_text("+ *.example.com\n")
        bugbro.set_pin_guard(g)
        try:
            for url, kw in (("http://127.0.0.1:9/", {}), ("https://evil.org/", {}),
                            ("https://crt.sh/?q=x", {"method": "POST"}), ("https://crt.sh/?q=x", {"allow_redirects": True})):
                f = bugbro.http_fetch(url, passive_source=True, timeout=2, **kw)
                self.assertIn("not an allowed passive data source", f.error or "", (url, kw))
            f = bugbro.http_fetch("https://crt.sh/?q=x", timeout=2)  # without the flag it is just out of scope
            self.assertIn("refused by scope guard", f.error or "")
        finally:
            bugbro.set_pin_guard(None)

    def test_data_lists_keep_names_traffic_lists_are_dns_checked(self):
        import tempfile
        import bugbro
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "scope.txt"
            sp.write_text("+ *.example.com\n")
            args = bugbro.build_parser().parse_args(["example.com", "--scope-file", str(sp), "--yes"])
            (Path(td) / "work").mkdir()
            ctx = bugbro.Ctx(args, "example.com", Path(td) / "work")
            ctx.guard.resolver = fake_dns({"www.example.com": ["93.184.215.14"], "lan.example.com": ["10.0.0.5"]})
            names = ["www.example.com", "lan.example.com", "gone.example.com", "x.other.org"]
            keep, drop = bugbro.scope_filter(ctx, names)  # data: names only, nothing lost to DNS
            self.assertEqual(keep, ["www.example.com", "lan.example.com", "gone.example.com"])
            keep, drop = bugbro.scope_filter(ctx, names, traffic=True)  # about to send packets
            self.assertEqual(keep, ["www.example.com"])
            bugbro.set_pin_guard(None)

    def test_scope_listed_hosts_seed_subdomain_list(self):
        import tempfile
        import bugbro
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "scope.txt"
            sp.write_text("+ shop.example.com\n+ api.example.com\n+ other.org\n")
            args = bugbro.build_parser().parse_args(["example.com", "--scope-file", str(sp), "--yes"])
            (Path(td) / "work").mkdir()
            ctx = bugbro.Ctx(args, "example.com", Path(td) / "work")
            orig_have = bugbro.have
            bugbro.have = lambda tool: False  # no external tools: only the scope can seed names
            orig_fetch = bugbro.http_fetch
            bugbro.http_fetch = lambda *a, **k: bugbro.Fetch(0, {}, b"", error="offline test")
            try:
                r = bugbro.step_subdomains(ctx)
            finally:
                bugbro.have, bugbro.http_fetch = orig_have, orig_fetch
                bugbro.set_pin_guard(None)
            cleaned = (Path(td) / "work" / "subdomains" / "cleaned_subdomains.txt").read_text().split()
            self.assertEqual(sorted(cleaned), ["api.example.com", "shop.example.com"])
            self.assertIn("scope-file:+2", r.detail)

    def test_classic_mode_unchanged(self):
        import tempfile
        import bugbro
        with tempfile.TemporaryDirectory() as td:
            args = bugbro.build_parser().parse_args(["example.com", "--deny", "admin.example.com", "--yes"])
            ctx = bugbro.Ctx(args, "example.com", Path(td) / "work")
            self.assertIsNone(ctx.guard)
            self.assertIsNone(bugbro._PIN_GUARD)
            self.assertTrue(ctx.in_scope("example.com"))
            self.assertTrue(ctx.in_scope("x.example.com"))
            self.assertFalse(ctx.in_scope("admin.example.com"))
            self.assertFalse(ctx.in_scope("example.org"))


if __name__ == "__main__":
    unittest.main()
