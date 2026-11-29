"""Tests for the scope file's hard limits (ports, engagement window, prohibited action
classes), stable reason codes on every refusal, compact receipts with structured output,
search_job_file, evidence-backed leads, the coverage tool, and OAST correlation.

The central promise is tested directly: NO approval (terminal, dialog, or a forged file)
can widen a hard limit. No test sends traffic anywhere except 127.0.0.1.

Run from the repo root:
    python3 -m unittest discover -s tests -v
"""
import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import bugbro  # noqa: E402
import bugbro_agent  # noqa: E402
from scope_guard import ScopeError, ScopeGuard  # noqa: E402
from test_brain import LiveBase, LiveSite, fake_dns  # noqa: E402

PAST = "2001-01-01T00:00Z"
FUTURE = "2099-01-01T00:00Z"


def quiet():
    return contextlib.redirect_stdout(io.StringIO())


# ============================================================================
# scope_guard: hard limits and reason codes
# ============================================================================

class HardLimitParsing(unittest.TestCase):
    def test_ports(self):
        g = ScopeGuard.from_text("+ *.example.com\nports = 80, 443, 8000-8100\n")
        g.resolver = fake_dns({"a.example.com": ["93.184.215.14"]}, [])
        self.assertTrue(g.port_allowed(8050))
        self.assertFalse(g.port_allowed(22))
        self.assertTrue(g.check_url("https://a.example.com/").allowed)
        d = g.check_url("http://a.example.com:22/")
        self.assertEqual((d.allowed, d.code), (False, "port_not_allowed"))
        self.assertEqual(g.ports_text(), "80,443,8000-8100")
        for bad in ("ports = 0", "ports = 70000", "ports = abc", "ports = 90-80", "ports = ,"):
            with self.assertRaises(ScopeError, msg=bad):
                ScopeGuard.from_text("+ example.com\n" + bad + "\n")

    def test_window(self):
        g = ScopeGuard.from_text(f"+ example.com\nnot_after = {PAST}\n")
        g.resolver = fake_dns({"example.com": ["93.184.215.14"]}, [])
        d = g.check_host("example.com")
        self.assertEqual((d.allowed, d.code), (False, "outside_window"))
        self.assertIn("ended at 2001-01-01 00:00 UTC", d.reason)
        self.assertTrue(g.check_host("example.com", resolve=False).allowed)  # data filtering is not time-gated
        g = ScopeGuard.from_text(f"+ example.com\nnot_before = {FUTURE}\n")
        self.assertIn("starts at 2099-01-01", g.window_problem())
        g = ScopeGuard.from_text("+ example.com\nnot_before = 2026-01-01\nnot_after = 2026-01-31\n")
        self.assertIsNone(g.window_problem(now=time.mktime((2026, 1, 31, 23, 0, 0, 0, 0, 0)) - time.timezone))
        self.assertIsNotNone(g.window_problem(now=1785628800))  # 2026-08-02: after the bare-date end of day
        for bad in ("not_after = tomorrow", f"not_before = {FUTURE}\nnot_after = {PAST}"):
            with self.assertRaises(ScopeError, msg=bad):
                ScopeGuard.from_text("+ example.com\n" + bad + "\n")

    def test_prohibited(self):
        g = ScopeGuard.from_text("+ example.com\nprohibited = takeover, deep ,http_write\n")
        self.assertTrue(g.prohibited("takeover") and g.prohibited("http_write"))
        self.assertFalse(g.prohibited("subdomains"))
        self.assertEqual(g.prohibited_tags(), {"13_takeover", "11_deep"})
        with self.assertRaises(ScopeError):
            ScopeGuard.from_text("+ example.com\nprohibited = everything\n")
        self.assertEqual(g.describe()["hard_limits"]["prohibited"], ["deep", "http_write", "takeover"])

    def test_reason_codes(self):
        g = ScopeGuard.from_text("+ *.example.com\n- admin.example.com\n")
        g.resolver = fake_dns({"lan.example.com": ["10.0.0.5"], "ok.example.com": ["93.184.215.14"]}, [])
        cases = {"evil.org": "out_of_scope", "admin.example.com": "out_of_scope", "lan.example.com": "private_ip",
                 "gone.example.com": "dns_failure", "ok.example.com": "ok", "bad host!": "invalid_target"}
        for target, code in cases.items():
            self.assertEqual(g.check_host(target).code, code, target)
        self.assertEqual(g.check_url("ftp://ok.example.com/").code, "invalid_target")


# ============================================================================
# the agent: hard limits come before approvals, every refusal has a code
# ============================================================================

class AgentBase(LiveBase):
    def agent(self, scope_extra="", dns=None):
        sp = Path(self.td.name) / "agent-scope.txt"
        sp.write_text("+ *.example.com\n+ 127.0.0.1\nrate = 50\n" + scope_extra)
        g = ScopeGuard.from_file(sp)
        table = {f"{n}.example.com": ["127.0.0.1"] for n in ("app", "api", "blog")}
        table.update(dns or {})
        g.resolver = fake_dns(table, self.lookups)
        a = bugbro_agent.Agent(g, sp, Path(self.td.name) / "state")
        self.site.routes = {("app.example.com", "GET", "/"): (200, [("X-Debug", "on")], "<p>Hello admin@internal.example</p>"),
                            ("app.example.com", "POST", "/x"): (200, [], "posted")}
        return a

    def url(self, host="app", path="/"):
        return self.site.origin(f"{host}.example.com") + path

    def forge_approval(self, a, tool, action):
        appr = a.approvals.create(tool, action, "forged", [], status="approved", via="test")
        return appr["id"]


class ApprovalNeverWidensHardLimits(AgentBase):
    def post_action(self, url):
        return {"url": url, "method": "POST", "headers": [], "follow": False,
                "headers_sha256": bugbro_agent.hashlib.sha256(bugbro_agent.canonical({}).encode()).hexdigest(),
                "body_sha256": bugbro_agent.hashlib.sha256(b"a=1").hexdigest()}

    def test_prohibited_write_stays_blocked_with_a_valid_approval_and_a_yes_dialog(self):
        a = self.agent("active = ask\nprohibited = http_write\n")
        a.elicit = lambda message: self.fail("the human must not even be asked: approvals can't widen hard limits")
        aid = self.forge_approval(a, "http_request", self.post_action(self.url(path="/x")))
        r, refused = a.call("http_request", {"url": self.url(path="/x"), "method": "POST", "body": "a=1",
                                             "approval_id": aid})
        self.assertTrue(refused)
        self.assertEqual((r["status"], r["rule"], r["do_not_retry"]), ("blocked", "prohibited", True))
        self.assertEqual(self.site.hits, [])
        self.assertEqual(a.approvals.load(aid)["status"], "approved")  # the approval was never even consumed

    def test_window_beats_approval(self):
        a = self.agent(f"active = ask\nnot_after = {PAST}\n")
        aid = self.forge_approval(a, "http_request", self.post_action(self.url(path="/x")))
        for args in ({"url": self.url()}, {"url": self.url(path="/x"), "method": "POST", "body": "a=1", "approval_id": aid}):
            r, refused = a.call("http_request", args)
            self.assertEqual((refused, r["rule"], r["do_not_retry"]), (True, "outside_window", True), args)
        r, _ = a.call("probe_hosts", {"hosts": ["app.example.com"], "ports": [self.site.port]})
        self.assertEqual(r["rule"], "outside_window")
        self.assertEqual(self.site.hits, [])

    def test_prohibited_pipeline_step(self):
        a = self.agent("active = allow\nprohibited = takeover\n")
        r, refused = a.call("run_bugbro", {"domain": "example.com", "steps": ["takeover", "subdomains"]})
        self.assertEqual((refused, r["rule"]), (True, "prohibited"))
        self.assertIn("takeover", r["reason"])

    def test_ports(self):
        a = self.agent(f"ports = 443\n")
        r, refused = a.call("http_request", {"url": self.url()})
        self.assertEqual((refused, r["rule"]), (True, "port_not_allowed"))
        r, _ = a.call("probe_hosts", {"hosts": ["app.example.com"], "ports": [self.site.port]})
        self.assertEqual(r["rule"], "port_not_allowed")
        a2 = self.agent(f"ports = {self.site.port}\n")
        r, _ = a2.call("probe_hosts", {"hosts": ["app.example.com"], "ports": [22, self.site.port]})
        self.assertEqual(r["refused_ports"], [22])
        self.assertEqual(r["alive"], 1)


class ReasonCodes(AgentBase):
    def test_every_refusal_has_a_code(self):
        a = self.agent("budget = 2\n", dns={"lan.example.com": ["10.1.2.3"]})
        r, _ = a.call("http_request", {"url": "https://evil.org/"})
        self.assertEqual((r["rule"], r["do_not_retry"]), ("out_of_scope", True))
        r, _ = a.call("http_request", {"url": "http://lan.example.com/"})
        self.assertEqual(r["rule"], "private_ip")
        self.assertEqual(a.call("http_request", {"url": self.url()})[0]["status"], "ok")
        self.assertEqual(a.call("http_request", {"url": self.url()})[0]["status"], "ok")
        r, _ = a.call("http_request", {"url": self.url()})
        self.assertEqual(r["rule"], "budget")
        report = bugbro_agent.build_report(a.audit.entries(), a.audit.verify(), a.state)
        self.assertIn("## Blocked attempts by rule", report)
        for code in ("out_of_scope", "private_ip", "budget"):
            self.assertIn(f"| {code} | 1 |", report)

    def test_dns_rebinding(self):
        a = self.agent()
        self.assertEqual(a.call("http_request", {"url": self.url()})[0]["status"], "ok")
        a.guard.resolver = fake_dns({"app.example.com": ["10.0.0.9"]}, self.lookups)  # the name now points inside
        a.guard._dns_cache.clear()
        r, _ = a.call("http_request", {"url": self.url()})
        self.assertEqual(r["rule"], "dns_rebinding")

    def test_declined_dialog_and_busy_codes(self):
        a = self.agent("active = ask\n")
        a.elicit = lambda message: "declined"
        r, _ = a.call("http_request", {"url": self.url(path="/x"), "method": "POST", "body": "a=1"})
        self.assertEqual((r["status"], r["rule"], r["do_not_retry"]), ("denied", "declined", True))
        self.assertEqual(bugbro_agent.refusal("busy", "x", status="busy")["do_not_retry"], False)


# ============================================================================
# receipts, structured output, search_job_file
# ============================================================================

class Receipts(unittest.TestCase):
    def test_shrink_keeps_valid_json_and_the_top_items(self):
        big = {"status": "ok", "items": [{"i": i, "pad": "x" * 200} for i in range(500)],
               "other": list(range(2000)), "note": "keep me"}
        r = bugbro_agent.shrink(big, 6000)
        self.assertLessEqual(len(json.dumps(r, separators=(",", ":"))), 6000 + 400)
        self.assertTrue(r["truncated"])
        self.assertEqual(r["items"][0]["i"], 0)
        self.assertEqual(r["note"], "keep me")
        self.assertIn("items", r["omitted"])
        r = bugbro_agent.shrink({"status": "ok", "body": "y" * 50000}, 4000)
        self.assertLess(len(r["body"]), 4000)
        self.assertTrue(r["body"].endswith("...[cut]"))

    def test_receipt_fields(self):
        r = bugbro_agent.receipt("http_request", {"request_id": "x"})
        self.assertEqual((r["status"], r["truncated"]), ("ok", False))
        self.assertTrue(any("record_lead" in n for n in r["next_actions"]))
        r = bugbro_agent.receipt("http_request", bugbro_agent.refusal("prohibited", "no"))
        self.assertIn("Do not retry", r["next_actions"][0])

    def test_structured_output_follows_the_protocol(self):
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "s.txt"
            sp.write_text("+ example.com\n")
            a = bugbro_agent.Agent(ScopeGuard.from_file(sp), sp, Path(td) / "state")
            for proto, structured in (("2025-06-18", True), ("2025-03-26", False)):
                srv = bugbro_agent.MCPServer(a)
                srv.respond({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                             "params": {"protocolVersion": proto, "capabilities": {}}})
                tools = srv.respond({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
                self.assertEqual(all("outputSchema" in t for t in tools), structured, proto)
                res = srv.respond({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                   "params": {"name": "get_scope", "arguments": {}}})["result"]
                self.assertEqual("structuredContent" in res, structured, proto)
                self.assertEqual(json.loads(res["content"][0]["text"])["status"], "ok")
                err = srv.respond({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                                   "params": {"name": "check_targets", "arguments": {"targets": []}}})["result"]
                self.assertTrue(err["isError"])
                self.assertEqual(json.loads(err["content"][0]["text"])["status"], "error")


class SearchJobFile(AgentBase):
    def test_search(self):
        a = self.agent()
        jid = a._save_lookup("t", "example.com", {"urls.txt": [f"https://a.example.com/p{i}?id={i}" for i in range(300)]
                                                  + ["https://a.example.com/ADMIN/panel"]})
        r = a.t_search_job_file({"job_id": jid, "path": "urls.txt", "pattern": "admin"})
        self.assertEqual((r["match_count"], r["matches"][0]["line"]), (1, 301))
        r = a.t_search_job_file({"job_id": jid, "path": "urls.txt", "pattern": "admin", "ignore_case": False})
        self.assertEqual(r["match_count"], 0)
        r = a.t_search_job_file({"job_id": jid, "path": "urls.txt", "pattern": "id=", "limit": 5})
        self.assertEqual((r["match_count"], len(r["matches"]), r["truncated"]), (300, 5, True))
        for bad in ({"pattern": "x" * 201}, {"pattern": ""}, {"pattern": "a", "path": "../job.json"}):
            with self.assertRaises(bugbro_agent.ToolError):
                a.t_search_job_file(dict({"job_id": jid, "path": "urls.txt"}, **bad))


# ============================================================================
# evidence-backed leads and coverage
# ============================================================================

class Evidence(AgentBase):
    def test_response_is_stored_hashed_and_logged(self):
        a = self.agent()
        r, _ = a.call("http_request", {"url": self.url()})
        rid = r["request_id"]
        body = (a.jobs_dir / rid / "work" / "body").read_bytes()
        self.assertEqual(body, b"<p>Hello admin@internal.example</p>")
        self.assertEqual(r["body_sha256"], bugbro_agent.hashlib.sha256(body).hexdigest())
        logged = [e for e in a.audit.entries() if e.get("event") == "response_artifact"]
        self.assertEqual((logged[0]["request_id"], logged[0]["body_sha256"]), (rid, r["body_sha256"]))
        s = a.t_search_job_file({"job_id": rid, "path": "body", "pattern": "admin@"})
        self.assertEqual(s["match_count"], 1)

    def test_leads_are_checked_against_the_stored_response(self):
        a = self.agent()
        rid = a.call("http_request", {"url": self.url()})[0]["request_id"]
        ok_body, _ = a.call("record_lead", {"request_id": rid, "excerpt": "admin@internal.example",
                                            "title": "Internal email leaked", "severity": "low"})
        self.assertEqual((ok_body["verified"], ok_body["matched_in"]), (True, "body"))
        ok_hdr, _ = a.call("record_lead", {"request_id": rid, "excerpt": "X-Debug: on", "title": "Debug header on"})
        self.assertEqual((ok_hdr["verified"], ok_hdr["matched_in"]), (True, "headers"))
        bad, _ = a.call("record_lead", {"request_id": rid, "excerpt": "root:x:0:0", "title": "Made-up passwd file",
                                        "severity": "high"})
        self.assertFalse(bad["verified"])
        self.assertIn("UNVERIFIED", bad["note"])
        (a.jobs_dir / rid / "work" / "body").write_bytes(b"root:x:0:0 edited later")  # tampered evidence
        t, _ = a.call("record_lead", {"request_id": rid, "excerpt": "root:x:0:0", "title": "After tampering"})
        self.assertFalse(t["verified"])
        report = bugbro_agent.build_report(a.audit.entries(), a.audit.verify(), a.state)
        self.assertIn("## Leads", report)
        self.assertIn("Internal email leaked | verified in body", report)
        self.assertIn("Made-up passwd file | UNVERIFIED", report)
        cov = a.t_coverage({})
        self.assertEqual((cov["leads"]["verified"], cov["leads"]["unverified"]), (2, 2))
        with self.assertRaises(bugbro_agent.ToolError):
            a.t_record_lead({"request_id": a._save_lookup("t", "example.com", {"x.txt": ["a"]}), "excerpt": "a",
                             "title": "not a response"})

    def test_coverage_from_the_audit_log_only(self):
        a = self.agent("active = ask\n")
        a.elicit = lambda message: "declined"
        a.call("http_request", {"url": self.url()})
        a.call("http_request", {"url": self.url("api")})
        a.call("http_request", {"url": "https://evil.org/"})
        a.call("http_request", {"url": self.url(path="/x"), "method": "POST", "body": "a=1"})
        cov = a.t_coverage({})
        self.assertTrue(cov["audit_ok"])
        self.assertEqual(cov["hosts_contacted"], 2)
        self.assertEqual(cov["requests"], 2)
        self.assertEqual(cov["budget_left"], 5000 - 2)
        self.assertEqual(cov["blocks_by_rule"], {"out_of_scope": 1})
        self.assertEqual(len(cov["declined_approvals"]), 1)
        self.assertEqual(cov["tools_called"]["http_request"], 4 + 2)  # 4 calls + 2 "sent" records
        self.assertEqual(a.t_coverage({"session": "all"})["requests"], 2)


# ============================================================================
# bugbro.py honours the same hard limits with --scope-file
# ============================================================================

class PipelineHardLimits(LiveBase):
    def test_pinned_requests_respect_ports(self):
        self.ctx(scope_extra="ports = 443\n")
        f = self.bugbro.http_fetch(self.o("app") + "/", timeout=5)
        self.assertIn(f"port {self.site.port} is not allowed", f.error)
        self.assertEqual(self.site.hits, [])

    def test_traffic_lists_drop_other_ports(self):
        ctx = self.ctx(scope_extra="ports = 443\n")
        keep, drop = self.bugbro.scope_filter(ctx, ["https://app.example.com/a", "http://app.example.com:8080/b"],
                                              traffic=True)
        self.assertEqual(keep, ["https://app.example.com/a"])
        keep, _ = self.bugbro.scope_filter(ctx, ["http://app.example.com:8080/b"])  # data lists keep it
        self.assertEqual(len(keep), 1)

    def test_tools_get_the_port_list(self):
        ctx = self.ctx(scope_extra="ports = 80,443,8000-8100\n", apex=True, dns={"example.com": ["93.184.215.14"]})
        (ctx.workdir / "subdomains").mkdir()
        (ctx.workdir / "subdomains" / "subdomains_alive.txt").write_text("https://app.example.com\n")
        cmds = []
        fake = lambda cmd, **kw: cmds.append(cmd) or self.bugbro.RunResult(cmd[0], 0, "", "", 0, False)  # noqa: E731
        with mock.patch.object(self.bugbro, "have", lambda t: t in ("naabu", "rustscan", "nmap")), \
                mock.patch.object(self.bugbro, "run_capture", fake), quiet():
            r = self.bugbro.step_ports(ctx)
            self.bugbro.step_nmap(ctx)
        by = {c[0]: c for c in cmds}
        self.assertEqual(by["naabu"][by["naabu"].index("-p") + 1], "80,443,8000-8100")
        self.assertNotIn("-top-ports", by["naabu"])
        self.assertIn("rustscan:skipped (the scope file limits ports", r.detail)
        self.assertEqual(by["nmap"][1:3], ["-p", "80,443,8000-8100"])

    def test_prohibited_steps_and_classes(self):
        ctx = self.ctx(scope_extra="prohibited = deep,smart_active,crawl\n")
        ran = []
        with quiet():
            self.bugbro.run_stage(ctx, "11_deep", "Deep", lambda c: ran.append(1), False, 30)
        self.assertEqual(ran, [])
        self.assertEqual(ctx.results_by_tag["11_deep"].detail, "prohibited by the scope file")
        ctx.args.brain = "active"
        self.assertEqual(self.bugbro.brain_tier(ctx), "light")
        self.assertTrue(ctx.prohibited("crawl"))

    def test_window_closed_refuses_to_start(self):
        ctx = self.ctx(scope_extra=f"not_after = {PAST}\n")
        sp = Path(self.td.name) / "scope.txt"
        args = self.bugbro.build_parser().parse_args(["example.com", "--scope-file", str(sp), "--yes",
                                                      "--workdir", str(ctx.workdir)])
        with quiet(), contextlib.redirect_stderr(io.StringIO()) as e:
            self.assertEqual(self.bugbro.run_for_domain("example.com", args), 2)
        self.assertIn("outside the engagement window", e.getvalue())


# ============================================================================
# OAST correlation
# ============================================================================

class Oast(LiveBase):
    def test_correlation(self):
        tokens = [{"token": "aaaaaaaaaaaa", "url": "u1", "param": "url"},
                  {"token": "bbbbbbbbbbbb", "url": "u2", "param": "src"},
                  {"token": "cccccccccccc", "url": "u3", "param": "next"}]
        inter = [{"protocol": "dns", "full-id": "aaaaaaaaaaaa.c59e3crp82ke7bcnedq0", "remote-address": "1.2.3.4"},
                 {"protocol": "http", "full-id": "aaaaaaaaaaaa.c59e3crp82ke7bcnedq0", "remote-address": "5.6.7.8"},
                 {"protocol": "dns", "full-id": "bbbbbbbbbbbb.c59e3crp82ke7bcnedq0"},
                 {"protocol": "http", "full-id": "zzzzzzzzzzzz.c59e3crp82ke7bcnedq0"}]
        res = self.bugbro.correlate_oast(tokens, inter)
        self.assertEqual([(r["token"], r["status"]) for r in res],
                         [("aaaaaaaaaaaa", "CONFIRMED"), ("bbbbbbbbbbbb", "LIKELY")])
        self.assertEqual(res[0]["protocols"], ["dns", "http"])

    def test_collect_oast_later_sends_nothing(self):
        ctx = self.ctx()
        (ctx.workdir / "oast").mkdir()
        (ctx.workdir / "oast" / "tokens.jsonl").write_text(json.dumps({"token": "abcdefabcdef", "url": "u", "param": "url"}) + "\n")
        inter = Path(self.td.name) / "interactions.json"
        inter.write_text(json.dumps({"protocol": "http", "full-id": "abcdefabcdef.xyz"}) + "\n")
        sp = Path(self.td.name) / "scope.txt"
        with quiet():
            rc = self.bugbro.main(["example.com", "--scope-file", str(sp), "--yes", "--workdir", str(ctx.workdir),
                                   "--collect-oast", str(inter)])
        self.assertEqual(rc, 0)
        res = [json.loads(x) for x in (ctx.workdir / "oast" / "results.jsonl").read_text().splitlines()]
        self.assertEqual(res[0]["status"], "CONFIRMED")
        self.assertEqual(self.site.hits, [])

    def test_ssrf_probes_with_interactsh_client(self):
        ctx = self.ctx("--oast", "--oast-server", "https://oast.mycompany.test", "--oast-wait", "1")
        work = ctx.workdir
        out = work / "oast" / "interactions.jsonl"
        bindir = Path(self.td.name) / "bin"
        bindir.mkdir()
        fake = bindir / "interactsh-client"
        fake.write_text("#!/usr/bin/env python3\nimport sys, time\n"
                        "assert '-json' in sys.argv and '-o' in sys.argv and '-s' in sys.argv\n"
                        "print('[INF] Listing 1 payload for OOB Testing')\n"
                        "print('[INF] c59e3crp82ke7bcnedq0cfjqdpeyyyyyy.oast.mycompany.test', flush=True)\n"
                        "time.sleep(60)\n")
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)

        class Routes(dict):  # the target "calls back": /fetch over HTTP, /img only looks the name up
            def get(self, key, default=None):
                host, method, path = key
                if "oast.mycompany.test" in path:
                    tok = path.split("http%3A//", 1)[-1].split("http://", 1)[-1].split(".", 1)[0]
                    proto = "http" if path.startswith("/fetch") else "dns"
                    with open(out, "a") as fh:
                        fh.write(json.dumps({"protocol": proto, "full-id": f"{tok}.c59e3crp82ke7bcnedq0cfjqdpeyyyyyy",
                                             "remote-address": "127.0.0.1"}) + "\n")
                    return 200, [], "ok"
                return default
        self.site.routes = Routes()
        base = self.o("app")
        (work / "fuzz.txt").write_text(f"{base}/fetch?url=FUZZ\n{base}/img?src=FUZZ\n{base}/p?color=FUZZ\n")
        env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ.get("PATH", ""))
        with mock.patch.dict(os.environ, env), mock.patch.object(self.bugbro, "have",
                                                                 lambda t: t == "interactsh-client"), quiet():
            r = self.bugbro.step_tierA(ctx)
        self.assertIn("1 CONFIRMED (HTTP callback), 1 LIKELY (DNS only)", r.detail)
        self.assertIn("your server https://oast.mycompany.test", r.detail)
        tokens = [json.loads(x) for x in (work / "oast" / "tokens.jsonl").read_text().splitlines()]
        self.assertEqual(len({t["token"] for t in tokens}), 2)  # one unique token per request
        res = [json.loads(x) for x in (work / "oast" / "results.jsonl").read_text().splitlines()]
        self.assertEqual({(x["param"], x["status"]) for x in res}, {("url", "CONFIRMED"), ("src", "LIKELY")})

    def test_public_server_warning(self):
        ctx = self.ctx("--oast")
        s = self.bugbro.OastSession(ctx)
        buf = io.StringIO()
        with mock.patch.object(self.bugbro, "have", lambda t: True), \
                mock.patch.object(self.bugbro.subprocess, "Popen", side_effect=OSError("no")), \
                contextlib.redirect_stdout(buf):
            self.assertIsNone(s.start(wait=0.1))
        self.assertIn("PUBLIC interactsh server", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
