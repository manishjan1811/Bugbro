"""Regression tests for the fixes from the independent review of 53c2b0c..53719eb.
One class per finding (H1 = HIGH, the rest MEDIUM/LOW). Local only: 127.0.0.1 and fakes.

Run from the repo root:
    python3 -m unittest discover -s tests -v
"""
import base64
import contextlib
import io
import json
import shutil
import socket
import subprocess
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
import bugbro_brain as brain  # noqa: E402
from test_brain import LiveBase  # noqa: E402


def quiet():
    return contextlib.redirect_stdout(io.StringIO())


# A tiny fake nuclei-templates set: (id, tags)
FAKE_TEMPLATES = [
    ("tomcat-default-login", "tomcat,default-login,vuln"),
    ("tomcat-manager-panel", "tomcat,panel,login"),
    ("tomcat-config-exposure", "tomcat,exposure,config"),
    ("generic-env-exposure", "exposure,config"),
    ("wordpress-panel", "wordpress,panel"),
    ("generic-takeover", "takeover,dns"),
    ("tomcat-rce", "tomcat,rce,oast,vuln"),
    ("generic-panel", "panel,login"),
    ("misconfig-lfi", "misconfig,lfi"),
    ("tomcat-brute", "tomcat,bruteforce,exposure"),
]


def simulate_nuclei(template_tags: str, args: list) -> bool:
    """nuclei's selection for the flags Bugbro uses: -tags (any), -etags (none), -tc (expression)."""
    tags = set(template_tags.split(","))
    want = set(args[args.index("-tags") + 1].split(","))
    deny = set(args[args.index("-etags") + 1].split(","))
    if not tags & want or tags & deny:
        return False
    if "-tc" in args:
        expr = args[args.index("-tc") + 1]
        py = expr.replace("||", " or ").replace("&&", " and ").replace("!contains", " not contains")
        return bool(eval(py, {"__builtins__": {}}, {"contains": lambda _t, x: x in tags, "tags": tags}))
    return True


class H1NucleiTechTagsNeverAddUnsafeTemplates(unittest.TestCase):
    def selected(self, tech):
        args = bugbro.nuclei_filter_args(tech)
        return {tid for tid, tags in FAKE_TEMPLATES if simulate_nuclei(tags, args)}

    def test_tomcat_never_selects_default_login_or_exploits(self):
        base = self.selected(())
        tom = self.selected(("tomcat",))
        self.assertEqual(base, {"tomcat-config-exposure", "generic-env-exposure", "generic-takeover"})
        self.assertEqual(tom - base, {"tomcat-manager-panel"})  # the only addition: tomcat's own panel
        for bad in ("tomcat-default-login", "tomcat-rce", "tomcat-brute", "misconfig-lfi", "generic-panel",
                    "wordpress-panel"):
            self.assertNotIn(bad, tom)

    def test_deny_list_and_types_always_apply(self):
        for tech in ((), ("tomcat",), ("wordpress", "nginx")):
            a = bugbro.nuclei_filter_args(tech)
            deny = a[a.index("-etags") + 1].split(",")
            for t in ("default-login", "bruteforce", "brute-force", "rce", "sqli", "xss", "lfi", "ssrf", "oast",
                      "intrusive", "dos", "fuzz", "dast", "code", "headless"):
                self.assertIn(t, deny)
            self.assertEqual(a[a.index("-ept") + 1], "headless,code,javascript")

    def test_hostile_tag_text_cannot_reach_the_condition(self):
        a = bugbro.nuclei_filter_args(("tomcat", "x') || true || ('", "Bad Tag"))
        self.assertNotIn("true", a[a.index("-tc") + 1])
        self.assertEqual(a[a.index("-tc") + 1], "(!contains(tags,'panel')) || contains(tags,'tomcat')")

    def test_no_vendor_words_and_tech_is_opt_in(self):
        known = {"apache": 900, "tomcat": 90, "google": 300, "nginx": 40}
        self.assertEqual(bugbro.tech_to_tags(["Apache Tomcat", "Apache", "Google Analytics", "Nginx"], {}, known),
                         ["nginx", "tomcat"])
        args = bugbro.build_parser().parse_args(["example.com", "--yes"])
        self.assertFalse(args.nuclei_tech)

    @unittest.skipUnless(shutil.which("nuclei"), "nuclei not installed: the simulation above still runs")
    def test_real_nuclei_template_listing(self):
        """Ask the real nuclei which templates it would load (-tl lists, sends nothing)."""
        with tempfile.TemporaryDirectory() as td:
            for tid, tags in FAKE_TEMPLATES:
                (Path(td) / f"{tid}.yaml").write_text(
                    f"id: {tid}\ninfo:\n  name: {tid}\n  author: test\n  severity: info\n  tags: {tags}\n"
                    "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n"
                    "    matchers:\n      - type: status\n        status:\n          - 200\n")
            for tech in ((), ("tomcat",)):
                r = subprocess.run(["nuclei", "-duc", "-t", td, "-tl"] + bugbro.nuclei_filter_args(tech),
                                   capture_output=True, text=True, timeout=120, cwd=td, stdin=subprocess.DEVNULL)
                listed = {Path(ln.strip()).stem for ln in (r.stdout + r.stderr).splitlines() if ln.strip().endswith(".yaml")}
                self.assertEqual(listed, self.selected(tech), tech)
                self.assertNotIn("tomcat-default-login", listed)


class H2ScanBodyIsLinear(unittest.TestCase):
    def test_hostile_bodies_are_fast(self):
        for body in ("\n" * 300_000, "Error" + "\n" * 300_000, "Uncaught " + "a" * 300_000,
                     "x\n" + " " * 100_000 + "at", "Stack trace:" + " " * 300_000):
            t0 = time.time()
            brain.scan_body(body, "https://a.example.com/x")
            self.assertLess(time.time() - t0, 1.0, body[:20])

    def test_real_traces_still_match(self):
        node = "Error: boom\n    at Object.<anonymous> (/srv/app/index.js:10:15)\n"
        self.assertEqual(brain.scan_body(node)[0], [("stack_trace", "Node.js stack trace or debug page")])
        java = "java.lang.IllegalStateException: x\n\tat com.acme.Svc.run(Svc.java:9)\n"
        self.assertEqual(brain.scan_body(java)[0][0][1], "Java stack trace or debug page")


def _hostile_token(exp: str) -> str:
    enc = lambda o: base64.urlsafe_b64encode(o.encode()).decode().rstrip("=")  # noqa: E731
    return enc('{"alg":"HS256","typ":"JWT"}') + "." + enc('{"exp":' + exp + ',"sub":"x"}') + ".c2lnbmF0dXJlc2ln"


class H3InterruptedBrainKeepsFindings(unittest.TestCase):
    def test_kill_mid_run_then_resume(self):
        def fetch(kill_on):
            def f(method, url, headers, data):
                if kill_on in url:
                    raise KeyboardInterrupt("SIGTERM")
                if "a.example.com/.git/HEAD" in url:
                    return brain.Response(200, {}, b"ref: refs/heads/main\n")
                return brain.Response(404, {}, b"nope " + url.encode())
            return f
        ok = lambda h: h.endswith("example.com")  # noqa: E731
        sigs = [brain.Signal("web", f"https://{h}.example.com", "03", host=f"{h}.example.com",
                             origin=f"https://{h}.example.com") for h in ("a", "b")]
        saved = {}
        e1 = brain.Brain(brain.RULES, max_tier="light", fetch=fetch("b.example.com/.git"), scope_ok=ok)
        e1.on_decision = lambda d: saved.update(state=json.loads(json.dumps(e1.export_state())))
        with self.assertRaises(KeyboardInterrupt):
            e1.run(sigs)
        e2 = brain.Brain(brain.RULES, max_tier="light", fetch=fetch("never"), scope_ok=ok)
        e2.load_state(saved["state"], prior=[])  # decisions.jsonl was never written
        e2.run(sigs)
        high = [d for d in e2.decisions if d.severity == "high"]
        self.assertEqual([d.target for d in high], ["https://a.example.com"])
        ids = [d.id for d in e2.decisions]
        self.assertEqual(len(ids), len(set(ids)))  # H10: ids never repeat after a resume

    def test_target_limits_survive_resume(self):
        rule = brain.Rule("one", "one", ("x",), "notes", "t", lambda *a: brain.Outcome(results=["r"]), max_targets=1)
        e1 = brain.Brain([rule])
        e1.run([brain.Signal("x", "a", "s")])
        e2 = brain.Brain([rule])
        e2.load_state(json.loads(json.dumps(e1.export_state())))
        e2.run([brain.Signal("x", "b", "s")])
        self.assertEqual([d.action for d in e2.decisions], ["ran", "skipped_limit"])

    def test_step_resume_after_a_kill(self):
        with tempfile.TemporaryDirectory() as td:
            w = Path(td)
            (w / "subdomains").mkdir()
            (w / "subdomains" / "subdomains_alive.txt").write_text("https://a.example.com\n")
            args = bugbro.build_parser().parse_args(["example.com", "--yes", "--brain", "light", "--workdir", td])
            ctx = bugbro.Ctx(args, "example.com", w)
            ctx.traffic_ok = lambda h: True

            def fetch_kill(url, method="GET", **kw):
                if url.endswith("/.git/config"):
                    raise KeyboardInterrupt("killed")
                body = b"ref: refs/heads/main\n" if url.endswith("/.git/HEAD") else b"nope"
                return bugbro.Fetch(200 if url.endswith("/.git/HEAD") else 404, {}, body)
            with mock.patch.object(bugbro, "http_fetch", fetch_kill), quiet(), self.assertRaises(KeyboardInterrupt):
                bugbro.step_brain(ctx)
            self.assertFalse((w / "brain" / "decisions.jsonl").exists())
            args2 = bugbro.build_parser().parse_args(["example.com", "--yes", "--brain", "light", "--resume",
                                                      "--workdir", td])
            ctx2 = bugbro.Ctx(args2, "example.com", w)
            ctx2.traffic_ok = lambda h: True
            ok_fetch = lambda url, method="GET", **kw: bugbro.Fetch(404, {}, b"nope")  # noqa: E731
            with mock.patch.object(bugbro, "http_fetch", ok_fetch), quiet():
                bugbro.step_brain(ctx2)
            rows = [json.loads(x) for x in (w / "brain" / "decisions.jsonl").read_text().splitlines()]
            self.assertEqual(len([r for r in rows if r["rule"] == "git_exposure"]), 1)


class H4HostileJwt(unittest.TestCase):
    def test_overflowing_numbers(self):
        for exp in ("1e999", "-1e999", "NaN", "true", "99999999999999999999"):
            out = brain.analyze_jwt(_hostile_token(exp))
            self.assertTrue(out.results, exp)
            self.assertTrue(any("exp" in r for r in out.results), (exp, out.results))

    def test_tierA_keeps_going(self):
        with tempfile.TemporaryDirectory() as td:
            w = Path(td)
            (w / "regex").mkdir()
            (w / "regex" / "secrets_hits.json").write_text(json.dumps({"jwt_like": [_hostile_token("1e999")]}))
            (w / "parameter_files").mkdir()
            (w / "parameter_files" / "all_parameters.txt").write_text("")
            ctx = bugbro.Ctx(bugbro.build_parser().parse_args(["example.com", "--yes", "--workdir", td]), "example.com", w)
            with quiet():
                bugbro.run_stage(ctx, "10_tierA", "Tier A", bugbro.step_tierA, False, 60)
            self.assertEqual(ctx.results_by_tag["10_tierA"].status, "OK")
            self.assertTrue((w / "nosqli_signals.txt").exists() and (w / "cache_anomalies.txt").exists())


class H5RetryAfterParsing(unittest.TestCase):
    def test_values(self):
        d = bugbro.DEFAULT_COOLDOWN
        for v, want in (("²", d), ("9" * 5000, d), ("120", 120), ("999999", 86400), ("-5", d), (" 7 ", 7),
                        ("Wed, 21 Oct 2099 07:28:00 GMT", 86400), ("Mon, 99 Foo", d), (None, d)):
            self.assertEqual(bugbro._retry_after_seconds(v), want, v)


class H5H6H7Network(LiveBase):
    def test_superscript_retry_after_does_not_crash(self):
        self.ctx()
        self.site.routes = {("app.example.com", "GET", "/a"): (429, [("Retry-After", "²")], "x")}
        f = self.bugbro.http_fetch(self.o("app") + "/a", timeout=5)
        self.assertEqual(f.status, 429)

    def test_one_429_does_not_silently_drop_the_rest(self):
        self.ctx()
        n = {"c": 0}

        def first_429(headers):
            n["c"] += 1
            return (429, [("Retry-After", "1")], "slow") if n["c"] == 1 else (200, [], "ok")
        self.site.routes = {("app.example.com", "GET", f"/p{i}"): first_429 for i in range(6)}
        res = [self.bugbro.http_fetch(self.o("app") + f"/p{i}", timeout=5) for i in range(6)]
        self.assertEqual(len(self.site.hits), 6)  # all sent, the later ones after waiting ~1 s
        self.assertEqual([r.status for r in res], [429] + [200] * 5)

    def test_dropped_requests_make_the_step_partial_not_done(self):
        ctx = self.ctx()
        with self.bugbro._HEALTH_LOCK:
            self.bugbro._HOST_HEALTH["app.example.com"] = {"errors": 0, "pushback": 2, "paused": "HTTP 429 (again)"}

        def step(c):
            for i in range(3):
                self.bugbro.http_fetch(self.o("app") + f"/q{i}", timeout=5)
            return self.bugbro.StepResult("probe", "OK", 0.0)
        with quiet():
            self.bugbro.run_stage(ctx, "10_tierA", "Probe", step, False, 30)
        r = ctx.results_by_tag["10_tierA"]
        self.assertEqual((r.status, r.retry_now), ("PARTIAL", False))
        self.assertIn("3 request(s) not sent", r.detail)
        self.assertFalse((ctx.ckpt_dir / "10_tierA.done").exists())
        self.assertEqual(self.site.hits, [])

    def test_connection_refused_counts_as_a_network_error(self):
        self.ctx("--max-host-errors", "3")
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        for i in range(4):
            f = self.bugbro.http_fetch(f"http://app.example.com:{port}/x{i}", timeout=2)
        self.assertIn("network errors in a row", self.bugbro.host_paused("app.example.com"))
        self.assertIn("host paused", f.error)

    def test_new_run_forgets_old_pauses(self):
        ctx = self.ctx()
        (ctx.workdir / "host_health.json").write_text(json.dumps({"example.com": {"paused": "old"}}))
        sp = Path(self.td.name) / "scope.txt"
        args = self.bugbro.build_parser().parse_args(["example.com", "--scope-file", str(sp), "--yes", "--resume",
                                                      "--workdir", str(ctx.workdir), "--only", "14_summary"])
        with quiet(), mock.patch.object(self.bugbro, "tool_inventory", lambda *a, **k: {}):
            self.bugbro.run_for_domain("example.com", args)
        self.assertIsNone(self.bugbro.host_paused("example.com"))
        self.assertEqual(json.loads((ctx.workdir / "report.json").read_text())["paused_hosts"], {})


class H8FeroxbusterJson(LiveBase):
    def test_json_output_is_parsed_and_old_output_still_works(self):
        ctx = self.ctx(apex=True, dns={"example.com": ["93.184.215.14"]})
        wl = Path(self.td.name) / "w.txt"
        wl.write_text("admin\n")
        ctx.args.wordlist = str(wl)
        cmds = []
        outs = ['{"type":"response","url":"https://example.com/a","status":200,"content_length":10}\n',
                "https://example.com/old-style\n"]

        def fake(cmd, **kw):
            cmds.append(cmd)
            return self.bugbro.RunResult(cmd[0], 0, outs[len(cmds) - 1], "", 0, False)
        with mock.patch.object(self.bugbro, "have", lambda t: t == "feroxbuster"), \
                mock.patch.object(self.bugbro, "run_capture", fake), \
                mock.patch.object(self.bugbro, "http_fetch", lambda *a, **k: self.bugbro.Fetch(404, {}, b"")), quiet():
            self.bugbro.step_dirs(ctx)
            self.assertEqual((ctx.workdir / "directories.txt").read_text().split(), ["https://example.com/a"])
            self.bugbro.step_dirs(ctx)
            self.assertEqual((ctx.workdir / "directories.txt").read_text().split(), ["https://example.com/old-style"])
        self.assertIn("--json", cmds[0])


class H9NucleiResumeKeepsFindings(unittest.TestCase):
    def test_changed_grouping_never_wipes_findings(self):
        with tempfile.TemporaryDirectory() as td:
            w = Path(td)
            (w / "subdomains").mkdir()
            (w / "subdomains" / "subdomains_alive.txt").write_text("https://a.example.com\nhttps://b.example.com\n")
            (w / "nuclei_chunks_state.json").write_text(json.dumps({"hosts_sig": "old", "done": [0, 1]}))
            n = {"c": 0}

            def fake(cmd, **kw):
                n["c"] += 1
                return bugbro.RunResult(cmd[0], 0, f"[finding-{n['c']}] [http] [info] https://a.example.com/x\n",
                                        "", 1.0, False)

            def run(*extra):
                args = bugbro.build_parser().parse_args(["example.com", "--yes", "--workdir", td, *extra])
                ctx = bugbro.Ctx(args, "example.com", w)
                with mock.patch.object(bugbro, "have", lambda t: t == "nuclei"), \
                        mock.patch.object(bugbro, "run_capture_tracked", fake), quiet():
                    return bugbro.step_nuclei_takeover(ctx)
            run()
            first = (w / "nuclei_findings.txt").read_text()
            r = run("--resume")  # nothing to redo: same hosts, same chunks
            self.assertEqual(n["c"], 1)
            self.assertEqual((w / "nuclei_findings.txt").read_text(), first)
            state = json.loads((w / "nuclei_chunks_state.json").read_text())
            state["done"] = []  # e.g. new templates changed the chunks: they must re-run...
            (w / "nuclei_chunks_state.json").write_text(json.dumps(state))
            run("--resume")
            text = (w / "nuclei_findings.txt").read_text()
            self.assertIn("finding-1", text)  # ...without wiping what was found before
            self.assertIn("finding-2", text)
            self.assertIn("nuclei:", r.detail)


class H10ScopeFingerprintIncludesDeny(unittest.TestCase):
    def test_deny_changes_the_fingerprint_with_a_scope_file(self):
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "s.txt"
            sp.write_text("+ *.example.com\n")
            mk = lambda *x: bugbro.Ctx(bugbro.build_parser().parse_args(  # noqa: E731
                ["example.com", "--yes", "--scope-file", str(sp), *x]), "example.com", Path(td) / "w")
            self.assertNotEqual(bugbro._scope_fingerprint(mk()), bugbro._scope_fingerprint(mk("--deny", "a.example.com")))
            bugbro.set_pin_guard(None)


if __name__ == "__main__":
    unittest.main()
