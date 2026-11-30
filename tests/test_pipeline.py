"""Tests for the pipeline plumbing in bugbro.py: fingerprinted resume checkpoints,
the directory-wordlist search, the rate gate for Bugbro's own requests (and the
rate flags handed to dalfox / sqlmap / feroxbuster), and --doctor.

No test sends traffic anywhere except 127.0.0.1. Run from the repo root:
    python3 -m unittest discover -s tests -v
"""
import contextlib
import io
import json
import os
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
from test_brain import LiveBase  # noqa: E402


def quiet():
    return contextlib.redirect_stdout(io.StringIO())


class Resume(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.work = Path(self.td.name) / "work"
        self.work.mkdir()
        self.calls = []
        self.tools = set()
        self._orig = (bugbro.tool_present,)
        bugbro.tool_present = lambda name: name in self.tools

    def tearDown(self):
        bugbro.tool_present, = self._orig
        bugbro.set_pin_guard(None)
        self.td.cleanup()

    def ctx(self, *extra):
        args = bugbro.build_parser().parse_args(["example.com", "--yes", "--workdir", str(self.work), *extra])
        return bugbro.Ctx(args, "example.com", self.work)

    def step(self, status_for_mode=None):
        def fn(ctx):
            self.calls.append(ctx.mode)
            st = (status_for_mode or {}).get(ctx.mode, "OK")
            return bugbro.StepResult("fake", st, 0.0, detail=f"{ctx.mode}: {st}")
        return fn

    def run_tag(self, ctx, tag, fn, resume):
        with quiet():
            bugbro.run_stage(ctx, tag, "Fake step", fn, resume, 60)

    def test_quick_then_deep_runs_the_deep_only_steps(self):
        fn = self.step({"quick": "SKIP"})       # like 11_deep: "SKIP quick mode"
        self.run_tag(self.ctx("--mode", "quick"), "11_deep", fn, False)
        self.assertFalse((self.work / ".recon_state" / "11_deep.done").exists())  # SKIP is not done
        self.run_tag(self.ctx("--mode", "deep", "--resume"), "11_deep", fn, "check")
        self.assertEqual(self.calls, ["quick", "deep"])
        saved = json.loads((self.work / ".recon_state" / "11_deep.done").read_text())
        self.assertEqual((saved["mode"], saved["status"]), ("deep", "OK"))

    def test_mode_change_reruns_mode_dependent_steps_only(self):
        fn = self.step()
        q = self.ctx("--mode", "quick")
        self.run_tag(q, "08_enrich", fn, False)
        self.run_tag(q, "07_params", fn, False)
        d = self.ctx("--mode", "deep")
        self.assertEqual(bugbro.is_done(d, "08_enrich"), (False, "mode was quick, now deep"))
        self.assertEqual(bugbro.is_done(d, "07_params"), (True, "unchanged since it finished"))

    def test_newly_installed_tool_reruns_the_step(self):
        fn = self.step()
        self.run_tag(self.ctx(), "05_ports", fn, False)
        self.tools.add("naabu")
        done, why = bugbro.is_done(self.ctx(), "05_ports")
        self.assertFalse(done)
        self.assertEqual(why, "newly installed: naabu")
        self.run_tag(self.ctx("--resume"), "05_ports", fn, "check")
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(bugbro.is_done(self.ctx(), "05_ports")[0], True)

    def test_changed_inputs_and_options(self):
        fn = self.step()
        (self.work / "subdomains").mkdir()
        (self.work / "subdomains" / "cleaned_subdomains.txt").write_text("a.example.com\n")
        self.run_tag(self.ctx(), "03_liveness", fn, False)
        self.assertTrue(bugbro.is_done(self.ctx(), "03_liveness")[0])
        (self.work / "subdomains" / "cleaned_subdomains.txt").write_text("a.example.com\nb.example.com\n")
        self.assertEqual(bugbro.is_done(self.ctx(), "03_liveness"), (False, "its input files changed"))
        self.run_tag(self.ctx(), "10_tierA", fn, False)
        done, why = bugbro.is_done(self.ctx("--oast-root", "x.oast.example"), "10_tierA")
        self.assertEqual((done, why), (False, "options changed: oast_root"))
        done, why = bugbro.is_done(self.ctx("--deny", "admin.example.com"), "10_tierA")
        self.assertIn("the scope changed", why)

    def test_failed_rerun_is_not_left_done(self):
        self.run_tag(self.ctx(), "07_params", self.step(), False)
        self.assertTrue((self.work / ".recon_state" / "07_params.done").exists())
        self.run_tag(self.ctx(), "07_params", self.step({"deep": "FAIL"}), False)
        self.assertFalse((self.work / ".recon_state" / "07_params.done").exists())
        self.assertFalse((self.work / ".recon_state" / "07_params.inprogress").exists())

    def test_old_checkpoints_and_trust_mode(self):
        st = self.work / ".recon_state"
        st.mkdir()
        (st / "02_subdomains.done").touch()  # an old, empty checkpoint
        self.assertEqual(bugbro.is_done(self.ctx(), "02_subdomains")[0], False)
        self.assertEqual(bugbro.is_done(self.ctx(), "02_subdomains", trust=True),
                         (True, "trusted (--resume=trust)"))
        self.run_tag(self.ctx("--resume"), "02_subdomains", self.step(), "trust")
        self.assertEqual(self.calls, [])

    def test_summary_always_reruns(self):
        fn = self.step()
        self.run_tag(self.ctx(), "14_summary", fn, False)
        self.run_tag(self.ctx(), "14_summary", fn, "check")
        self.assertEqual(len(self.calls), 2)
        self.assertFalse((self.work / ".recon_state" / "14_summary.done").exists())

    def test_argv_spellings(self):
        p = bugbro.build_parser()
        a = p.parse_args(bugbro.normalize_argv(["--resume=trust", "example.com"]))
        self.assertTrue(a.resume and a.resume_trust)
        self.assertEqual(a.target, "example.com")
        a = p.parse_args(bugbro.normalize_argv(["--resume", "example.com"]))  # flag before target still works
        self.assertTrue(a.resume)
        self.assertFalse(a.resume_trust)
        self.assertEqual(a.target, "example.com")

    def test_interrupted_steps_are_reported_and_retried(self):
        st = self.work / ".recon_state"
        st.mkdir()
        (st / "02_subdomains.inprogress").write_text("{}")
        fake_steps = [("02_subdomains", "Fake subdomains", self.step()), ("14_summary", "Summary", self.step())]
        out = io.StringIO()
        with mock.patch.object(bugbro, "STEPS", fake_steps), mock.patch.object(bugbro, "EVENTS", True), \
                mock.patch.object(bugbro, "tool_inventory", lambda *a, **k: {}), contextlib.redirect_stdout(out):
            args = bugbro.build_parser().parse_args(["example.com", "--yes", "--resume", "--workdir", str(self.work)])
            bugbro.run_for_domain("example.com", args)
        events = [json.loads(ln[5:]) for ln in out.getvalue().splitlines() if ln.startswith("@@BB ")]
        start = next(e for e in events if e["k"] == "run_start")
        self.assertEqual((start["resume"], start["interrupted"]), ("check", ["02_subdomains"]))
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(list(st.glob("*.inprogress")), [])
        report = json.loads((self.work / "report.json").read_text())
        self.assertIn("tools", report)
        self.assertIn("paused_hosts", report)


class Wordlist(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        os.environ.pop("BUGBRO_WORDLIST", None)
        self.roots = mock.patch.object(bugbro, "SECLISTS_ROOTS", (str(self.root / "seclists"), str(self.root / "flat")))
        self.kali = mock.patch.object(bugbro, "KALI_DIRBUSTER", str(self.root / "kali.txt"))
        self.roots.start()
        self.kali.start()

    def tearDown(self):
        self.roots.stop()
        self.kali.stop()
        self.env.stop()
        self.td.cleanup()

    def put(self, rel):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("admin\n")
        return str(p)

    def test_search_order(self):
        self.assertIsNone(bugbro.find_wordlist()[0])
        self.assertIn("Install SecLists", bugbro.find_wordlist()[1])
        kali = self.put("kali.txt")
        self.assertEqual(bugbro.find_wordlist()[0], kali)
        common = self.put("flat/common.txt")  # flat ~/tools/wordlists layout
        self.assertEqual(bugbro.find_wordlist(), (common, f"wordlist: SecLists common.txt at {common}"))
        raft = self.put("seclists/Discovery/Web-Content/raft-medium-directories.txt")
        self.assertEqual(bugbro.find_wordlist()[0], raft)  # raft-medium beats common
        env = self.put("mine/env.txt")
        os.environ["BUGBRO_WORDLIST"] = env
        self.assertEqual(bugbro.find_wordlist()[0], env)
        own = self.put("mine/own.txt")
        self.assertEqual(bugbro.find_wordlist(own), (own, f"wordlist from --wordlist: {own}"))

    def test_a_wrong_explicit_path_is_reported_not_ignored(self):
        self.put("kali.txt")
        path, why = bugbro.find_wordlist(str(self.root / "nope.txt"))
        self.assertIsNone(path)
        self.assertIn("--wordlist points to", why)
        self.assertIn("does not exist", why)

    def test_step_says_which_wordlist_or_why_not(self):
        args = bugbro.build_parser().parse_args(["example.com", "--yes"])
        ctx = bugbro.Ctx(args, "example.com", self.root / "work")
        with mock.patch.object(bugbro, "have", lambda t: t == "feroxbuster"), quiet():
            r = bugbro.step_dirs(ctx)
        self.assertEqual(r.status, "SKIP")
        self.assertIn("no directory wordlist found", r.detail)


class RateGate(unittest.TestCase):
    def setUp(self):
        bugbro.reset_host_state()

    def tearDown(self):
        bugbro._GATE.configure(None, None, 5)
        bugbro.reset_host_state()

    def timed(self, hosts):
        t0 = time.monotonic()
        for h in hosts:
            self.assertIsNone(bugbro._GATE.take(h))
        return time.monotonic() - t0

    def test_per_host_and_global_rates(self):
        bugbro._GATE.configure(None, 50, 5)
        self.assertGreaterEqual(self.timed(["a"] * 6), 0.09)          # 5 gaps of 20 ms on one host
        bugbro.reset_host_state()
        self.assertLess(self.timed(["h1", "h2", "h3", "h4"]), 0.05)   # different hosts do not wait for each other
        bugbro.reset_host_state()
        bugbro._GATE.configure(50, None, 5)
        self.assertGreaterEqual(self.timed(["h1", "h2", "h3", "h4"]), 0.055)  # the global rate spans hosts

    def test_slow_hosts_get_half_the_rate(self):
        bugbro._GATE.configure(None, 50, 5)
        bugbro._GATE.slow_hosts = {"slow"}
        self.assertEqual(bugbro._GATE.per_host("slow"), 25)
        self.assertGreaterEqual(self.timed(["slow"] * 4), 0.115)

    def test_hints_from_the_profile(self):
        with tempfile.TemporaryDirectory() as td:
            w = Path(td)
            (w / "subdomains").mkdir()
            (w / "subdomains" / "httpx_profile.txt").write_text(
                "https://a.example.com [403] [Forbidden] [Nginx]\nhttps://b.example.com [200] [Shop] [Cloudflare]\n"
                "https://c.example.com [200] [App] [Nginx]\nhttps://d.example.com [429] [] []\n")
            args = bugbro.build_parser().parse_args(["example.com", "--yes"])
            bugbro.refresh_host_hints(bugbro.Ctx(args, "example.com", w))
        self.assertEqual(bugbro._GATE.slow_hosts, {"a.example.com", "b.example.com", "d.example.com"})


class OwnTrafficIsLimited(LiveBase):
    def test_http_fetch_goes_through_the_gate(self):
        self.ctx("--host-rate-limit", "20")
        t0 = time.monotonic()
        for i in range(6):
            self.bugbro.http_fetch(self.o("app") + f"/p{i}", timeout=5)
        self.assertGreaterEqual(time.monotonic() - t0, 0.24)  # 5 gaps of 50 ms
        self.assertEqual(len(self.site.hits), 6)

    def test_tools_get_the_rate(self):
        ctx = self.ctx("--rate-limit", "4")
        (ctx.workdir / "parameter_files").mkdir()
        (ctx.workdir / "parameter_files" / "all_parameters.txt").write_text(f"{self.o('app')}/item?id=1\n")
        (ctx.workdir / "fuzz.txt").write_text(f"{self.o('app')}/s?q=FUZZ\n")
        wl = Path(self.td.name) / "w.txt"
        wl.write_text("admin\n")
        ctx.args.wordlist = str(wl)
        cmds = []
        fake = lambda cmd, **kw: cmds.append(cmd) or self.bugbro.RunResult(cmd[0], 0, "", "", 0, False)  # noqa: E731
        with mock.patch.object(self.bugbro, "have", lambda t: t in ("dalfox", "sqlmap", "feroxbuster")), \
                mock.patch.object(self.bugbro, "run_capture", fake), \
                mock.patch.object(self.bugbro, "_reflection_check",
                                  lambda c, f: [f"URL: {self.o('app')}/s?q=x Param: q Unfiltered: [?]"]), \
                mock.patch.object(self.bugbro, "http_fetch", lambda *a, **k: self.bugbro.Fetch(404, {}, b"")), quiet():
            self.bugbro.step_deep_scanners(ctx)
            ctx.domain = "app.example.com"
            self.bugbro.step_dirs(ctx)
        by = {c[0]: c for c in cmds}
        self.assertIn("--delay", by["dalfox"])
        self.assertEqual(by["dalfox"][by["dalfox"].index("--delay") + 1], "250")
        self.assertIn("--delay=0.25", by["sqlmap"])
        self.assertEqual(by["feroxbuster"][by["feroxbuster"].index("--rate-limit") + 1], "4")

    def test_no_rate_flags_without_rate_limit(self):
        ctx = self.ctx()
        (ctx.workdir / "parameter_files").mkdir()
        (ctx.workdir / "parameter_files" / "all_parameters.txt").write_text(f"{self.o('app')}/item?id=1\n")
        cmds = []
        fake = lambda cmd, **kw: cmds.append(cmd) or self.bugbro.RunResult(cmd[0], 0, "", "", 0, False)  # noqa: E731
        with mock.patch.object(self.bugbro, "have", lambda t: t == "sqlmap"), \
                mock.patch.object(self.bugbro, "run_capture", fake), quiet():
            self.bugbro.step_deep_scanners(ctx)
        self.assertFalse(any(str(x).startswith("--delay") for c in cmds for x in c))


class Doctor(unittest.TestCase):
    def args(self, *extra):
        return bugbro.build_parser().parse_args(["--doctor", "--json", *extra])

    def test_versions_from_path(self):
        outs = {"nuclei": "\n  projectdiscovery.io\n[INF] Nuclei Engine Version: v3.3.7\n",
                "dalfox": "v2.9.3\n", "nmap": "Nmap version 7.95 ( https://nmap.org )\n"}
        with mock.patch.object(bugbro, "_tool_path", lambda t: f"/bin/{t}" if t in outs else None), \
                mock.patch.object(bugbro, "_quick", lambda cmd, timeout=8: outs.get(Path(cmd[0]).name, "")):
            inv = bugbro.tool_inventory()
        self.assertEqual(inv["nuclei"], {"status": "OK", "path": "/bin/nuclei", "version": "3.3.7"})
        self.assertEqual(inv["dalfox"]["version"], "2.9.3")
        self.assertEqual(inv["nmap"]["version"], "7.95")
        self.assertEqual(inv["sqlmap"]["status"], "MISSING")

    def test_httpx_flavour(self):
        pd = "Usage:\n  httpx [flags]\nPROBES:\n   -td, -tech-detect  display technology in use\n"
        py = "Usage: httpx <URL> [OPTIONS]\n  A next generation HTTP client.\n  --http2\n"
        with mock.patch.object(bugbro, "have", lambda t: t == "httpx"):
            with mock.patch.object(bugbro, "_quick", lambda cmd, timeout=8: pd):
                self.assertEqual(bugbro.httpx_flavour()[0], "projectdiscovery")
            with mock.patch.object(bugbro, "_quick", lambda cmd, timeout=8: py):
                self.assertEqual(bugbro.httpx_flavour()[0], "python")
        with mock.patch.object(bugbro, "have", lambda t: t == "httpx-toolkit"):
            self.assertEqual(bugbro.httpx_flavour()[0], "projectdiscovery")

    def test_templates_age(self):
        with tempfile.TemporaryDirectory() as td:
            old = time.time() - 40 * 86400
            os.utime(td, (old, old))
            with mock.patch.dict(os.environ, {"NUCLEI_TEMPLATES": td}):
                self.assertEqual(bugbro.nuclei_templates_info(), {"path": td, "age_days": 40})

    def test_doctor_uses_vaptools_and_reports_problems(self):
        rows = [{"tool": "dalfox", "status": "OUTDATED", "note": "v1.2.1 (a normal run upgrades it)", "path": "/x/dalfox",
                 "version": None},
                {"tool": "nuclei", "status": "OK", "note": "", "path": "/x/nuclei", "version": "v3.3.7"},
                {"tool": "jwt_tool.py", "status": "OK", "note": "", "path": "/x/jwt_tool.py", "version": None},
                {"tool": "aquatone", "status": "BROKEN", "note": "does not start", "path": "/x/aquatone", "version": None}]
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "vaptools.py"
            (Path(td) / "rows.json").write_text(json.dumps({"summary": rows}))
            fake.write_text("import sys, pathlib\nassert '--check' in sys.argv and '--json' in sys.argv\n"
                            "print('banner')\nprint((pathlib.Path(__file__).parent / 'rows.json').read_text())\n")
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"VAPTOOLS": str(fake)}), \
                    mock.patch.object(bugbro.shutil, "which", lambda n: None if n == "vaptools" else None), \
                    mock.patch.object(bugbro, "httpx_flavour", lambda: ("python", "the Python httpx CLI")), \
                    contextlib.redirect_stdout(out):
                rc = bugbro.run_doctor(self.args())
        rep = json.loads(out.getvalue())
        self.assertEqual(rc, 1)
        self.assertEqual(rep["tools_checked_via"], "vaptools")
        self.assertEqual(rep["tools"]["dalfox"]["status"], "OUTDATED")
        self.assertEqual(rep["tools"]["nuclei"]["version"], "v3.3.7")
        self.assertIn("the Python httpx CLI", rep["problems"])
        self.assertTrue(any(p.startswith("aquatone: BROKEN") for p in rep["problems"]))
        self.assertTrue(any(h.startswith("dalfox: OUTDATED") for h in rep["hints"]))
        self.assertTrue(any("no --oast-root" in h for h in rep["hints"]))

    def test_main_needs_a_target_unless_doctor(self):
        with mock.patch.object(bugbro, "run_doctor", lambda a: 0):
            self.assertEqual(bugbro.main(["--doctor"]), 0)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            bugbro.main([])


class TechTags(unittest.TestCase):
    STATS = {"tags": [{"name": "wordpress", "count": 1790}, {"name": "nginx", "count": 40}, {"name": "tech", "count": 900},
                      {"name": "nodejs", "count": 12}, {"name": "apache", "count": 300}, {"name": "tomcat", "count": 90},
                      {"name": "waf", "count": 200}]}

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.tpl = Path(self.td.name) / "nuclei-templates"
        (self.tpl / "http" / "technologies").mkdir(parents=True)
        (self.tpl / "TEMPLATES-STATS.json").write_text(json.dumps(self.STATS))
        (self.tpl / "http" / "technologies" / "wappalyzer-mapping.yml").write_text(
            "# tech: tags1,tags2\n\nnode.js: nodejs\n")
        self.env = mock.patch.dict(os.environ, {"NUCLEI_TEMPLATES": str(self.tpl)})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        bugbro.set_pin_guard(None)
        self.td.cleanup()

    def test_httpx_json_becomes_both_profiles(self):
        out = (json.dumps({"url": "https://a.example.com", "status_code": 200, "title": "Blog [home]",
                           "tech": ["WordPress:6.4", "Nginx"], "webserver": "nginx", "content_length": 512}) + "\n"
               "https://old.example.com [200] [Old]\n")
        records, text = bugbro.httpx_profile_lines(out)
        self.assertEqual(records[0]["tech"], ["WordPress:6.4", "Nginx"])
        self.assertEqual(text[0], "https://a.example.com [200] [Blog  home] [WordPress:6.4,Nginx] [nginx] [512]")
        self.assertEqual(text[1], "https://old.example.com [200] [Old]")

    def test_tech_to_tags(self):
        known = bugbro.load_tag_stats(self.tpl)
        mapping = bugbro.load_tech_mapping(self.tpl)
        self.assertEqual(mapping, {"node.js": ["nodejs"]})
        tags = bugbro.tech_to_tags(["WordPress:6.4", "Nginx:1.25", "Node.js", "Apache Tomcat", "Font Awesome", "WAF", "1.2",
                                    "Apache", "Google Analytics"], mapping, known)
        self.assertEqual(tags, ["nginx", "nodejs", "tomcat", "wordpress"])  # no vendor words like 'apache' 
        self.assertEqual(bugbro.tech_to_tags(["WordPress"], mapping, None), [])  # no stats: no guessing

    def test_nuclei_runs_per_tag_group(self):
        work = Path(self.td.name) / "work"
        (work / "subdomains").mkdir(parents=True)
        hosts = ["https://blog.example.com", "https://shop.example.com", "https://api.example.com"]
        (work / "subdomains" / "subdomains_alive.txt").write_text("\n".join(hosts) + "\n")
        (work / "subdomains" / "httpx_profile.json").write_text(
            json.dumps({"url": hosts[0], "tech": ["WordPress", "Nginx"]}) + "\n"
            + json.dumps({"url": hosts[1], "tech": ["Nginx"]}) + "\n")
        args = bugbro.build_parser().parse_args(["example.com", "--yes", "--workdir", str(work), "--nuclei-tech"])
        ctx = bugbro.Ctx(args, "example.com", work)
        cmds = []

        def fake(cmd, **kw):
            cmds.append(cmd)
            return bugbro.RunResult(cmd[0], 0, "", "", 1.0, False)
        out = io.StringIO()
        with mock.patch.object(bugbro, "have", lambda t: t == "nuclei"), \
                mock.patch.object(bugbro, "run_capture_tracked", fake), mock.patch.object(bugbro, "EVENTS", True), \
                contextlib.redirect_stdout(out):
            r = bugbro.step_nuclei_takeover(ctx)
        conds = sorted(c[c.index("-tc") + 1] if "-tc" in c else "" for c in cmds)
        self.assertEqual(conds, ["", "(!contains(tags,'panel')) || contains(tags,'nginx')",
                                 "(!contains(tags,'panel')) || contains(tags,'nginx') || contains(tags,'wordpress')"])
        self.assertTrue(all(c[c.index("-etags") + 1] == bugbro.NUCLEI_DENY_TAGS for c in cmds))
        self.assertTrue(all("default-login" in c[c.index("-etags") + 1] for c in cmds))
        self.assertTrue(all(c[c.index("-ept") + 1] == "headless,code,javascript" for c in cmds))
        self.assertIn("tech-tags:nginx(1) nginx,wordpress(1)", r.detail)
        saved = json.loads((work / "nuclei_tech_tags.json").read_text())
        self.assertEqual(saved[hosts[0]]["templates"], {"nginx": 40, "wordpress": 1790})
        prog = [json.loads(ln[5:]) for ln in out.getvalue().splitlines() if '"k":"progress"' in ln]
        self.assertEqual([(e["done"], e["total"], e["unit"]) for e in prog][-1], (3, 3, "nuclei chunk"))


class Progress(unittest.TestCase):
    def test_pool_progress_and_heartbeat(self):
        out = io.StringIO()
        with mock.patch.object(bugbro, "EVENTS", True), contextlib.redirect_stdout(out):
            self.assertEqual(list(bugbro.with_progress(iter([1, 2, 3]), 3, "url")), [1, 2, 3])
        ev = [json.loads(ln[5:]) for ln in out.getvalue().splitlines() if ln.startswith("@@BB ")]
        self.assertEqual((ev[0]["done"], ev[-1]["done"], ev[-1]["total"], ev[-1]["eta_s"]), (1, 3, 3, 0))

        with tempfile.TemporaryDirectory() as td:
            args = bugbro.build_parser().parse_args(["example.com", "--yes"])
            ctx = bugbro.Ctx(args, "example.com", Path(td))

            def slow(c):
                time.sleep(0.35)
                return bugbro.StepResult("slow", "OK", 0.35)
            out = io.StringIO()
            with mock.patch.object(bugbro, "EVENTS", True), mock.patch.object(bugbro, "HEARTBEAT_SECS", 0.1), \
                    contextlib.redirect_stdout(out):
                bugbro.run_stage(ctx, "07_params", "Slow step", slow, False, 30)
        beats = [json.loads(ln[5:]) for ln in out.getvalue().splitlines() if '"heartbeat":true' in ln]
        self.assertGreaterEqual(len(beats), 2)
        self.assertEqual(beats[0]["step"], "07_params")


if __name__ == "__main__":
    unittest.main()
