"""Tests for the web UI server (serve.py): CSRF / DNS-rebinding protection,
input validation, file access confinement and progress parsing.

These tests never start a real scan. Run from the repo root:
    python3 -m unittest discover -s tests -v
"""
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class ServeHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.runs = Path(cls.td.name) / "runs"
        cls.runs.mkdir()
        # a finished fake scan to read back
        rid = "abcdef012345"
        work = cls.runs / f"example.com_{rid}"
        (work / "subdomains").mkdir(parents=True)
        (work / "subdomains" / "subdomains_alive.txt").write_text("https://a.example.com\nhttps://b.example.com\n")
        (work / "summary.json").write_text(json.dumps({"subdomains_total": 5, "subdomains_alive": 2}))
        (work / "evil.html").write_text("<script>alert(1)</script>")
        (cls.runs / f"{rid}.log").write_text(
            "==[10:00:00] Nmap baseline on apex\n"
            "[10:00:05] WARN nmap: SKIP (0.1s) nmap not installed\n"
            "==[10:00:05] Subdomain enumeration & cleaning\n"
            "[10:00:50] OK   subdomain-enum: OK (45.0s) subfinder:ok, crt.sh:ok\n"
            "==[10:00:50] Alive probing (httpx/httprobe)\n")
        (cls.runs / f"{rid}.json").write_text(json.dumps(
            {"id": rid, "domain": "example.com", "mode": "quick", "started": time.time() - 60,
             "ended": time.time(), "returncode": 0, "workdir": work.name, "log": f"{rid}.log", "pid": 0}))
        (Path(cls.td.name) / "secret.txt").write_text("TOP SECRET")
        cls.rid = rid
        # a second scan written with --events (the live console's data)
        erid = "0123456789ab"
        ework = cls.runs / f"shop.example.com_{erid}"
        (ework / "subdomains").mkdir(parents=True)
        alive = ework / "subdomains" / "subdomains_alive.txt"
        alive.write_text("https://shop.example.com\n")
        t0 = time.time() - 30

        def ev(n, k, **d):
            return "@@BB " + json.dumps(dict({"k": k, "n": n, "ts": t0 + n}, **d)) + "\n"
        (cls.runs / f"{erid}.log").write_text(
            ev(1, "run_start", domain="shop.example.com", mode="quick", workdir=str(ework),
               steps=[{"tag": "03_liveness", "title": "Alive probing (httpx/httprobe)", "tools": ["httpx", "httprobe"]},
                      {"tag": "05_ports", "title": "Port scan (naabu/rustscan)", "tools": ["naabu", "rustscan"]}])
            + "==[10:00:00] Alive probing (httpx/httprobe)\n"
            + ev(2, "step_start", step="03_liveness", tag="03_liveness", title="Alive probing (httpx/httprobe)")
            + ev(3, "cmd_start", step="03_liveness", tool="httpx", cmd="httpx -silent", stdin_lines=1)
            + ev(4, "cmd_end", step="03_liveness", id=3, tool="httpx", rc=0, secs=1.2, timed_out=False,
                 lines=1, preview=["https://shop.example.com"], err=[])
            + ev(5, "file", step="03_liveness", op="write", path=str(alive.resolve()),
                 rel="subdomains/subdomains_alive.txt", lines=1)
            + ev(6, "step_end", step="03_liveness", tag="03_liveness", title="Alive probing (httpx/httprobe)",
                 status="OK", secs=1.5, detail="1 alive")
            + ev(7, "step_start", step="05_ports", tag="05_ports", title="Port scan (naabu/rustscan)")
            + ev(8, "run_end", rc=1))  # no trailing newline on purpose
        (cls.runs / f"{erid}.json").write_text(json.dumps(
            {"id": erid, "domain": "shop.example.com", "mode": "quick", "started": t0, "ended": t0 + 10,
             "returncode": 1, "stopped": True, "workdir": ework.name, "log": f"{erid}.log", "pid": 0,
             "command": "python3 bugbro.py shop.example.com --mode quick --events"}))
        os.utime(cls.runs / f"{erid}.json", (t0, t0))  # older than the first scan
        cls.erid = erid
        cls.n_runs = 2
        cls.port = free_port()
        env = dict(os.environ, BUGBRO_UI_PORT=str(cls.port), BUGBRO_RUNS_DIR=str(cls.runs))
        cls.p = subprocess.Popen([sys.executable, str(ROOT / "serve.py")], env=env,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        status, _, body = cls.req("GET", "/")
        cls.token = re.search(r'name="bugbro-token" content="([^"]+)"', body.decode()).group(1)

    @classmethod
    def tearDownClass(cls):
        cls.p.terminate()
        cls.p.wait(5)
        cls.td.cleanup()

    @classmethod
    def req(cls, method, path, body=None, headers=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=10)
        h = {"Host": host or f"127.0.0.1:{cls.port}"}
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, dict(r.getheaders()), data

    def post(self, path, obj, **kw):
        headers = {"Content-Type": "application/json", "X-Bugbro-Token": self.token}
        headers.update(kw.pop("headers", {}))
        return self.req("POST", path, json.dumps(obj).encode(), headers, **kw)

    # -- origin / host / token -------------------------------------------------
    def test_page_gets_a_token_and_safe_headers(self):
        status, h, body = self.req("GET", "/")
        self.assertEqual(status, 200)
        self.assertNotIn(b"__BUGBRO_TOKEN__", body)
        self.assertIn("frame-ancestors 'none'", h.get("Content-Security-Policy", ""))
        self.assertEqual(h.get("X-Frame-Options"), "DENY")

    def test_dns_rebinding_host_is_refused(self):
        status, _, body = self.req("GET", "/", host=f"evil.example:{self.port}")
        self.assertEqual(status, 403)
        self.assertNotIn(self.token.encode(), body)

    def test_api_needs_the_token(self):
        self.assertEqual(self.req("GET", "/api/tools")[0], 403)
        self.assertEqual(self.req("GET", "/api/tools", headers={"X-Bugbro-Token": "wrong"})[0], 403)
        self.assertEqual(self.req("GET", "/api/tools", headers={"X-Bugbro-Token": self.token})[0], 200)

    def test_cross_site_post_is_refused(self):
        body = json.dumps({"domain": "victim.com", "mode": "deep", "permission": True}).encode()
        # a classic CSRF: text/plain form post from another site, no token
        s1 = self.req("POST", "/api/run", body, {"Content-Type": "text/plain"})[0]
        # JSON but from a foreign origin, even with a guessed header
        s2 = self.req("POST", "/api/run", body, {"Content-Type": "application/json", "Origin": "https://evil.example",
                                                 "X-Bugbro-Token": self.token})[0]
        # JSON, right origin, but no token
        s3 = self.req("POST", "/api/run", body, {"Content-Type": "application/json",
                                                 "Origin": f"http://127.0.0.1:{self.port}"})[0]
        self.assertEqual((s1, s2, s3), (415, 403, 403))
        self.assertEqual(len(list(self.runs.glob("*.json"))), self.n_runs)  # nothing was started

    # -- validation (no scan is started) ----------------------------------------
    def test_validation_messages(self):
        cases = [
            ({"domain": "not a domain", "permission": True}, "real website name"),
            ({"domain": "example.com"}, "allowed to test"),
            ({"domain": "example.com", "permission": True, "mode": "turbo"}, "Quick or Deep"),
            ({"domain": "example.com", "permission": True, "exclude": "admin.example.com; rm -rf ~"}, "not a website name"),
            ({"domain": "example.com", "permission": True, "scope": "+ *"}, "Scope problem"),
            ({"domain": "example.com", "permission": True, "scope": "+ other.org"}, "doesn't include example.com"),
            ({"domain": "example.com", "permission": True, "rate": 500}, "between 1 and 100"),
        ]
        for body, expect in cases:
            status, _, data = self.post("/api/run", body)
            self.assertEqual(status, 400, body)
            self.assertIn(expect, json.loads(data)["error"], body)
        self.assertEqual(len(list(self.runs.glob("*.json"))), self.n_runs)

    # -- reading results ------------------------------------------------------------
    def test_status_and_progress(self):
        status, _, data = self.req("GET", f"/api/status?id={self.rid}&since=0", headers={"X-Bugbro-Token": self.token})
        self.assertEqual(status, 200)
        j = json.loads(data)
        self.assertFalse(j["running"])
        self.assertEqual([s["status"] for s in j["stages"]], ["SKIP", "OK", "STOPPED"])
        self.assertEqual(j["summary"]["subdomains_alive"], 2)
        self.assertIn("Alive probing", "\n".join(j["human"]))
        self.assertEqual(j["human_total"], 5)
        self.assertEqual(len(j["plan"]), 14)  # old log without events: full step list
        self.assertTrue(Path(j["folder"]).is_absolute())
        # asking again from the end returns no repeated lines
        _, _, data = self.req("GET", f"/api/status?id={self.rid}&hl=5", headers={"X-Bugbro-Token": self.token})
        self.assertEqual(json.loads(data)["human"], [])

    def test_live_console_events(self):
        tok = {"X-Bugbro-Token": self.token}
        _, _, data = self.req("GET", f"/api/status?id={self.erid}&ev=0&hl=0", headers=tok)
        j = json.loads(data)
        self.assertEqual([e["k"] for e in j["events"]],
                         ["run_start", "step_start", "cmd_start", "cmd_end", "file", "step_end", "step_start", "run_end"])
        self.assertEqual(j["events_total"], 8)  # the last line had no newline but the scan ended
        self.assertEqual([p["tag"] for p in j["plan"]], ["03_liveness", "05_ports"])
        self.assertEqual([(s["tag"], s["status"]) for s in j["stages"]], [("03_liveness", "OK"), ("05_ports", "STOPPED")])
        self.assertEqual(j["human"], ["==[10:00:00] Alive probing (httpx/httprobe)"])
        self.assertTrue(j["stopped"])
        self.assertIn("--events", j["command"])
        cmd = j["events"][2]
        self.assertEqual((cmd["tool"], cmd["cmd"]), ("httpx", "httpx -silent"))
        f = j["events"][4]
        self.assertTrue(f["path"].endswith("subdomains/subdomains_alive.txt"))
        # only newer events come back
        _, _, data = self.req("GET", f"/api/status?id={self.erid}&ev=6", headers=tok)
        self.assertEqual([e["n"] for e in json.loads(data)["events"]], [7, 8])
        # the files list gives full paths too
        _, _, data = self.req("GET", f"/api/files?id={self.erid}", headers=tok)
        files = json.loads(data)["files"]
        self.assertEqual(files[0]["path"], "subdomains/subdomains_alive.txt")
        self.assertTrue(Path(files[0]["abs"]).is_absolute())
        self.assertEqual(files[0]["lines"], 1)

    def test_steps_list_tools(self):
        _, _, data = self.req("GET", "/api/steps", headers={"X-Bugbro-Token": self.token})
        steps = json.loads(data)["steps"]
        self.assertEqual(len(steps), 14)
        self.assertIn("httpx", next(s for s in steps if s["tag"] == "03_liveness")["tools"])

    def test_file_access_is_confined(self):
        tok = {"X-Bugbro-Token": self.token}
        s, _, data = self.req("GET", f"/api/files?id={self.rid}", headers=tok)
        paths = [f["path"] for f in json.loads(data)["files"]]
        self.assertIn("subdomains/subdomains_alive.txt", paths)
        s, h, data = self.req("GET", f"/api/file?id={self.rid}&path=subdomains/subdomains_alive.txt&t={self.token}")
        self.assertEqual(s, 200)
        self.assertIn(b"a.example.com", data)
        for bad in ("../secret.txt", "../../secret.txt", "/etc/passwd", "..%2Fsecret.txt"):
            s, _, data = self.req("GET", f"/api/file?id={self.rid}&path={bad}&t={self.token}")
            self.assertEqual(s, 404, bad)
            self.assertNotIn(b"TOP SECRET", data)
        s, h, data = self.req("GET", f"/api/file?id=../../etc&path=x&t={self.token}")
        self.assertEqual(s, 404)

    def test_html_output_is_never_rendered(self):
        s, h, data = self.req("GET", f"/api/file?id={self.rid}&path=evil.html&t={self.token}")
        self.assertEqual(h.get("Content-Type"), "text/plain; charset=utf-8")
        self.assertEqual(h.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("sandbox", h.get("Content-Security-Policy", ""))

    def test_runs_list(self):
        s, _, data = self.req("GET", "/api/runs", headers={"X-Bugbro-Token": self.token})
        runs = {r["id"]: r for r in json.loads(data)["runs"]}
        self.assertEqual(runs[self.rid]["domain"], "example.com")
        self.assertEqual(runs[self.rid]["alive"], 2)
        self.assertTrue(runs[self.erid]["stopped"])


class ParseStages(unittest.TestCase):
    def test_retry_and_unknown_lines(self):
        import serve
        log = ("noise\n==[01:00:00] Nuclei + subjack\n"
               "[01:02:00] WARN nuclei-takeover: PARTIAL (120.0s) chunk 1/2\n"
               "[01:02:00] [AUTO-RETRY 1/20] Nuclei + subjack returned PARTIAL\n"
               "==[01:02:00] Nuclei + subjack\n"
               "[01:03:00] OK   nuclei-takeover: OK (60.0s) done\n")
        stages = serve.parse_stages(log)
        self.assertEqual(len(stages), 1)
        self.assertEqual(stages[0]["status"], "OK")
        self.assertEqual(stages[0]["tag"], "13_takeover")

    def test_domain_normalization(self):
        import serve
        self.assertEqual(serve.normalize_domain(" HTTPS://Shop.Example.com:8443/a?b=1 "), "shop.example.com")
        self.assertEqual(serve.normalize_domain("example.com."), "example.com")


if __name__ == "__main__":
    unittest.main()
