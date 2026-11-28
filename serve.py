#!/usr/bin/env python3
"""
Bugbro Web UI - a tiny local control panel for bugbro.py.

It runs ONLY on your own computer (it listens on 127.0.0.1, so nobody else on
the network can reach it). Open it in your browser, type a target you are
ALLOWED to test, choose the options, press "Run scan", and watch the output
live. Behind the scenes it simply launches `bugbro.py` for you and shows its
log and final report - nothing more.

Start it:

    python3 serve.py
    # then open http://127.0.0.1:8777 in your browser

Requirements: Python 3.9+ standard library only (no pip installs needed).
`bugbro.py` must sit in the same folder as this file.
"""
from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

HERE = Path(__file__).resolve().parent
UI_DIR = HERE / "ui"
RUNS_DIR = HERE / "runs"
RUNS_DIR.mkdir(exist_ok=True)
BUGBRO = HERE / "bugbro.py"

HOST = "127.0.0.1"
PORT = int(os.environ.get("BUGBRO_UI_PORT", "8777"))

# The ONLY thing taken from the browser and handed to bugbro.py is a domain,
# and it must match this pattern first. It is passed as a single argv element
# (never through a shell), so the form cannot be used to run other commands.
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_-]{1,63}\.)+[A-Za-z]{2,63}$")
MODES = {"quick", "deep"}

_runs: dict[str, dict] = {}
_lock = threading.Lock()


def start_scan(domain: str, mode: str, no_katana: bool) -> str:
    rid = uuid.uuid4().hex[:12]
    workdir = RUNS_DIR / f"{domain}_{rid}"
    logpath = RUNS_DIR / f"{rid}.log"
    cmd = [sys.executable, str(BUGBRO), domain, "--mode", mode,
           "--yes", "--no-color", "--workdir", str(workdir)]
    if no_katana:
        cmd.append("--no-katana")
    logf = open(logpath, "w", encoding="utf-8")
    proc = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT,
                            cwd=str(HERE), start_new_session=True)
    with _lock:
        _runs[rid] = {"proc": proc, "logpath": logpath, "workdir": workdir,
                      "domain": domain, "logf": logf, "cmd": " ".join(cmd)}
    return rid


def scan_status(rid: str) -> dict:
    with _lock:
        run = _runs.get(rid)
    if not run:
        return {"error": "unknown run id"}
    proc = run["proc"]
    rc = proc.poll()
    running = rc is None
    try:
        log = run["logpath"].read_text(errors="ignore")
    except Exception:
        log = ""
    report = None
    if not running:
        try:
            run["logf"].close()
        except Exception:
            pass
        rp = run["workdir"] / "report.json"
        if rp.exists():
            try:
                report = json.loads(rp.read_text())
            except Exception:
                report = None
    return {"id": rid, "domain": run["domain"], "running": running,
            "returncode": rc, "log": log, "report": report,
            "workdir": str(run["workdir"]), "cmd": run["cmd"]}


def stop_scan(rid: str) -> dict:
    with _lock:
        run = _runs.get(rid)
    if not run:
        return {"error": "unknown run id"}
    proc = run["proc"]
    if proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
    return {"id": rid, "stopped": True}


class Handler(BaseHTTPRequestHandler):
    server_version = "Bugbro-UI"

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _file(self, path: Path, ctype: str):
        if not path.exists():
            self.send_error(404)
            return
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            return self._file(UI_DIR / "index.html", "text/html; charset=utf-8")
        if u.path == "/status":
            rid = (parse_qs(u.query).get("id") or [""])[0]
            return self._json(scan_status(rid))
        self.send_error(404)

    def do_POST(self):
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            data = json.loads(raw or b"{}")
        except Exception:
            return self._json({"error": "bad json"}, 400)

        if u.path == "/run":
            domain = str(data.get("domain", "")).strip().lower().rstrip(".")
            mode = str(data.get("mode", "quick"))
            no_katana = bool(data.get("no_katana", True))
            if not DOMAIN_RE.match(domain):
                return self._json({"error": "Please enter a real domain, e.g. example.com"}, 400)
            if mode not in MODES:
                mode = "quick"
            return self._json({"id": start_scan(domain, mode, no_katana)})

        if u.path == "/stop":
            return self._json(stop_scan(str(data.get("id", ""))))

        self.send_error(404)

    def log_message(self, *a):  # keep the console quiet
        pass


def main():
    if not BUGBRO.exists():
        print(f"[!] bugbro.py was not found next to serve.py ({BUGBRO}).")
        print("    Keep serve.py, bugbro.py and the ui/ folder together.")
        sys.exit(1)
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print("\n  Bugbro Web UI is running.")
    print(f"  Open this in your browser:  http://{HOST}:{PORT}")
    print("  Press Ctrl+C here to stop.\n")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n  Stopped. Bye!")


if __name__ == "__main__":
    main()
