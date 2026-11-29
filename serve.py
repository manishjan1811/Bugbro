#!/usr/bin/env python3
"""
Bugbro Web UI - a simple local control panel for bugbro.py.

It runs ONLY on your own computer (it listens on 127.0.0.1, so nobody else on
the network can reach it). Open it in your browser, type a website you are
ALLOWED to test, press "Start scan", and watch each step happen. When it is
done you see the results in plain words and can open every output file.

Start it:

    python3 serve.py
    # then open http://127.0.0.1:8777 in your browser

Requirements: Python 3.9+ standard library only (no pip installs needed).
`bugbro.py`, `scope_guard.py` and the `ui/` folder must sit next to this file.

Security notes (why the code below is careful):
  * Only 127.0.0.1 / localhost requests are answered (Host header check). This
    stops "DNS rebinding" tricks where a web page renames itself to 127.0.0.1.
  * Every API call needs a secret token that only this page receives, and POSTs
    must be JSON from this page's own origin. So another website open in your
    browser cannot quietly start scans from your computer (CSRF).
  * The browser can only send a domain and a few validated options. They are
    passed to bugbro.py as separate arguments, never through a shell.
  * Output files can only be read from inside that scan's own folder.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, quote, urlparse, urlsplit

HERE = Path(__file__).resolve().parent
UI_DIR = HERE / "ui"
RUNS_DIR = Path(os.environ.get("BUGBRO_RUNS_DIR") or (HERE / "runs")).resolve()
BUGBRO = HERE / "bugbro.py"

HOST = "127.0.0.1"
PORT = int(os.environ.get("BUGBRO_UI_PORT", "8777"))
TOKEN = secrets.token_urlsafe(24)
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ALLOWED_ORIGINS = {f"http://{h}" for h in ALLOWED_HOSTS}

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_-]{1,63}\.)+[a-z]{2,63}$")
RID_RE = re.compile(r"^[a-f0-9]{12}$")
MODES = {"quick", "deep"}
MAX_SCOPE_CHARS = 20_000
MAX_VIEW_BYTES = 3_000_000

sys.path.insert(0, str(HERE))
try:  # the step list comes from bugbro.py itself, so the UI never goes stale
    import bugbro as _bugbro
    STEP_LIST = [(tag, title) for tag, title, _fn in _bugbro.STEPS]
except Exception:  # pragma: no cover - bugbro.py missing or broken
    _bugbro = None
    STEP_LIST = []
try:
    from scope_guard import ScopeError, ScopeGuard
except Exception:  # pragma: no cover
    ScopeGuard = None  # type: ignore
    ScopeError = ValueError  # type: ignore

# Tools bugbro.py can use. Missing ones are simply skipped during a scan.
TOOLS = ["subfinder", "findomain", "assetfinder", "httpx", "nmap", "naabu", "rustscan", "katana",
         "hakrawler", "waybackurls", "gauplus", "arjun", "paramspider", "subjs", "getJS", "waymore",
         "dalfox", "sqlmap", "nuclei", "subjack", "feroxbuster", "puredns", "uro", "kxss"]

STAGE_START = re.compile(r"^==\[\d\d:\d\d:\d\d\]\s+(.+?)\s*$")
STAGE_RESULT = re.compile(r"^\[\d\d:\d\d:\d\d\]\s+(?:OK|WARN|ERR)\s+(\S+): (OK|PARTIAL|FAIL|SKIP|TIMEOUT) "
                          r"\(([\d.]+)s\)\s*(.*)$")

_runs: dict = {}  # rid -> {"proc": Popen, "logf": file}
_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------

def _meta_path(rid: str) -> Path:
    return RUNS_DIR / f"{rid}.json"


def _load_meta(rid: str) -> Optional[dict]:
    if not RID_RE.match(rid or ""):
        return None
    p = _meta_path(rid)
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text())
    except ValueError:
        return None


def _save_meta(meta: dict) -> None:
    tmp = _meta_path(meta["id"]).with_suffix(".tmp")
    tmp.write_text(json.dumps(meta, indent=2))
    os.replace(tmp, _meta_path(meta["id"]))


def _is_running(rid: str, meta: dict) -> bool:
    with _lock:
        run = _runs.get(rid)
    if run is not None:
        return run["proc"].poll() is None
    if meta.get("ended"):
        return False
    pid = meta.get("pid")
    try:
        os.kill(int(pid), 0)
        return True
    except (OSError, TypeError, ValueError):
        return False


def any_running() -> Optional[str]:
    with _lock:
        for rid, run in _runs.items():
            if run["proc"].poll() is None:
                return rid
    return None


def normalize_domain(raw: str) -> str:
    d = (raw or "").strip().lower()
    if "://" in d:
        d = urlsplit(d).hostname or ""
    d = d.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    return d


def validate_request(data: dict) -> tuple:
    """Returns (options, error_message)."""
    domain = normalize_domain(str(data.get("domain", "")))
    if not DOMAIN_RE.match(domain):
        return None, "Please type a real website name, like example.com"
    if data.get("permission") is not True:
        return None, "Please tick the box to confirm you are allowed to test this website."
    mode = str(data.get("mode", "quick"))
    if mode not in MODES:
        return None, "Choose Quick or Deep."
    deny = []
    for h in re.split(r"[\s,]+", str(data.get("exclude", "") or "")):
        h = h.strip().lower().lstrip("*.").rstrip(".")
        if not h:
            continue
        if not DOMAIN_RE.match(h):
            return None, f"'{h}' in the exclude list is not a website name."
        deny.append(h)
    if len(deny) > 200:
        return None, "The exclude list is too long (200 names at most)."
    scope_text = str(data.get("scope", "") or "").strip()
    if len(scope_text) > MAX_SCOPE_CHARS:
        return None, "The scope text is too long."
    if scope_text:
        if ScopeGuard is None:
            return None, "scope_guard.py is missing, so a scope can't be used."
        try:
            guard = ScopeGuard.from_text(scope_text + "\n", "web-ui")
        except ScopeError as e:
            return None, f"Scope problem: {e}"
        covered = guard.check_host(domain, resolve=False).allowed or any(
            r.allow and r.kind in ("host", "wildcard") and (r.value == domain or r.value.endswith("." + domain))
            for r in guard.rules)
        if not covered:
            return None, f"Your scope doesn't include {domain}. Add a line like: + {domain}"
    rate = data.get("rate")
    if rate in ("", None):
        rate = None
    else:
        try:
            rate = int(rate)
        except (TypeError, ValueError):
            return None, "Speed limit must be a whole number."
        if not 1 <= rate <= 100:
            return None, "Speed limit must be between 1 and 100 requests per second."
    return {"domain": domain, "mode": mode, "skip_crawler": bool(data.get("skip_crawler", True)),
            "deny": deny, "scope": scope_text, "rate": rate}, None


def start_scan(opts: dict) -> str:
    RUNS_DIR.mkdir(exist_ok=True)
    rid = uuid.uuid4().hex[:12]
    workdir = RUNS_DIR / f"{opts['domain']}_{rid}"
    logpath = RUNS_DIR / f"{rid}.log"
    cmd = [sys.executable, str(BUGBRO), opts["domain"], "--mode", opts["mode"],
           "--yes", "--no-color", "--events", "--workdir", str(workdir)]
    if opts["skip_crawler"]:
        cmd.append("--no-katana")
    if opts["deny"]:
        cmd += ["--deny", ",".join(opts["deny"])]
    if opts["scope"]:
        scope_file = RUNS_DIR / f"{rid}.scope.txt"
        scope_file.write_text(opts["scope"] + "\n", encoding="utf-8")
        cmd += ["--scope-file", str(scope_file)]
    if opts["rate"]:
        cmd += ["--rate-limit", str(opts["rate"])]
    logf = open(logpath, "w", encoding="utf-8")
    proc = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                            cwd=str(HERE), start_new_session=True, env=dict(os.environ, NO_COLOR="1"))
    meta = {"id": rid, "domain": opts["domain"], "mode": opts["mode"], "started": time.time(),
            "command": " ".join(shlex.quote(c) for c in cmd), "workdir_abs": str(workdir.resolve()),
            "workdir": workdir.name, "log": logpath.name, "pid": proc.pid,
            "options": {"skip_crawler": opts["skip_crawler"], "exclude": opts["deny"],
                        "scope": bool(opts["scope"]), "rate": opts["rate"]}}
    _save_meta(meta)
    with _lock:
        _runs[rid] = {"proc": proc, "logf": logf}

    def watch() -> None:
        rc = proc.wait()
        logf.close()
        latest = _load_meta(rid) or meta  # keep the "stopped" flag stop_scan() may have saved
        latest.update(ended=time.time(), returncode=rc)
        _save_meta(latest)
    threading.Thread(target=watch, daemon=True).start()
    return rid


def parse_stages(log: str) -> list:
    titles = {title: tag for tag, title in STEP_LIST}
    stages: list = []
    for line in log.splitlines():
        m = STAGE_START.match(line)
        if m and m.group(1) in titles:
            title = m.group(1)
            if stages and stages[-1]["title"] == title and stages[-1]["status"] == "running":
                continue
            if stages and stages[-1]["title"] == title:  # auto-retry of a PARTIAL step
                stages[-1]["status"] = "running"
                continue
            stages.append({"tag": titles[title], "title": title, "status": "running", "seconds": None,
                           "detail": ""})
            continue
        r = STAGE_RESULT.match(line)
        if r and stages and stages[-1]["status"] == "running":
            stages[-1].update(status=r.group(2), seconds=float(r.group(3)), detail=r.group(4)[:300])
    return stages


_cache: dict = {}  # rid -> {"off": bytes read, "partial": bytes, "events": [...], "human": [...]}
_cache_lock = threading.Lock()
MAX_EVENTS_PER_REPLY = 3000


def _read_log(rid: str, meta: dict, final: bool = False) -> dict:
    """Read only the new part of a scan's log; split event lines from human lines.

    `final` (the scan has ended) also consumes a last line that has no newline.
    """
    with _cache_lock:
        c = _cache.setdefault(rid, {"off": 0, "partial": b"", "events": [], "human": []})
        try:
            with open(RUNS_DIR / meta["log"], "rb") as fh:
                fh.seek(c["off"])
                data = fh.read()
        except OSError:
            data = b""
        c["off"] += len(data)
        parts = (c["partial"] + data).split(b"\n")
        c["partial"] = parts.pop()
        if final and c["partial"]:
            parts.append(c["partial"])
            c["partial"] = b""
        for raw in parts:
            line = raw.decode("utf-8", "replace").rstrip("\r")
            if line.startswith("@@BB "):
                try:
                    c["events"].append(json.loads(line[5:]))
                except ValueError:
                    pass
            elif line.strip():
                c["human"].append(line)
        return c


def _stages_from_events(events: list) -> list:
    stages: dict = {}
    order: list = []
    for e in events:
        if e.get("k") == "step_start":
            if e["tag"] not in stages:
                order.append(e["tag"])
            stages[e["tag"]] = {"tag": e["tag"], "title": e.get("title", ""), "status": "running",
                                "seconds": None, "detail": "", "started": e.get("ts")}
        elif e.get("k") == "step_end":
            st = stages.get(e["tag"])
            if st is None:
                order.append(e["tag"])
                st = stages[e["tag"]] = {"tag": e["tag"], "title": e.get("title", "")}
            st.update(status=e.get("status"), seconds=e.get("secs"), detail=e.get("detail", ""),
                      count=e.get("count"), http=e.get("http"))
    return [stages[t] for t in order]


def scan_status(rid: str, since: int, ev_since: int = 0, human_since: int = 0) -> dict:
    meta = _load_meta(rid)
    if not meta:
        return {"error": "unknown scan"}
    running = _is_running(rid, meta)
    cache = _read_log(rid, meta, final=not running)
    events_all = cache["events"]
    human_all = cache["human"]
    workdir = RUNS_DIR / meta["workdir"]
    summary = None
    if (workdir / "summary.json").exists():
        try:
            summary = json.loads((workdir / "summary.json").read_text())
        except ValueError:
            summary = None
    if events_all:
        stages = _stages_from_events(events_all)
    else:  # older logs written without --events
        stages = parse_stages("\n".join(human_all))
    if not running:
        for s in stages:
            if s["status"] == "running":
                s["status"] = "STOPPED"
    plan = next((e for e in events_all if e.get("k") == "run_start"), None)
    new_events = [e for e in events_all if e.get("n", 0) > ev_since][:MAX_EVENTS_PER_REPLY]
    human_since = max(0, min(human_since, len(human_all)))
    return {"id": rid, "domain": meta["domain"], "mode": meta["mode"], "running": running,
            "returncode": meta.get("returncode"), "stopped": meta.get("stopped", False),
            "started": meta["started"], "ended": meta.get("ended"), "now": time.time(),
            "options": meta.get("options", {}), "command": meta.get("command", ""),
            "steps_total": len(plan["steps"]) if plan else len(STEP_LIST),
            "plan": plan["steps"] if plan else [{"tag": t, "title": ti, "tools": []} for t, ti in STEP_LIST],
            "stages": stages, "summary": summary,
            "events": new_events, "events_total": len(events_all),
            "human": human_all[human_since:human_since + 5000], "human_total": len(human_all),
            "folder": str(workdir.resolve()), "folder_short": _display_path(workdir), "home": str(Path.home())}


def _display_path(p: Path) -> str:
    """Short, readable folder path (runs/...) when it lives inside the Bugbro folder."""
    try:
        return str(p.resolve().relative_to(HERE))
    except ValueError:
        return str(p)


def stop_scan(rid: str) -> dict:
    meta = _load_meta(rid)
    with _lock:
        run = _runs.get(rid)
    if not meta or run is None:
        return {"error": "This scan is not running here."}
    proc = run["proc"]
    if proc.poll() is None:
        meta["stopped"] = True
        _save_meta(meta)
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except OSError:
            proc.terminate()
    return {"id": rid, "stopping": True}


def list_runs() -> list:
    out = []
    if not RUNS_DIR.exists():
        return out
    for p in sorted(RUNS_DIR.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True)[:50]:
        try:
            meta = json.loads(p.read_text())
        except ValueError:
            continue
        if not RID_RE.match(str(meta.get("id", ""))):
            continue
        summ = None
        sp = RUNS_DIR / meta.get("workdir", "") / "summary.json"
        if sp.exists():
            try:
                summ = json.loads(sp.read_text())
            except ValueError:
                pass
        out.append({"id": meta["id"], "domain": meta.get("domain"), "mode": meta.get("mode"),
                    "started": meta.get("started"), "ended": meta.get("ended"),
                    "running": _is_running(meta["id"], meta), "returncode": meta.get("returncode"),
                    "stopped": meta.get("stopped", False),
                    "alive": (summ or {}).get("subdomains_alive"), "subdomains": (summ or {}).get("subdomains_total")})
    return out


def _workdir(rid: str) -> Optional[Path]:
    meta = _load_meta(rid)
    if not meta:
        return None
    return (RUNS_DIR / meta["workdir"]).resolve()


def list_files(rid: str) -> dict:
    wd = _workdir(rid)
    if wd is None:
        return {"error": "unknown scan"}
    files = []
    if wd.exists():
        for p in sorted(wd.rglob("*")):
            rel = p.relative_to(wd)
            if not p.is_file() or any(part.startswith(".") for part in rel.parts):
                continue
            size = p.stat().st_size
            lines = None
            if size < 5_000_000:
                try:
                    with open(p, "rb") as fh:
                        lines = sum(1 for _ in fh)
                except OSError:
                    pass
            files.append({"path": str(rel), "abs": str(p), "size": size, "lines": lines,
                          "modified": p.stat().st_mtime})
            if len(files) >= 500:
                break
    return {"id": rid, "folder": str(wd), "files": files}


def resolve_file(rid: str, rel: str) -> Optional[Path]:
    wd = _workdir(rid)
    if wd is None or not rel:
        return None
    target = (wd / rel).resolve()
    if target != wd and wd not in target.parents:
        return None
    if not target.is_file():
        return None
    return target


def tools_status() -> dict:
    have = [t for t in TOOLS if shutil.which(t)]
    return {"installed": have, "missing": [t for t in TOOLS if t not in have], "total": len(TOOLS)}


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "Bugbro-UI"

    def _send(self, code: int, body: bytes, ctype: str, extra: tuple = ()) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, code: int = 200) -> None:
        self._send(code, json.dumps(obj).encode(), "application/json")

    def _host_ok(self) -> bool:
        return (self.headers.get("Host") or "") in ALLOWED_HOSTS

    def _token_ok(self, query: dict) -> bool:
        given = self.headers.get("X-Bugbro-Token") or (query.get("t") or [""])[0]
        return hmac.compare_digest(given, TOKEN)

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, b"Forbidden: open Bugbro at http://127.0.0.1:%d" % PORT, "text/plain")
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path in ("/", "/index.html"):
            html = (UI_DIR / "index.html").read_text(encoding="utf-8").replace("__BUGBRO_TOKEN__", TOKEN)
            return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", (
                ("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; "
                                            "style-src 'unsafe-inline'; img-src 'self' data:; "
                                            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"),))
        if not u.path.startswith("/api/"):
            return self._send(404, b"Not found", "text/plain")
        if not self._token_ok(q):
            return self._json({"error": "missing or wrong token; reload the page"}, 403)
        rid = (q.get("id") or [""])[0]
        if u.path == "/api/steps":
            tools_map = getattr(_bugbro, "STEP_TOOLS", {}) if _bugbro else {}
            return self._json({"steps": [{"tag": t, "title": ti, "tools": tools_map.get(t, [])} for t, ti in STEP_LIST]})
        if u.path == "/api/tools":
            return self._json(tools_status())
        if u.path == "/api/runs":
            return self._json({"runs": list_runs(), "running": any_running(),
                               "runs_dir": str(RUNS_DIR), "home": str(Path.home())})
        if u.path == "/api/status":
            def _int(name):
                try:
                    return max(0, int((q.get(name) or ["0"])[0]))
                except ValueError:
                    return 0
            res = scan_status(rid, 0, _int("ev"), _int("hl"))
            return self._json(res, 404 if "error" in res else 200)
        if u.path == "/api/files":
            res = list_files(rid)
            return self._json(res, 404 if "error" in res else 200)
        if u.path == "/api/file":
            target = resolve_file(rid, (q.get("path") or [""])[0])
            if target is None:
                return self._send(404, b"File not found", "text/plain; charset=utf-8")
            data = target.read_bytes()
            download = (q.get("download") or [""])[0] == "1"
            if not download and len(data) > MAX_VIEW_BYTES:
                data = data[:MAX_VIEW_BYTES] + b"\n\n...[cut here: file is too big to show; use Download]"
            disp = f"attachment; filename*=UTF-8''{quote(target.name)}" if download else "inline"
            return self._send(200, data, "text/plain; charset=utf-8", (
                ("Content-Disposition", disp), ("Content-Security-Policy", "sandbox; default-src 'none'")))
        return self._json({"error": "not found"}, 404)

    def do_POST(self):
        if not self._host_ok():
            return self._json({"error": "forbidden host"}, 403)
        origin = self.headers.get("Origin")
        if origin is not None and origin not in ALLOWED_ORIGINS:
            return self._json({"error": "forbidden origin"}, 403)
        if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
            return self._json({"error": "JSON only"}, 415)
        u = urlparse(self.path)
        if not self._token_ok({}):
            return self._json({"error": "missing or wrong token; reload the page"}, 403)
        length = int(self.headers.get("Content-Length") or 0)
        if length > 100_000:
            return self._json({"error": "request too large"}, 413)
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self._json({"error": "bad json"}, 400)
        if not isinstance(data, dict):
            return self._json({"error": "bad json"}, 400)

        if u.path == "/api/run":
            busy = any_running()
            if busy:
                return self._json({"error": "A scan is already running. Wait for it to finish or stop it first.",
                                   "running": busy}, 409)
            opts, problem = validate_request(data)
            if problem:
                return self._json({"error": problem}, 400)
            return self._json({"id": start_scan(opts)})
        if u.path == "/api/stop":
            res = stop_scan(str(data.get("id", "")))
            return self._json(res, 404 if "error" in res else 200)
        return self._json({"error": "not found"}, 404)

    def log_message(self, *a):  # keep the console quiet
        pass


def main():
    if not BUGBRO.exists():
        print(f"[!] bugbro.py was not found next to serve.py ({BUGBRO}).")
        print("    Keep serve.py, bugbro.py, scope_guard.py and the ui/ folder together.")
        sys.exit(1)
    RUNS_DIR.mkdir(exist_ok=True)
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print("\n  Bugbro is ready.")
    print(f"  Open this in your browser:  http://{HOST}:{PORT}")
    print("  Keep this window open while you use it. Press Ctrl+C here to stop.\n")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n  Stopped. Bye!")


if __name__ == "__main__":
    main()
