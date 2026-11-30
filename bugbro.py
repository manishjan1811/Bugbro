#!/usr/bin/env python3
"""bugscan.py - WebRecon orchestrator (Python rewrite of bug.sh).

bug.sh is left completely untouched; this is a from-scratch, parallel
implementation that fixes the issues found during its code review:

  CRITICAL - every active/fuzzing step (CORS, SSRF, NoSQLi/traversal,
             cache-poisoning, open-redirect, dalfox, sqlmap, corsy,
             secrets-fetch, graphql) is gated by a real scope check.
             URLs/hosts that are not the target domain or a subdomain
             of it are never requested; they are logged to
             out_of_scope_skipped.txt instead.
  HIGH     - a tool's exit code / stderr is actually inspected, not just
             "did a file get written". One tool failing or crashing never
             kills the whole run (no set -e / pipefail footguns).
  HIGH     - tool banner / progress noise is stripped before it can be
             counted as real data (the findomain "subdomain count" bug).
  HIGH     - binary names match what tools_fixed.py actually installs
             (paramspider, corsy, linkfinder, jwt_tool, secretfinder -
             not paramspider.py / ./Corsy / ./linkfinder.py / jwt_tool.py).
  MEDIUM   - no silent head -n 200/300 truncation; the full in-scope
             corpus is processed by default and any cap is explicit and
             reported (processed X/Y, truncated: yes/no).
  MEDIUM   - independent per-host/per-url checks run concurrently.
  MEDIUM   - resuming into an existing folder no longer cd's into it
             twice (no more <domain>/<domain> nesting).

Usage:
    python3 bugscan.py example.com
    python3 bugscan.py --mode quick --workdir ./out example.com
    python3 bugscan.py --resume --json targets.txt
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import functools
import hashlib
import http.client
import json
import os
import random
import re
import shlex
import shutil
import signal
import socket
import ssl
import string
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Optional

import bugbro_brain as brain
from scope_guard import ScopeError, ScopeGuard
from scope_guard import parse_url as _strict_parse_url

# ============================================================================
# UI / colors
# ============================================================================

# Without this, stdout is fully block-buffered (not line-buffered) whenever
# it isn't a TTY - e.g. piped through `tee`/`tail`, redirected to a file, or
# run under `timeout`. Progress prints then sit in an internal buffer and
# are lost entirely if the process is killed or dies abnormally before an
# orderly flush, instead of reaching the log as the run happens (observed
# live: several real runs here produced an empty log for this reason).
try:
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
except Exception:
    pass

NO_COLOR = not sys.stdout.isatty() or os.environ.get("NO_COLOR")


class C:
    RESET = "" if NO_COLOR else "\033[0m"
    BOLD = "" if NO_COLOR else "\033[1m"
    DIM = "" if NO_COLOR else "\033[2m"
    RED = "" if NO_COLOR else "\033[31m"
    GREEN = "" if NO_COLOR else "\033[32m"
    YELLOW = "" if NO_COLOR else "\033[33m"
    BLUE = "" if NO_COLOR else "\033[34m"
    CYAN = "" if NO_COLOR else "\033[36m"


# ============================================================================
# Live event stream (--events). One JSON line per thing that happens, so the
# web UI can show which tool ran with which exact command, what it returned,
# and where every result was saved. Lines start with "@@BB " so they are easy
# to separate from the human-readable log. Without --events, the same facts
# are printed as short "$ command" / "-> exit 0" lines instead.
# ============================================================================
EVENTS = False
SHOW_COMMANDS = True
HTTP_EVENTS_PER_STEP = 100
_EVT_LOCK = threading.Lock()
_EVT_N = 0
_RUN_WORKDIR: Optional[Path] = None
_CUR_STEP = ""
_HTTP_SEEN: dict = {}


def emit(kind: str, **data) -> int:
    """Write one event line (only with --events). Returns its sequence number."""
    global _EVT_N
    if not EVENTS:
        return 0
    with _EVT_LOCK:
        _EVT_N += 1
        rec = {"k": kind, "n": _EVT_N, "ts": round(time.time(), 3)}
        if _CUR_STEP:
            rec["step"] = _CUR_STEP
        rec.update(data)
        try:
            sys.stdout.write("@@BB " + json.dumps(rec, ensure_ascii=False, separators=(",", ":"), default=str) + "\n")
            sys.stdout.flush()
        except Exception:
            pass
        return _EVT_N


_PROGRESS_LAST: dict = {}


def emit_progress(done: int, total: int, unit: str, t0: float, force: bool = False) -> None:
    """A 'progress' event inside a step: {done, total, unit, eta_s}. At most one every 2 s
    per step and unit (plus the last one), so the live console stays readable."""
    if not EVENTS:
        return
    now = time.time()
    key = (_CUR_STEP, unit)
    if not force and done < total and now - _PROGRESS_LAST.get(key, 0) < 2:
        return
    _PROGRESS_LAST[key] = now
    eta = round((now - t0) / done * (total - done)) if done and total and done < total else (0 if done >= total else None)
    emit("progress", done=done, total=total, unit=unit, eta_s=eta)


def with_progress(items, total: int, unit: str):
    """Wrap an iterator of results (e.g. ex.map(...)) so each finished item reports progress."""
    t0 = time.time()
    n = 0
    for x in items:
        n += 1
        emit_progress(n, total, unit, t0, force=(n == total))
        yield x


def _rel(path) -> str:
    try:
        if _RUN_WORKDIR is not None:
            return str(Path(path).resolve().relative_to(_RUN_WORKDIR.resolve()))
    except (ValueError, OSError):
        pass
    return str(path)


def _preview(text: str, n: int = 6, width: int = 220) -> list:
    out = []
    for ln in (text or "").splitlines():
        ln = ln.strip()
        if ln:
            out.append(ln[:width])
            if len(out) >= n:
                break
    return out


def _count_lines(text: str) -> int:
    return sum(1 for ln in (text or "").splitlines() if ln.strip())


def _cmd_text(cmd: list) -> str:
    try:
        return shlex.join([str(c) for c in cmd])
    except Exception:
        return " ".join(str(c) for c in cmd)


def _cmd_start(cmd: list, input_text: Optional[str] = None, display: Optional[str] = None) -> int:
    text = display or _cmd_text(cmd)
    if EVENTS:
        data = {"tool": Path(str(cmd[0])).name if cmd else "?", "cmd": text}
        if input_text is not None:
            data["stdin_lines"] = _count_lines(input_text)
            data["stdin_preview"] = _preview(input_text, 3)
        return emit("cmd_start", **data)
    if SHOW_COMMANDS:
        print(f"    {C.DIM}$ {text}{C.RESET}", flush=True)
    return 0


def _cmd_end(cid: int, name: str, rc: int, secs: float, out: str, err: str, timed_out: bool) -> None:
    if EVENTS:
        emit("cmd_end", id=cid, tool=Path(str(name)).name, rc=rc, secs=round(secs, 2), timed_out=timed_out,
             lines=_count_lines(out), preview=_preview(out), err=_preview("\n".join((err or "").splitlines()[-3:]), 3))
        return
    if SHOW_COMMANDS:
        state = "timed out" if timed_out else f"exit {rc}"
        print(f"    {C.DIM}-> {Path(str(name)).name}: {state} in {secs:.1f}s, {_count_lines(out)} lines{C.RESET}", flush=True)


def _file_event(path: Path, op: str, lines: int) -> None:
    if EVENTS:
        emit("file", op=op, path=str(Path(path).resolve()), rel=_rel(path), lines=lines)


def ts() -> str:
    return time.strftime("%H:%M:%S")


def title(msg: str) -> None:
    print(f"\n{C.BOLD}{C.BLUE}==[{ts()}] {msg}{C.RESET}")


def log(msg: str) -> None:
    print(f"{C.DIM}[{ts()}] ·{C.RESET} {msg}")


def ok(msg: str) -> None:
    print(f"{C.GREEN}[{ts()}] OK{C.RESET}   {msg}")


def warn(msg: str) -> None:
    print(f"{C.YELLOW}[{ts()}] WARN{C.RESET} {msg}")


def err(msg: str) -> None:
    print(f"{C.RED}[{ts()}] ERR{C.RESET}  {msg}", file=sys.stderr)


def skipped_scope(msg: str) -> None:
    print(f"{C.CYAN}[{ts()}] SCOPE{C.RESET} {msg}")


# ============================================================================
# Result tracking
# ============================================================================

BAD_STATES = {"FAIL", "TIMEOUT"}


@dataclass
class StepResult:
    name: str
    status: str  # OK, PARTIAL, FAIL, SKIP, TIMEOUT
    duration: float = 0.0
    detail: str = ""
    count: Optional[int] = None
    processed: Optional[int] = None
    discovered: Optional[int] = None
    truncated: bool = False
    out_of_scope_dropped: int = 0
    retry_now: bool = True  # False: PARTIAL because hosts were paused; only a later --resume helps


@dataclass
class RunResult:
    name: str
    rc: int
    stdout: str
    stderr: str
    elapsed: float
    timed_out: bool

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.timed_out


# ============================================================================
# Context
# ============================================================================

class Ctx:
    def __init__(self, args: argparse.Namespace, domain: str, workdir: Path):
        self.args = args
        self.domain = domain.lower().strip().rstrip(".")
        self.workdir = workdir
        self.mode = args.mode
        self.results: list[StepResult] = []
        self.results_by_tag: dict[str, StepResult] = {}
        self.out_of_scope_total = 0
        self.ckpt_dir = workdir / ".recon_state"
        self.oos_file = workdir / "out_of_scope_skipped.txt"
        self.master_log = workdir / "master.log"
        self.deny = [d.strip().lower().rstrip(".") for d in (args.deny or "").split(",") if d.strip()]
        # De-duplicate out-of-scope records: many steps re-derive the same
        # out-of-scope URLs, so a plain append inflated both the file and the
        # "blocked" total with duplicates. Preload what a previous (resumed) run
        # already wrote so the count stays a true UNIQUE all-time total.
        self._oos_lock = threading.Lock()
        self._oos_seen: set[str] = set(read_lines(self.oos_file)) if self.oos_file.exists() else set()
        # --scope-file: an explicit program scope (wildcards, exclusions, IP
        # ranges) that replaces the classic "apex + every subdomain" rule, and
        # also blocks names that resolve to private/internal addresses.
        self.guard: Optional[ScopeGuard] = (
            _load_scope(args.scope_file) if getattr(args, "scope_file", None) else None)
        # Strict mode = the user narrowed scope below "the whole apex", so
        # crawlers must not wander across sibling subdomains on their own.
        self.strict = bool(self.guard or self.deny)
        # Every urllib connection from here on is checked and pinned by this guard
        # (set here, not later, so no code path can build a Ctx and skip it).
        set_pin_guard(self.guard)
        _GATE.configure(getattr(args, "rate_limit", None), getattr(args, "host_rate_limit", None),
                        getattr(args, "max_host_errors", 5))

    def in_scope(self, host: str) -> bool:
        """Is this NAME in scope? Apex-or-subdomain match minus --deny, or the
        scope file's rules. No DNS: use this to filter data (subdomain lists,
        crawled URLs). Before sending traffic, use traffic_ok()."""
        h = (host or "").strip().lower().rstrip(".")
        if any(h == d or h.endswith("." + d) for d in self.deny):
            return False
        if self.guard is not None:
            return self.guard.check_host(h, resolve=False).allowed
        return in_scope(h, self.domain)

    def port_ok(self, port: int) -> bool:
        """The scope file's 'ports =' hard limit (any port without a scope file)."""
        return self.guard is None or self.guard.port_allowed(port)

    def ports_limited(self) -> bool:
        return self.guard is not None and bool(self.guard.settings.get("ports"))

    def prohibited(self, action_class: str) -> bool:
        return self.guard is not None and self.guard.prohibited(action_class)

    def traffic_ok(self, host: str) -> bool:
        """May we send packets to this host right now? With --scope-file this
        also resolves it and refuses private/internal or out-of-scope addresses
        (and names that don't resolve). Without a scope file it is in_scope()."""
        if not self.in_scope(host):
            return False
        if self.guard is not None:
            return self.guard.check_host(host, resolve=True).allowed
        return True

    def tool_timeout(self, multiplier: float = 1.0) -> int:
        """A per-tool-call timeout, scaled off --timeout like before, but
        always kept a safety margin below --step-timeout.

        Found live: a step that set its own per-tool timeout equal to (or
        above) --step-timeout raced the step-level guard - whichever fired
        first, there was no guarantee which of the two timeout paths actually
        tore down the subprocess. Capping every per-tool timeout below the
        step budget makes this call's own verified kill_proc_tree() path the
        one that reliably fires first, with the step-level guard as a pure
        backstop for the (now rare) case of a step hanging outside any single
        tool call.
        """
        base = int(self.args.timeout * multiplier)
        cap = max(10, self.args.step_timeout - 30)
        return max(10, min(base, cap))

    def path(self, *parts: str) -> Path:
        p = self.workdir.joinpath(*parts)
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def log_line(self, msg: str) -> None:
        with open(self.master_log, "a") as f:
            f.write(msg + "\n")

    def record(self, r: StepResult) -> None:
        self.results.append(r)
        icon = {"OK": "OK", "PARTIAL": "PARTIAL", "FAIL": "FAIL",
                "SKIP": "SKIP", "TIMEOUT": "TIMEOUT"}[r.status]
        extra = ""
        if r.processed is not None and r.discovered is not None:
            extra = f" ({r.processed}/{r.discovered} processed"
            extra += ", truncated" if r.truncated else ""
            extra += ")"
        if r.out_of_scope_dropped:
            extra += f" [{r.out_of_scope_dropped} out-of-scope skipped]"
        fn = {"OK": ok, "PARTIAL": warn, "FAIL": err, "SKIP": warn, "TIMEOUT": err}[r.status]
        fn(f"{r.name}: {icon} ({r.duration:.1f}s){extra} {r.detail}".rstrip())
        self.log_line(f"{r.name}\t{r.status}\t{r.duration:.1f}s\t{r.detail}")

    def record_oos(self, dropped: list[str]) -> None:
        if not dropped:
            return
        with self._oos_lock:
            # Dedup both ACROSS calls (against _oos_seen) AND WITHIN this call:
            # a single scope_filter batch routinely contains the same off-scope
            # URL many times (e.g. an XML-namespace URI repeated across every
            # crawled JS file), so adding each to _oos_seen as we go is what
            # keeps the file and the counter unique - checking the whole list
            # against the pre-call set alone would still write every in-batch
            # duplicate.
            new = []
            for d in dropped:
                if d not in self._oos_seen:
                    self._oos_seen.add(d)
                    new.append(d)
            if not new:
                return
            self.out_of_scope_total += len(new)
            with open(self.oos_file, "a") as f:
                for d in new:
                    f.write(d + "\n")
            emit("blocked", count=len(new), examples=[d[:200] for d in new[:5]])
            _file_event(self.oos_file, "append", len(new))


_STDIN_SCOPE: Optional[str] = None


def _load_scope(path: str) -> ScopeGuard:
    """'-' reads the scope from stdin once (bugbro_agent.py passes it that way so
    there is no file on disk that could be edited while a job starts)."""
    global _STDIN_SCOPE
    if path == "-":
        if _STDIN_SCOPE is None:
            _STDIN_SCOPE = sys.stdin.read()
        return ScopeGuard.from_text(_STDIN_SCOPE, "<stdin>")
    return ScopeGuard.from_file(path)


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def sanitize_name(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]", "_", name)


def host_of(url: str) -> str:
    """The host a URL really connects to, or "" when the URL is ambiguous.

    The old hand-rolled split took the text after '@' as the host, so
    'http://127.0.0.1:8000?@app.example.com/x.js' looked in scope while every
    HTTP client connects to 127.0.0.1. A hostile target can plant such URLs in
    robots.txt, sitemaps or JS. Now the same strict parser as the scope guard
    is used, and URLs with credentials, backslashes or spaces count as
    out of scope."""
    if "://" not in url:
        return url.split("/")[0].split(":")[0]
    try:
        return _strict_parse_url(url)[1]
    except ValueError:
        return ""


def randstr(n: int = 12) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


_URL_LINE_RE = re.compile(r"^https?://\S+$")


def clean_urls(lines: Iterable[str]) -> list[str]:
    """Keep only lines that ARE a URL, not lines that merely CONTAIN one.

    This is the general-case fix for the findomain/katana-style banner-
    pollution bug: bug.sh (and this script's own first draft) trusted any
    line matching a URL-ish regex as real data, so a progress line like
    '[*] Scanning 0/1: http://target:8080' got counted as a discovered URL
    just because a URL substring happened to be in it.
    """
    return [ln.strip() for ln in lines if _URL_LINE_RE.match(ln.strip())]


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [ln.strip() for ln in path.read_text(errors="ignore").splitlines() if ln.strip()]


def write_lines(path: Path, lines: Iterable[str]) -> None:
    lines = list(lines)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + ("\n" if lines else ""))
    _file_event(path, "write", len(lines))


def append_lines(path: Path, lines: Iterable[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(path, "a") as f:
        for ln in lines:
            f.write(ln + "\n")
            n += 1
    _file_event(path, "append", n)


# ============================================================================
# CRITICAL FIX: real scope guard
# ============================================================================

def in_scope(host: str, apex: str) -> bool:
    """True only if host IS apex or a real subdomain of apex."""
    host = (host or "").strip().lower().rstrip(".")
    apex = (apex or "").strip().lower().rstrip(".")
    if not host or not apex:
        return False
    return host == apex or host.endswith("." + apex)


def scope_filter(ctx: Ctx, lines: list[str], traffic: bool = False) -> tuple[list[str], list[str]]:
    """Split lines (URLs or bare hosts) into (in_scope, out_of_scope).

    traffic=False checks names only (fast; for lists of data). traffic=True is
    for lists about to be handed to a tool that will contact them: with a
    scope file it also resolves each host and drops private/internal or
    unresolvable ones."""
    keep, drop = [], []
    check = ctx.in_scope
    if traffic and ctx.guard is not None:
        names = [host_of(ln) if "://" in ln else ln for ln in lines]
        ctx.guard.prefetch(n for n in names if ctx.in_scope(n))  # resolve each distinct host once, in parallel
        check = ctx.traffic_ok
    for ln in lines:
        h = host_of(ln) if "://" in ln else ln
        ok_ = check(h)
        if ok_ and traffic and "://" in ln and ctx.ports_limited():
            try:
                ok_ = ctx.port_ok(_strict_parse_url(ln)[2])
            except ValueError:
                ok_ = False
        (keep if ok_ else drop).append(ln)
    ctx.record_oos(drop)
    return keep, drop


# ============================================================================
# HIGH FIX: real process runner - real timeouts, real failure detection,
# never raises / never kills the whole run.
# ============================================================================

# Every Popen this script starts is tracked here for as long as it's alive,
# regardless of which thread started it (a step may fan out its own
# per-host checks across ctx.args.concurrency worker threads). This lets
# step_timeout_guard() actually kill whatever a hung step left running
# instead of just abandoning the step's thread - previously, a step-level
# timeout gave up waiting on the thread but never touched its subprocess,
# so a hung tool kept running (and sending real traffic) indefinitely.
_ACTIVE_PROCS_LOCK = threading.Lock()
_ACTIVE_PROCS: set[subprocess.Popen] = set()


def _track_proc(p: subprocess.Popen) -> None:
    with _ACTIVE_PROCS_LOCK:
        _ACTIVE_PROCS.add(p)


def _untrack_proc(p: subprocess.Popen) -> None:
    with _ACTIVE_PROCS_LOCK:
        _ACTIVE_PROCS.discard(p)


def _kill_all_tracked(reason: str) -> int:
    """Verified-kill every still-registered subprocess. Called when a step's
    own wall-clock budget is exceeded and its thread is being abandoned -
    without this, abandoning the thread used to leave its subprocess(es)
    running in the background with nothing left to ever kill them."""
    with _ACTIVE_PROCS_LOCK:
        procs = list(_ACTIVE_PROCS)
    for p in procs:
        if p.poll() is None:
            warn(f"{reason}: force-killing still-running subprocess (pid {p.pid})")
            kill_proc_tree(p, f"pid-{p.pid}")
        _untrack_proc(p)
    return len(procs)


def run_capture(cmd: list[str], timeout: Optional[int] = None,
                 cwd: Optional[Path] = None, input_text: Optional[str] = None) -> RunResult:
    name = cmd[0] if cmd else "?"
    # Don't spawn a new subprocess for a step that has already been cancelled by
    # the step-timeout guard (a queued task picked up after _kill_all_tracked()
    # would otherwise start a tool that nothing is left to kill).
    if _cancelled():
        return RunResult(name, 124, "", "cancelled: step timeout exceeded", 0.0, True)
    start = time.time()
    cid = _cmd_start(cmd, input_text)
    try:
        proc = subprocess.Popen(
            cmd, cwd=str(cwd) if cwd else None,
            stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, start_new_session=True,
        )
    except FileNotFoundError:
        _cmd_end(cid, name, 127, 0.0, "", f"{name}: command not found", False)
        return RunResult(name, 127, "", f"{name}: command not found", 0.0, False)
    except Exception as e:
        _cmd_end(cid, name, 1, 0.0, "", f"{name}: failed to start ({e})", False)
        return RunResult(name, 1, "", f"{name}: failed to start ({e})", 0.0, False)

    _track_proc(proc)
    timed_out = False
    try:
        out, errt = proc.communicate(input=input_text, timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        out, errt = kill_proc_tree(proc, name)
    finally:
        _untrack_proc(proc)
    elapsed = time.time() - start
    rc = 124 if timed_out else proc.returncode
    res = RunResult(name, rc, strip_ansi(out or ""), strip_ansi(errt or ""), elapsed, timed_out)
    _cmd_end(cid, name, rc, elapsed, res.stdout, res.stderr, timed_out)
    return res


def kill_proc_tree(proc: "subprocess.Popen", name: str = "?") -> tuple[str, str]:
    """Terminate a timed-out subprocess and VERIFY it actually died.

    A tool that caught/ignored SIGTERM (observed live: a nuclei run kept
    executing against a real target for 7+ minutes after this function's
    previous version believed it had been killed) must never be assumed
    dead just because killpg()/communicate() didn't raise - each step is
    polled for and escalated until the OS confirms the process is gone.
    """
    def alive() -> bool:
        return proc.poll() is None

    # Step 1: SIGTERM the whole process group, give it a few seconds.
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        pass
    for _ in range(10):
        if not alive():
            break
        time.sleep(0.5)

    # Step 2: still alive -> SIGKILL, both the group and the process
    # directly (belt-and-suspenders - killpg alone was once observed to
    # silently fail to reach the child while reporting no error).
    if alive():
        for sig in (signal.SIGKILL,):
            try:
                os.killpg(os.getpgid(proc.pid), sig)
            except (ProcessLookupError, PermissionError):
                pass
        try:
            proc.kill()
        except Exception:
            pass
        for _ in range(10):
            if not alive():
                break
            time.sleep(0.5)

    if alive():
        warn(f"{name}: could not confirm the timed-out process actually terminated "
             f"(pid {proc.pid}) - it may still be running and sending traffic; check manually")

    try:
        out, errt = proc.communicate(timeout=5)
    except Exception:
        out, errt = "", "timed out; kill signal sent (see warning above for confirmation status)"
    return out, errt


def run_capture_tracked(cmd: list[str], timeout: Optional[int] = None,
                         cwd: Optional[Path] = None,
                         progress_path: Optional[Path] = None,
                         progress_interval: int = 60) -> RunResult:
    """Like run_capture(), but for a single long-running call across many
    targets (e.g. nuclei over hundreds of hosts) that would otherwise run
    silently for hours with zero visibility until it finishes or times out
    (observed live: a 3-hour nuclei run against Tesla gave no signal at all
    of whether it was progressing or stuck beyond watching its CPU time).

    stdout/stderr go to real (unlinked) temp files instead of pipes, so they
    can be read incrementally without racing communicate(); if progress_path
    is given, a '<elapsed>s, N output line(s) so far' snapshot is appended to
    it every progress_interval seconds while the process is still alive.
    """
    name = cmd[0] if cmd else "?"
    if _cancelled():
        return RunResult(name, 124, "", "cancelled: step timeout exceeded", 0.0, True)
    start = time.time()
    cid = _cmd_start(cmd)
    try:
        out_tmp = tempfile.TemporaryFile(mode="w+")
        err_tmp = tempfile.TemporaryFile(mode="w+")
        proc = subprocess.Popen(
            cmd, cwd=str(cwd) if cwd else None,
            stdin=subprocess.DEVNULL, stdout=out_tmp, stderr=err_tmp,
            text=True, start_new_session=True,
        )
    except FileNotFoundError:
        _cmd_end(cid, name, 127, 0.0, "", f"{name}: command not found", False)
        return RunResult(name, 127, "", f"{name}: command not found", 0.0, False)
    except Exception as e:
        _cmd_end(cid, name, 1, 0.0, "", f"{name}: failed to start ({e})", False)
        return RunResult(name, 1, "", f"{name}: failed to start ({e})", 0.0, False)

    _track_proc(proc)
    timed_out = False
    last_snapshot = start
    while True:
        if proc.poll() is not None:
            break
        now = time.time()
        if timeout is not None and (now - start) >= timeout:
            timed_out = True
            break
        if progress_path is not None and (now - last_snapshot) >= progress_interval:
            last_snapshot = now
            try:
                out_tmp.flush()
                out_tmp.seek(0)
                n_lines = sum(1 for _ in out_tmp)
                out_tmp.seek(0, 2)
                with open(progress_path, "a") as pf:
                    pf.write(f"[{ts()}] {name}: still running, {int(now - start)}s elapsed, "
                             f"{n_lines} output line(s) so far\n")
            except Exception:
                pass
        time.sleep(min(2, progress_interval))

    if timed_out:
        # kill_proc_tree()'s own communicate(timeout=5) just waits for exit
        # here (stdout/stderr are real files, not pipes, so it has nothing
        # to read) - the actual output is read from out_tmp/err_tmp below.
        kill_proc_tree(proc, name)
    else:
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
    _untrack_proc(proc)

    try:
        out_tmp.flush()
        out_tmp.seek(0)
        out = out_tmp.read()
    except Exception:
        out = ""
    try:
        err_tmp.flush()
        err_tmp.seek(0)
        errt = err_tmp.read()
    except Exception:
        errt = ""
    for f in (out_tmp, err_tmp):
        try:
            f.close()
        except Exception:
            pass

    elapsed = time.time() - start
    rc = 124 if timed_out else (proc.returncode if proc.returncode is not None else 1)
    res = RunResult(name, rc, strip_ansi(out or ""), strip_ansi(errt or ""), elapsed, timed_out)
    _cmd_end(cid, name, rc, elapsed, res.stdout, res.stderr, timed_out)
    return res


def pipe_capture(producer_cmd: list[str], consumer_cmd: list[str],
                  timeout: Optional[int] = None, cwd: Optional[Path] = None) -> RunResult:
    """Run producer_cmd | consumer_cmd without a shell."""
    if _cancelled():
        return RunResult(consumer_cmd[0] if consumer_cmd else "?", 124, "",
                         "cancelled: step timeout exceeded", 0.0, True)
    start = time.time()
    cid = _cmd_start(consumer_cmd, display=f"{_cmd_text(producer_cmd)} | {_cmd_text(consumer_cmd)}")
    try:
        p1 = subprocess.Popen(producer_cmd, cwd=str(cwd) if cwd else None,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               text=True, start_new_session=True)
        p2 = subprocess.Popen(consumer_cmd, cwd=str(cwd) if cwd else None,
                               stdin=p1.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, start_new_session=True)
        if p1.stdout:
            p1.stdout.close()
    except FileNotFoundError as e:
        _cmd_end(cid, consumer_cmd[0], 127, 0.0, "", str(e), False)
        return RunResult(consumer_cmd[0], 127, "", str(e), 0.0, False)
    _track_proc(p1)
    _track_proc(p2)
    timed_out = False
    try:
        out, errt = p2.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        kill_proc_tree(p1, producer_cmd[0])
        out, errt = kill_proc_tree(p2, consumer_cmd[0])
    finally:
        _untrack_proc(p1)
        _untrack_proc(p2)
    p1.wait(timeout=5) if not timed_out else None
    elapsed = time.time() - start
    rc = 124 if timed_out else p2.returncode
    res = RunResult(consumer_cmd[0], rc, strip_ansi(out or ""), strip_ansi(errt or ""), elapsed, timed_out)
    _cmd_end(cid, consumer_cmd[0], rc, elapsed, res.stdout, res.stderr, timed_out)
    return res


# Known banner / progress-narration lines that some tools print to stdout
# with no "-silent"/"-q" equivalent strong enough to suppress them fully.
# These are stripped before anything downstream counts "lines == results".
_BANNER_PATTERNS: dict[str, list[re.Pattern]] = {
    "findomain": [re.compile(r"^(target|searching|the subdomain|resolving|enumerating)\b", re.I)],
    "naabu": [re.compile(r"^(projectdiscovery|_+$|\s*/.*\\.*$)", re.I)],
    "rustscan": [re.compile(r"^(real quick scanner|fastest sock|rustscan)\b", re.I)],
}


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def clean_tool_lines(tool: str, text: str) -> list[str]:
    patterns = _BANNER_PATTERNS.get(tool, [])
    out = []
    for ln in strip_ansi(text).splitlines():
        s = ln.strip()
        if not s:
            continue
        if any(p.search(s) for p in patterns):
            continue
        out.append(s)
    return out


# A per-step cancellation token, propagated to every worker thread (the step's
# own thread AND any ThreadPoolExecutor it spawns via make_pool()) through the
# executor initializer. Without it, _kill_all_tracked() only ever stopped
# subprocess-based steps; the pure-Python http_fetch steps (CORS, NoSQLi,
# traversal, cache, enrichment/deep-secret fetches, open-redirect) spawn no
# subprocess, so a step-timeout left their worker threads issuing real HTTP
# requests in the background AND writing files / mutating ctx AFTER the step was
# already recorded TIMEOUT and the next step had begun. Each step gets a FRESH
# token; a timed-out step's token stays set forever (its own threads keep seeing
# it and bail out), while the next step's workers are created with a new, unset
# token - so cancelling one step never cancels the next, and a later step never
# un-cancels an abandoned one.
_worker_tok = threading.local()


def _init_worker_token(token) -> None:
    _worker_tok.cancel = token


def _current_token():
    return getattr(_worker_tok, "cancel", None)


def _cancelled() -> bool:
    tok = _current_token()
    return tok is not None and tok.is_set()


def make_pool(max_workers: int) -> cf.ThreadPoolExecutor:
    """A ThreadPoolExecutor whose workers inherit the current step's cancel
    token, so http_fetch() short-circuits inside them the instant the step's
    wall-clock budget is blown (instead of running on in the background)."""
    tok = _current_token()
    if tok is not None:
        return cf.ThreadPoolExecutor(max_workers=max_workers,
                                     initializer=_init_worker_token, initargs=(tok,))
    return cf.ThreadPoolExecutor(max_workers=max_workers)


def step_timeout_guard(fn: Callable, timeout: int, *a, **kw):
    """Run a step function with a hard wall-clock timeout so one slow step
    can't eat the whole run (example.com's 10-minute subfinder pass).

    Three things that must all hold for "hard" to actually mean hard, found
    only by tracing real runs that ran past their budget:
      1. `with ThreadPoolExecutor(...) as ex:` calls shutdown(wait=True) on
         exit - so even after catching TimeoutError here, returning from
         this function used to block until the abandoned thread *actually*
         finished on its own, which defeats the entire point of a wall-clock
         cap. shutdown(wait=False) lets this function return the instant we
         decide to give up, instead of silently re-waiting for the same
         thing we just timed out on.
      2. Giving up on the thread doesn't touch whatever subprocess it
         started - _kill_all_tracked() verified-kills it instead of leaving
         it running in the background with nothing left to stop it.
      3. ...and the steps that start NO subprocess (pure http_fetch over a
         thread pool) are stopped too: the step runs inside this guard's own
         worker, which carries a cancel token; setting the token makes every
         in-flight/queued http_fetch for this step return immediately, and
         make_pool() hands that same token to the step's nested pools.
    """
    token = threading.Event()
    ex = cf.ThreadPoolExecutor(max_workers=1, initializer=_init_worker_token, initargs=(token,))
    fut = ex.submit(fn, *a, **kw)
    try:
        result = fut.result(timeout=timeout)
        ex.shutdown(wait=False)
        return result, False
    except cf.TimeoutError:
        token.set()   # stop this step's pure-Python http_fetch workers
        _kill_all_tracked(f"{getattr(fn, '__name__', 'step')} exceeded {timeout}s step-timeout")
        ex.shutdown(wait=False)
        return None, True


# ============================================================================
# HTTP helper (no shell curl calls needed for the active-probe steps -
# also makes scope-checking and redirect-following explicit and auditable)
# ============================================================================

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class _ScopeRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects, but only to in-scope hosts. A 3xx that points at an
    out-of-scope host is NOT followed (urllib returns the 3xx response as-is),
    so the apex's own robots/sitemap/openapi probes can never be bounced into
    issuing a request to an out-of-scope host - the invariant the rest of the
    pipeline relies on: 'out-of-scope hosts are never requested'."""

    def __init__(self, scope_check):
        super().__init__()
        self._scope_check = scope_check

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # newurl is already absolute here (urllib urljoin's it before this call)
        if not self._scope_check(host_of(newurl)):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# With --scope-file, every urllib connection bugbro.py makes goes through the
# guard at connect time: the URL's host is checked (with DNS), and the socket
# is opened to that exact checked IP. This also covers redirect hops and any
# caller that forgot to pass scope_check. Through an HTTP(S) proxy the name is
# still checked, but the proxy does its own DNS, so the IP cannot be pinned.
_PIN_GUARD: Optional[ScopeGuard] = None


def set_pin_guard(guard: Optional[ScopeGuard]) -> None:
    global _PIN_GUARD
    _PIN_GUARD = guard


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, *, pinned_ip: str, **kw):
        super().__init__(host, **kw)
        self._pinned_ip = pinned_ip

    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, *, pinned_ip: str, **kw):
        super().__init__(host, **kw)
        self._pinned_ip = pinned_ip

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _guarded_conn_class(req, pinned_cls, plain_cls):
    target = host_of(req.full_url)
    if not target:
        raise urllib.error.URLError(f"refused by scope guard: ambiguous URL {req.full_url!r}")
    d = _PIN_GUARD.check_host(target, resolve=True)
    if not d.allowed:
        raise urllib.error.URLError(f"refused by scope guard: {target}: {d.reason}")
    try:
        port = _strict_parse_url(req.full_url)[2]
    except ValueError:
        raise urllib.error.URLError(f"refused by scope guard: ambiguous URL {req.full_url!r}") from None
    if not _PIN_GUARD.port_allowed(port):
        raise urllib.error.URLError(f"refused by scope guard: port {port} is not allowed "
                                    f"(ports = {_PIN_GUARD.ports_text()})")
    if host_of("http://" + req.host) != target:  # going through a proxy
        return plain_cls
    ip = next((a for a in d.ips if ":" not in a), d.ips[0] if d.ips else None)
    if ip is None:
        raise urllib.error.URLError(f"refused by scope guard: {target}: no verified address")
    return functools.partial(pinned_cls, pinned_ip=ip)


class _GuardedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_guarded_conn_class(req, _PinnedHTTPConnection, http.client.HTTPConnection), req)


class _GuardedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_guarded_conn_class(req, _PinnedHTTPSConnection, http.client.HTTPSConnection), req,
                            context=self._context)


_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE


@dataclass
class Fetch:
    status: int
    headers: dict
    body: bytes
    error: Optional[str] = None


# Third-party data sources that passive steps may query even with --scope-file.
# They are not the target, so they bypass the scope guard - and nothing else may.
PASSIVE_SOURCES = {"crt.sh"}


# ---------------------------------------------------------------------------
# Politeness for every request Bugbro makes ITSELF (CORS, NoSQLi, traversal, redirect,
# cache, JS HEAD, the brain, ...). External tools get --rate-limit / --delay flags.
#
#  * Rate gate: a token bucket (burst 1) with a global rate (--rate-limit) and a per-host
#    rate (--host-rate-limit, default 10/s). Hosts that answered 403/429 in the 04_visual
#    profile, or sit behind a WAF/CDN, get half the per-host rate.
#  * Retry-After: the first 429 (or 503 + Retry-After) puts the host in a cool-down for
#    that many seconds (30 s without the header); requests during it fail at once without
#    being sent. A second one, or a Retry-After over 5 minutes, pauses the host for the run.
#  * Network errors: --max-host-errors errors in a row (timeouts, refused, reset, DNS) pause
#    the host for the run, like nuclei's -mhe. Every pause is reported.
# ---------------------------------------------------------------------------
MAX_COOLDOWN = 300
DEFAULT_COOLDOWN = 30
COOLDOWN_WAIT_MAX = 60  # a cool-down this short is waited out instead of dropping the request
_DROPPED: dict = {}     # step tag -> requests not sent because their host was paused / cooling down
_HOST_HEALTH: dict = {}
_HEALTH_LOCK = threading.Lock()
# Errors Bugbro itself produces without touching the network (exact prefixes). A real
# "[Errno 61] Connection refused" is a network error and counts toward --max-host-errors.
_NOT_NETWORK_ERRORS = ("refused: ", "refused by scope guard", "<urlopen error refused by scope guard",
                       "cancelled: ", "host paused", "cooling down", "not a fetchable", "not an allowed")


class _RateGate:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.global_rate: Optional[float] = None
        self.host_rate: Optional[float] = None
        self.max_errors = 5
        self.slow_hosts: set = set()
        self.next_global = 0.0
        self.next_host: dict = {}
        self.cooldown: dict = {}

    def configure(self, global_rate: Optional[float], host_rate: Optional[float], max_errors: int) -> None:
        with self.lock:
            self.global_rate = float(global_rate) if global_rate else None
            self.host_rate = float(host_rate) if host_rate else None
            self.max_errors = max(1, int(max_errors))

    def per_host(self, host: str) -> Optional[float]:
        r = self.host_rate or self.global_rate
        return r / 2 if r and host in self.slow_hosts else r

    def take(self, host: str) -> Optional[str]:
        """Wait for this host's next slot. A short Retry-After cool-down is waited out (the request
        is still sent, later); a long one returns a reason instead."""
        while True:
            with self.lock:
                now = time.monotonic()
                left = self.cooldown.get(host, 0) - now
            if left <= 0:
                break
            if left > COOLDOWN_WAIT_MAX:
                return f"cooling down after Retry-After ({left:.0f}s left)"
            if _cancelled():
                return "cancelled: step timeout exceeded"
            time.sleep(min(left, 1.0))
        with self.lock:
            now = time.monotonic()
            t = now
            if self.global_rate:
                t = max(t, self.next_global)
                self.next_global = t + 1.0 / self.global_rate
            hr = self.per_host(host)
            if hr:
                t = max(t, self.next_host.get(host, 0.0))
                self.next_host[host] = t + 1.0 / hr
        if t > now:
            time.sleep(t - now)
        return None


_GATE = _RateGate()


def host_paused(host: str) -> Optional[str]:
    with _HEALTH_LOCK:
        return (_HOST_HEALTH.get(host) or {}).get("paused")


def _retry_after_seconds(value: Optional[str]) -> int:
    """Seconds from a Retry-After header (target data: never trust its shape). Plain ASCII digits
    (at most 6) or an HTTP-date; anything else, or anything odd, means the default cool-down."""
    try:
        v = str(value or "").strip()
        if not v:
            return DEFAULT_COOLDOWN
        if re.fullmatch(r"[0-9]{1,6}", v):
            return min(int(v), 86400)
        from email.utils import parsedate_to_datetime
        return max(0, min(86400, int(parsedate_to_datetime(v).timestamp() - time.time())))
    except Exception:  # noqa: BLE001 - superscript digits, huge numbers, bad dates ...
        return DEFAULT_COOLDOWN


def _note_health(host: str, f: "Fetch") -> None:
    ra = next((str(v) for k, v in (f.headers or {}).items() if str(k).lower() == "retry-after"), None)
    newly = cooling = None
    with _HEALTH_LOCK:
        h = _HOST_HEALTH.setdefault(host, {"errors": 0, "pushback": 0, "paused": None})
        if h["paused"]:
            return
        if f.status == 429 or (ra and f.status in (429, 503)):
            h["pushback"] += 1
            secs = _retry_after_seconds(ra)
            label = f"HTTP {f.status}" + (f", Retry-After {ra[:20]}" if ra else "")
            if h["pushback"] >= 2 or secs > MAX_COOLDOWN:
                h["paused"] = newly = label + ("" if h["pushback"] < 2 else " (again)")
            else:
                cooling = (label, secs)
        elif f.status == 0 and f.error and not any(f.error.lower().startswith(x) for x in _NOT_NETWORK_ERRORS):
            h["errors"] += 1
            if h["errors"] >= _GATE.max_errors:
                h["paused"] = newly = f"{h['errors']} network errors in a row (last: {f.error[:80]})"
        elif f.status:
            h["errors"] = 0
    if cooling:
        with _GATE.lock:
            _GATE.cooldown[host] = time.monotonic() + cooling[1]
        emit("host_cooldown", host=host, reason=cooling[0], secs=cooling[1])
        if not EVENTS:
            warn(f"{host}: {cooling[0]}; waiting {cooling[1]}s before the next request to it")
    if newly:
        emit("host_paused", host=host, reason=newly)
        if not EVENTS:
            warn(f"{host}: paused for the rest of this run ({newly})")


def refresh_host_hints(ctx: "Ctx") -> None:
    """Hosts that answered 403/429 in the 04_visual profile, or sit behind a WAF/CDN,
    get half the per-host rate (read before every step, so new profiles count)."""
    slow = set(h for h, t in brain.collect_host_tags(ctx.workdir).items() if "waf" in t)
    for url, _rest, items in brain._profile_lines(brain.Facts(ctx.workdir)):
        if items & {"403", "429"}:
            slow.add(host_of(url))
    with _GATE.lock:
        _GATE.slow_hosts = slow


def reset_host_state() -> None:
    """Forget pauses, cool-downs and rate slots (a new run, or a test)."""
    with _HEALTH_LOCK:
        _HOST_HEALTH.clear()
    with _GATE.lock:
        _GATE.cooldown.clear()
        _GATE.next_host.clear()
        _GATE.next_global = 0.0
        _GATE.slow_hosts = set()


def paused_hosts() -> dict:
    with _HEALTH_LOCK:
        return {h: v["paused"] for h, v in _HOST_HEALTH.items() if v.get("paused")}


def tool_rate(ctx: "Ctx") -> Optional[float]:
    """Requests/second to hand to external tools: only when --rate-limit was given."""
    return float(ctx.args.rate_limit) if getattr(ctx.args, "rate_limit", None) else None


def save_host_health(ctx: "Ctx") -> None:
    with _HEALTH_LOCK:
        data = {h: v for h, v in _HOST_HEALTH.items() if v.get("paused") or v.get("errors") or v.get("pushback")}
    if data:
        ctx.path("host_health.json").write_text(json.dumps(data, indent=2))


def _merge_headers(items) -> dict:
    """Keep every value of a repeated header (WWW-Authenticate: Negotiate + NTLM), joined
    with ', ', instead of only the last one."""
    out: dict = {}
    for k, v in items:
        out[k] = f"{out[k]}, {v}" if k in out else v
    return out


def http_fetch(url: str, method: str = "GET", headers: Optional[dict] = None,
                data: Optional[bytes] = None, timeout: int = 10,
                allow_redirects: bool = False, max_body: int = 2_000_000,
                scope_check: Optional[Callable[[str], bool]] = None,
                passive_source: bool = False) -> Fetch:
    t0 = time.time()
    host = host_of(url) if isinstance(url, str) and not passive_source and "://" in url else ""
    paused = host_paused(host) if host else None
    if paused:
        f = Fetch(0, {}, b"", error=f"host paused for this run: {paused}")
        _DROPPED[_CUR_STEP] = _DROPPED.get(_CUR_STEP, 0) + 1
    else:
        waiting = _GATE.take(host) if host and not _cancelled() else None
        if waiting:
            f = Fetch(0, {}, b"", error=waiting)
            if waiting.startswith("cooling down"):
                _DROPPED[_CUR_STEP] = _DROPPED.get(_CUR_STEP, 0) + 1
        else:
            f = _http_fetch(url, method, headers, data, timeout, allow_redirects, max_body, scope_check, passive_source)
            if host:
                _note_health(host, f)
    if EVENTS:
        key = _CUR_STEP or "-"
        with _EVT_LOCK:
            seen = _HTTP_SEEN[key] = _HTTP_SEEN.get(key, 0) + 1
        if seen <= HTTP_EVENTS_PER_STEP:
            emit("http", method=method, url=str(url)[:300], status=f.status, ms=int((time.time() - t0) * 1000),
                 bytes=len(f.body or b""), err=(f.error or "")[:200] or None)
    return f


def _http_fetch(url: str, method: str = "GET", headers: Optional[dict] = None,
                data: Optional[bytes] = None, timeout: int = 10,
                allow_redirects: bool = False, max_body: int = 2_000_000,
                scope_check: Optional[Callable[[str], bool]] = None,
                passive_source: bool = False) -> Fetch:
    # Honour the current step's wall-clock budget: once step_timeout_guard() has
    # cancelled this step, every remaining fetch returns at once instead of
    # continuing to hit the target from an abandoned background thread.
    if _cancelled():
        return Fetch(0, {}, b"", error="cancelled: step timeout exceeded")
    # Defensive guard: a tool's progress/banner noise that leaked past
    # clean_tool_lines() (or stray junk from a regex extraction) must never
    # reach urllib as a "URL" - that raises an uncaught ValueError deep
    # inside urllib instead of a handled Fetch(error=...).
    if not isinstance(url, str) or not re.match(r"^https?://[^\s]+$", url):
        return Fetch(0, {}, b"", error=f"not a fetchable URL: {url!r}")
    # When a scope predicate is supplied, never even issue the initial request to
    # an out-of-scope host (and, below, never follow a redirect to one either).
    if scope_check is not None and not scope_check(host_of(url)):
        return Fetch(0, {}, b"", error=f"refused: out-of-scope host {host_of(url)!r}")
    hdrs = {"User-Agent": "bugscan/1.0 (authorized-recon)"}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    if passive_source:
        if host_of(url) not in PASSIVE_SOURCES or method != "GET" or allow_redirects:
            return Fetch(0, {}, b"", error=f"not an allowed passive data source request: {url!r}")
        handlers = [urllib.request.HTTPSHandler(context=_SSL_CTX)]
    elif _PIN_GUARD is not None:
        handlers = [_GuardedHTTPHandler(), _GuardedHTTPSHandler(context=_SSL_CTX)]
    else:
        handlers = [urllib.request.HTTPSHandler(context=_SSL_CTX)]
    if not allow_redirects:
        handlers.append(_NoRedirect())
    elif scope_check is not None:
        handlers.append(_ScopeRedirect(scope_check))
    opener = urllib.request.build_opener(*handlers)
    try:
        resp = opener.open(req, timeout=timeout)
        body = resp.read(max_body)
        return Fetch(resp.status, _merge_headers(resp.headers.items()), body)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(max_body)
        except Exception:
            body = b""
        return Fetch(e.code, _merge_headers((e.headers or {}).items()), body)
    except Exception as e:
        return Fetch(0, {}, b"", error=str(e))


# ============================================================================
# Secret / sensitive-data regex (ported 1:1 from bug.sh's patterns)
# ============================================================================

SECRET_PATTERNS: dict[str, re.Pattern] = {
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "aws_secret_key": re.compile(r"(?i)aws(.{0,20})?(secret|sk|access)?.{0,20}key[\"':=\s]{1,6}([A-Za-z0-9/+=]{40})"),
    "gcp_api_key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "slack_token": re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,48}"),
    "stripe_live_key": re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
    "github_pat": re.compile(r"gh[opsru]_[A-Za-z0-9]{36,250}"),
    "sendgrid_key": re.compile(r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"),
    "jwt_like": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,}\.[A-Za-z0-9._-]{10,}"),
    "s3_bucket_url": re.compile(r"https?://[a-z0-9.-]+\.s3\.amazonaws\.com[^\"\s]+|s3://[^\"\s]+"),
    "gcs_bucket_url": re.compile(r"https?://storage\.googleapis\.com/[^\"\s]+|gs://[^\"\s]+"),
    "azure_blob_url": re.compile(r"https?://[a-z0-9]{3,24}\.blob\.core\.windows\.net/[^\"\s]+"),
    "postgres_uri": re.compile(r"postgres(?:ql)?://[^\"\s]+"),
    "mongodb_uri": re.compile(r"mongodb(?:\+srv)?://[^\"\s]+"),
    "mysql_uri": re.compile(r"mysql://[^\"\s]+"),
    "amqp_uri": re.compile(r"amqp://[^\"\s]+"),
    "private_key_block": re.compile(
        r"-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----[\s\S]+?-----END (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----"
    ),
}

# These are *shape* matches, not confirmed secrets - they still need human
# triage, but at least they are now only ever taken from in-scope hosts.
LOW_CONFIDENCE = {"jwt_like", "gcp_api_key"}


def scan_secrets(text: str) -> dict[str, list[str]]:
    hits: dict[str, list[str]] = {}
    for name, pat in SECRET_PATTERNS.items():
        found = sorted(set(m if isinstance(m, str) else m[0] for m in pat.findall(text)))
        if found:
            hits[name] = found
    return hits


# ============================================================================
# Tool-name resolution: must match whatever tools_fixed.py *actually*
# installed, not bug.sh's old (wrong) assumptions.
#
# tools_fixed.py normalizes most Python-repo launchers to a clean, no-suffix
# command (paramspider, secretfinder, waymore, ...) via its PY_BIN dict -
# but that dict is itself missing entries for a few tools (jwt_tool, Corsy,
# LinkFinder), so *those* fall back to being installed with their raw
# script name, ".py" suffix included (confirmed live: jwt_tool.py, corsy.py,
# linkfinder.py). Rather than hardcode one assumption, try both forms so
# bugscan.py keeps working whichever way a given install normalized them.
# ============================================================================

BIN_CANDIDATES = {
    "paramspider": ["paramspider", "paramspider.py"],
    "corsy": ["corsy", "corsy.py"],
    "linkfinder": ["linkfinder", "linkfinder.py"],
    "jwt_tool": ["jwt_tool", "jwt_tool.py"],
    "secretfinder": ["secretfinder", "secretfinder.py", "SecretFinder.py"],
}


def resolve_bin(key: str) -> Optional[str]:
    for name in BIN_CANDIDATES[key]:
        if have(name):
            return name
    return None


# ============================================================================
# Steps
# ============================================================================

def step_nmap(ctx: Ctx) -> StepResult:
    t0 = time.time()
    out_dir = ctx.path("port_scanning", "placeholder").parent
    ips: list[str] = []
    if not ctx.in_scope(ctx.domain):
        return StepResult("nmap", "SKIP", time.time() - t0, detail=f"{ctx.domain} itself is not in scope")
    if ctx.guard is not None:  # scan exactly the addresses the guard approved (no second lookup)
        d = ctx.guard.check_host(ctx.domain, resolve=True)
        if not d.allowed:
            return StepResult("nmap", "SKIP", time.time() - t0, detail=f"{ctx.domain}: {d.reason}")
        ips = sorted(d.ips)
    else:
        try:
            infos = socket.getaddrinfo(ctx.domain, None)
            ips = sorted({i[4][0] for i in infos})
        except socket.gaierror as e:
            return StepResult("nmap", "FAIL", time.time() - t0, detail=f"DNS resolution failed: {e}")

    if not have("nmap"):
        return StepResult("nmap", "SKIP", time.time() - t0, detail="nmap not installed")

    targets_file = out_dir / "targets_ips.txt"
    write_lines(targets_file, ips)
    cmd = ["nmap", "-sV", "-sC", "-T4", "-Pn", "-oA", str(out_dir / "nmap_initial"),
           "-iL", str(targets_file)] if ips else \
          ["nmap", "-sV", "-sC", "-T4", "-Pn", "-oA", str(out_dir / "nmap_initial"), ctx.domain]
    if ctx.ports_limited():  # the scope file's hard 'ports =' limit
        cmd[1:1] = ["-p", ctx.guard.ports_text()]
    r = run_capture(cmd, timeout=ctx.tool_timeout(3))

    gnmap = out_dir / "nmap_initial.gnmap"
    text = gnmap.read_text(errors="ignore") if gnmap.exists() else ""
    full_text = text + "\n" + r.stdout + "\n" + r.stderr

    # HIGH FIX: a non-empty output file used to be treated as success even
    # when nmap itself reported it could not actually scan anything.
    fail_signatures = ["couldn't open a raw socket", "quitting!", "0 hosts up",
                        "failed to resolve", "note: host seems down"]
    hit = next((s for s in fail_signatures if s in full_text.lower()), None)
    ports_found = "open" in text.lower() or "Ports:" in text

    if r.timed_out:
        return StepResult("nmap", "TIMEOUT", time.time() - t0, detail="nmap exceeded timeout")
    if hit and not ports_found:
        return StepResult("nmap", "FAIL", time.time() - t0,
                           detail=f"nmap ran but reported a real failure: '{hit}'")
    if r.rc != 0 and not ports_found:
        return StepResult("nmap", "FAIL", time.time() - t0, detail=f"nmap exit code {r.rc}: {r.stderr[:200]}")
    return StepResult("nmap", "OK", time.time() - t0, detail=f"{len(ips)} IP(s) scanned")


def step_subdomains(ctx: Ctx) -> StepResult:
    t0 = time.time()
    # The apex itself is always in scope and should always be a candidate,
    # even on a private/intranet target with no public CT-log or passive-API
    # footprint (bug.sh relied entirely on external tools happening to
    # surface it, which silently fails the whole run on such targets).
    found: set[str] = {ctx.domain}
    notes = []
    # Hosts the program's scope names explicitly are known assets even when no
    # public source lists them (common for "+ api.company.com" style scopes).
    if ctx.guard is not None:
        listed = {r.value for r in ctx.guard.rules
                  if r.allow and r.kind == "host" and (r.value == ctx.domain or r.value.endswith("." + ctx.domain))}
        if listed:
            found.update(listed)
            notes.append(f"scope-file:+{len(listed)}")

    if have("subfinder"):
        r = run_capture(["subfinder", "-d", ctx.domain, "-all", "-silent"], timeout=ctx.tool_timeout())
        found.update(ln.strip().lower() for ln in r.stdout.splitlines() if ln.strip())
        notes.append(f"subfinder:{'ok' if r.ok else 'fail'}")
    else:
        notes.append("subfinder:missing")

    if have("findomain"):
        # -q suppresses findomain's own progress narration (the bug.sh
        # "subdomain count = 18 when real count = 0" bug came from not
        # using this flag).
        r = run_capture(["findomain", "-t", ctx.domain, "-q"], timeout=ctx.tool_timeout())
        for ln in clean_tool_lines("findomain", r.stdout):
            found.add(ln.lower())
        notes.append(f"findomain:{'ok' if r.ok else 'fail'}")
    else:
        notes.append("findomain:missing")

    if have("assetfinder"):
        r = run_capture(["assetfinder", "--subs-only", ctx.domain], timeout=ctx.tool_timeout())
        found.update(ln.strip().lower() for ln in r.stdout.splitlines() if ln.strip())
        notes.append(f"assetfinder:{'ok' if r.ok else 'fail'}")
    else:
        notes.append("assetfinder:missing")

    # crt.sh passive certificate transparency lookup (no API key needed).
    # crt.sh returns one big JSON array; for a large domain its full body is well
    # over the default 2 MB cap, and a truncated array fails json.loads() wholesale
    # (silently losing EVERY crt.sh subdomain - the opposite of what this primary
    # passive source is here for, and exactly on the large targets it matters most
    # for). Read up to a generous bound instead, and give it a little longer.
    # crt.sh is often slow or briefly down (502/timeouts): try twice, the second time with more patience.
    for crt_timeout in (30, 60):
        fetch = http_fetch(f"https://crt.sh/?q=%25.{ctx.domain}&output=json", timeout=crt_timeout,
                           max_body=64_000_000, passive_source=True)
        if fetch.status == 200 and fetch.body:
            break
    if fetch.status == 200 and fetch.body:
        try:
            for row in json.loads(fetch.body):
                name = row.get("name_value", "")
                for n in name.split("\n"):
                    n = n.strip().lower().lstrip("*.")
                    if n:
                        found.add(n)
            notes.append("crt.sh:ok")
        except Exception:
            notes.append("crt.sh:parse-error")
    else:
        notes.append(f"crt.sh:fail ({fetch.status or (fetch.error or 'no data')[:60]})")

    cleaned = sorted({h for h in found if ctx.in_scope(h)})
    dropped = sorted(found - set(cleaned))
    ctx.record_oos([f"subdomain-enum: {d} (not under {ctx.domain})" for d in dropped])

    write_lines(ctx.path("subdomains", "all_candidates.txt"), sorted(found))
    write_lines(ctx.path("subdomains", "cleaned_subdomains.txt"), cleaned)

    if not cleaned:
        return StepResult("subdomain-enum", "FAIL", time.time() - t0,
                           detail="no in-scope subdomains found; " + ", ".join(notes))
    return StepResult("subdomain-enum", "OK", time.time() - t0,
                       count=len(cleaned), detail=", ".join(notes))


def step_liveness(ctx: Ctx) -> StepResult:
    t0 = time.time()
    cleaned = read_lines(ctx.path("subdomains", "cleaned_subdomains.txt"))
    if not cleaned:
        return StepResult("liveness", "SKIP", time.time() - t0, detail="no subdomains to probe")
    # Gateway: from here on hosts get real traffic, so check where they resolve.
    cleaned, _ = scope_filter(ctx, cleaned, traffic=True)
    if not cleaned:
        return StepResult("liveness", "SKIP", time.time() - t0, detail="no subdomain passed the traffic check")

    alive: set[str] = set()
    httpx_bin = "httpx" if have("httpx") else ("httpx-toolkit" if have("httpx-toolkit") else None)
    ports = "80,8080,8000,8888,443,8443,9000,9080,9090,9443"
    if ctx.ports_limited():
        allowed = [p for p in ports.split(",") if ctx.port_ok(int(p))]
        if not allowed:
            return StepResult("liveness", "SKIP", time.time() - t0,
                              detail=f"none of the probe ports are allowed (ports = {ctx.guard.ports_text()})")
        ports = ",".join(allowed)

    if httpx_bin:
        cmd = [httpx_bin, "-silent", "-ports", ports]
        if httpx_bin == "httpx":
            cmd += ["-threads", str(ctx.args.httpx_threads)]
        if ctx.args.rate_limit:
            cmd += ["-rl", str(ctx.args.rate_limit)]
        r = run_capture(cmd, timeout=ctx.tool_timeout(), input_text="\n".join(cleaned))
        for ln in r.stdout.splitlines():
            ln = ln.strip()
            if ln:
                alive.add(ln)
    else:
        warn("neither httpx nor httpx-toolkit found; falling back to a plain TCP/HTTP check")
        for h in cleaned:
            for scheme, port in (("https", 443), ("http", 80)):
                if not ctx.port_ok(port):
                    continue
                f = http_fetch(f"{scheme}://{h}", timeout=5, allow_redirects=False)
                if f.status and f.status != 0:
                    alive.add(f"{scheme}://{h}")
                    break

    if have("httprobe"):
        r = run_capture(["httprobe", "-p", ports], timeout=ctx.tool_timeout(), input_text="\n".join(cleaned))
        for ln in r.stdout.splitlines():
            ln = ln.strip()
            if ln:
                alive.add(ln)

    write_lines(ctx.path("subdomains", "subdomains_alive.txt"), sorted(alive))
    if not alive:
        return StepResult("liveness", "FAIL", time.time() - t0, detail="nothing responded")
    return StepResult("liveness", "OK", time.time() - t0, count=len(alive))


def step_profile_visual(ctx: Ctx) -> StepResult:
    t0 = time.time()
    alive_file = ctx.path("subdomains", "subdomains_alive.txt")
    alive = read_lines(alive_file)
    notes = []

    if have("puredns"):
        cleaned_file = ctx.path("subdomains", "cleaned_subdomains.txt")
        r = run_capture(["puredns", "resolve", str(cleaned_file)], timeout=ctx.tool_timeout())
        write_lines(ctx.path("subdomains", "resolved.txt"), r.stdout.splitlines())
        notes.append("puredns:ok" if r.ok else "puredns:fail")
    else:
        notes.append("puredns:missing")

    httpx_bin = "httpx" if have("httpx") else ("httpx-toolkit" if have("httpx-toolkit") else None)
    if httpx_bin and alive:
        cmd = [httpx_bin, "-silent", "-status-code", "-title", "-tech-detect", "-server", "-content-length", "-json"] \
            if httpx_bin == "httpx" else [httpx_bin]
        if ctx.args.rate_limit:
            cmd += ["-rl", str(ctx.args.rate_limit)]
        r = run_capture(cmd, timeout=ctx.tool_timeout(), input_text="\n".join(alive))
        records, text = httpx_profile_lines(r.stdout)
        write_lines(ctx.path("subdomains", "httpx_profile.json"), [json.dumps(x) for x in records])
        write_lines(ctx.path("subdomains", "httpx_profile.txt"), text)
        notes.append("httpx-profile:ok" if r.ok else "httpx-profile:fail")
    else:
        notes.append("httpx-profile:skipped")

    if have("aquatone") and alive:
        r = run_capture(["aquatone"], timeout=ctx.tool_timeout(2), input_text="\n".join(alive),
                         cwd=ctx.path("visual_recon", "x").parent)
        notes.append("aquatone:ok" if r.ok else f"aquatone:fail({r.rc})")
    else:
        notes.append("aquatone:skipped")

    return StepResult("profile-visual", "OK", time.time() - t0, detail=", ".join(notes))


def httpx_profile_lines(stdout: str) -> tuple:
    """httpx -json lines -> ([records], [text lines in the classic 'URL [status] [title] [tech] [server]
    [length]' form the brain and the UI read]). Non-JSON lines (older httpx) are kept as text."""
    records, text = [], []
    for ln in stdout.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            rec = json.loads(ln)
        except ValueError:
            rec = None
        if not isinstance(rec, dict) or not rec.get("url"):
            text.append(ln)
            continue
        tech = [str(t) for t in (rec.get("tech") or []) if t]
        title = re.sub(r"[\[\]\r\n]", " ", str(rec.get("title") or "")).strip()
        out = {"url": rec["url"], "status": rec.get("status_code") or rec.get("status-code"), "title": title,
               "tech": tech, "server": rec.get("webserver") or "", "length": rec.get("content_length")}
        records.append(out)
        text.append(f"{out['url']} [{out['status'] or ''}] [{title}] [{','.join(tech)}] [{out['server']}] "
                    f"[{out['length'] if out['length'] is not None else ''}]")
    return records, text


# ---- technology -> nuclei tags (step 13) ----
NUCLEI_BASE_TAGS = ("exposure", "misconfig", "takeover")
# Never run, whatever the tags or technology say: credential guessing (default-login,
# bruteforce), exploitation (rce, sqli, xss, lfi, rfi, ssrf, oast), fuzzing/DAST, DoS,
# and template types that execute code or drive a browser. Bugbro's rule: default or
# weak passwords only by hand, and only if the program allows it.
NUCLEI_DENY_TAGS = ("default-login,bruteforce,brute-force,intrusive,dos,fuzz,rce,sqli,xss,lfi,rfi,ssrf,oast,"
                    "dast,headless,code")
NUCLEI_DENY_TYPES = "headless,code,javascript"
# With --nuclei-tech, a host's technology may only NARROW extra safe categories to its own
# templates (a tomcat host also gets tomcat 'panel' templates); it never adds new kinds of checks.
TECH_SAFE_EXTRA = ("panel",)
TECH_TAG_STOP = {"tech", "waf", "favicon"}
# Vendor / platform words that would pull in every product of that vendor (apache -> activemq,
# airflow, ofbiz ...). A technology name only counts as a tag when it names one product.
TECH_GENERIC = {"apache", "google", "microsoft", "amazon", "aws", "azure", "oracle", "ibm", "adobe", "cisco",
                "vmware", "sap", "atlassian", "cloudflare", "php", "java", "python", "ruby", "perl", "go",
                "javascript", "http", "https", "server", "cdn", "hsts", "jquery", "bootstrap", "font-awesome"}
_SAFE_TAG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,60}$")
# Product names whose nuclei tag is not the whole name (used after nuclei-templates' own
# wappalyzer-mapping.yml). Mapping, not word splitting: "Apache Tomcat" -> tomcat, never apache.
BUGBRO_TECH_MAP = {
    "apache tomcat": ["tomcat"], "microsoft iis": ["iis"], "iis": ["iis"], "spring boot": ["springboot"],
    "atlassian jira": ["jira"], "atlassian confluence": ["confluence"], "atlassian bitbucket": ["bitbucket"],
    "adobe experience manager": ["aem"], "microsoft sharepoint": ["sharepoint"], "microsoft exchange server": ["exchange"],
    "oracle weblogic server": ["weblogic"], "ibm websphere": ["websphere"], "vmware vcenter": ["vcenter"],
    "apache solr": ["solr"], "apache airflow": ["airflow"], "apache activemq": ["activemq"],
}


def nuclei_filter_args(tech_tags: tuple = ()) -> list:
    """Template selection for step 13. Base: exposure/misconfig/takeover. With tech tags, the only
    addition is TECH_SAFE_EXTRA templates that also carry one of the host's tech tags (via -tc).
    The deny tags and types always apply."""
    tech_tags = tuple(t for t in tech_tags if _SAFE_TAG.match(t))
    args = ["-tags", ",".join(NUCLEI_BASE_TAGS + (TECH_SAFE_EXTRA if tech_tags else ())),
            "-etags", NUCLEI_DENY_TAGS, "-ept", NUCLEI_DENY_TYPES]
    if tech_tags:
        extra = " && ".join(f"!contains(tags,'{c}')" for c in TECH_SAFE_EXTRA)
        args += ["-tc", f"({extra}) || " + " || ".join(f"contains(tags,'{t}')" for t in tech_tags)]
    return args


def _templates_dir() -> Optional[Path]:
    d = nuclei_templates_info().get("path")
    return Path(d) if d else None


def load_tag_stats(tpl: Optional[Path]) -> Optional[dict]:
    """{tag: template count} from nuclei-templates' TEMPLATES-STATS.json (None if not found)."""
    try:
        data = json.loads((tpl / "TEMPLATES-STATS.json").read_text())
        return {str(t["name"]).lower(): int(t["count"]) for t in data.get("tags", []) if t.get("name")}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None


def load_tech_mapping(tpl: Optional[Path]) -> dict:
    """nuclei-templates' wappalyzer-mapping.yml ('tech: tag1,tag2' edge cases), read without a YAML library."""
    out: dict = {}
    if tpl is None:
        return out
    for cand in (tpl / "http" / "technologies" / "wappalyzer-mapping.yml", tpl / "helpers" / "wappalyzer-mapping.yml"):
        try:
            lines = cand.read_text().splitlines()
        except OSError:
            continue
        for ln in lines:
            ln = ln.split("#", 1)[0].strip()
            if ":" in ln:
                k, v = ln.split(":", 1)
                tags = [t.strip().lower() for t in v.split(",") if t.strip()]
                if k.strip() and tags:
                    out[k.strip().lower()] = tags
        break
    return out


def tech_to_tags(techs: list, mapping: dict, known: Optional[dict]) -> list:
    """httpx/wappalyzer technology names -> nuclei tags that really exist: the mapping file first,
    else the whole lower-cased name (spaces -> '-', or removed). Names are NOT split into words,
    and vendor/generic words, versions, 'tech', 'waf' and 'favicon' are dropped."""
    tags = set()
    for t in techs:
        name = str(t).split(":", 1)[0].strip().lower()
        if not name:
            continue
        cands = mapping.get(name) or BUGBRO_TECH_MAP.get(name) or [name.replace(" ", "-"), name.replace(" ", "")]
        for c in cands:
            c = c.strip()
            if not c or c in TECH_TAG_STOP or c in TECH_GENERIC or re.fullmatch(r"[\d.]+", c) or not _SAFE_TAG.match(c):
                continue
            if known is not None and known.get(c, 0) > 0:
                tags.add(c)
    return sorted(tags)


def host_tech_tags(ctx: "Ctx") -> dict:
    """{url: {"tech": [...], "tags": [...], "templates": {tag: count}}} from the 04_visual JSON profile."""
    tpl = _templates_dir()
    known, mapping = load_tag_stats(tpl), load_tech_mapping(tpl)
    out = {}
    if known is None:
        return out
    for ln in read_lines(ctx.path("subdomains", "httpx_profile.json")):
        try:
            rec = json.loads(ln)
        except ValueError:
            continue
        tags = tech_to_tags(rec.get("tech") or [], mapping, known)
        out[rec.get("url", "")] = {"tech": rec.get("tech") or [], "tags": tags,
                                   "templates": {t: known.get(t, 0) for t in tags}}
    return out


def step_ports(ctx: Ctx) -> StepResult:
    t0 = time.time()
    alive_file = ctx.path("subdomains", "subdomains_alive.txt")
    notes = []
    # naabu wants bare hosts/IPs, not full "http://host:port" URLs (passing
    # the alive-URLs file straight through, as bug.sh's naabu call did
    # further down the parameter pipeline, makes naabu reject every target).
    alive_hosts = sorted({host_of(u) for u in read_lines(alive_file)}) if alive_file.exists() else []
    alive_hosts, _ = scope_filter(ctx, alive_hosts, traffic=True)
    write_lines(ctx.path("subdomains", "alive_hosts.txt"), alive_hosts)
    # Hosts behind a WAF/CDN (from the 04_visual profile) stay on the 80/443 that liveness
    # already found: a 1000-port scan of a CDN edge finds the CDN, not the target, and
    # gets the scanner blocked.
    tags = brain.collect_host_tags(ctx.workdir)
    waf = [h for h in alive_hosts if "waf" in tags.get(h, set())]
    scan_hosts = [h for h in alive_hosts if h not in waf]
    if waf:
        notes.append(f"waf/cdn:{len(waf)} host(s) kept to 80/443")
    hosts_file = ctx.path("port_scanning", "naabu_targets.txt")
    write_lines(hosts_file, scan_hosts)
    if have("naabu") and scan_hosts:
        r = run_capture(["naabu", "-list", str(hosts_file)]
                        + (["-p", ctx.guard.ports_text()] if ctx.ports_limited() else ["-top-ports", "1000"])
                        + ["-silent",
                          "-c", str(ctx.args.naabu_concurrency)]
                         # port probes are single small packets: allow 20x the HTTP rate
                         + (["-rate", str(ctx.args.rate_limit * 20)] if ctx.args.rate_limit else []),
                         timeout=ctx.tool_timeout(2))
        lines = clean_tool_lines("naabu", r.stdout)
        write_lines(ctx.path("port_scanning", "naabu.txt"), lines)
        notes.append(f"naabu:{len(lines)} results" if r.ok else "naabu:fail")
    else:
        notes.append("naabu:skipped")

    if have("rustscan") and not ctx.traffic_ok(ctx.domain):
        notes.append("rustscan:skipped (apex not in scope)")
    elif have("rustscan") and "waf" in tags.get(ctx.domain, set()):
        notes.append("rustscan:skipped (apex is behind a WAF/CDN)")
    elif have("rustscan") and ctx.ports_limited():
        notes.append("rustscan:skipped (the scope file limits ports; naabu covers them)")
    elif have("rustscan"):
        r = run_capture(["rustscan", "-a", ctx.domain, "--ulimit", "5000"], timeout=ctx.tool_timeout(2))
        # rustscan's startup banner is ASCII art + links with no stable text
        # pattern a denylist can reliably catch; its real signal lines always
        # look like "Open <host>:<port>", so allowlist that shape instead.
        lines = [ln.strip() for ln in r.stdout.splitlines() if re.match(r"^Open\s+\S+:\d+$", ln.strip())]
        write_lines(ctx.path("port_scanning", "rustscan.txt"), lines)
        notes.append(f"rustscan:{len(lines)} results" if r.ok else "rustscan:fail")
    else:
        notes.append("rustscan:skipped")

    return StepResult("ports", "OK", time.time() - t0, detail=", ".join(notes))


# Where directory wordlists usually live. --wordlist / BUGBRO_WORDLIST win; then SecLists
# (raft-medium-directories, then common) under the usual roots; then Kali's dirbuster list.
SECLISTS_ROOTS = ("/usr/share/seclists", "/usr/share/SecLists", "/opt/homebrew/share/seclists",
                  "/usr/local/share/seclists", "~/tools/wordlists/SecLists", "~/tools/wordlists/seclists",
                  "~/tools/wordlists", "~/tools/SecLists", "~/SecLists")
SECLISTS_FILES = ("Discovery/Web-Content/raft-medium-directories.txt", "Discovery/Web-Content/common.txt")
KALI_DIRBUSTER = "/usr/share/wordlists/dirbuster/directory-list-lowercase-2.3-medium.txt"


def find_wordlist(explicit: Optional[str] = None) -> tuple:
    """(path or None, a sentence saying which wordlist was picked, or why none was)."""
    for label, val in (("--wordlist", explicit), ("BUGBRO_WORDLIST", os.environ.get("BUGBRO_WORDLIST"))):
        if val:
            wp = Path(val).expanduser()
            if wp.is_file():
                return str(wp), f"wordlist from {label}: {wp}"
            return None, f"{label} points to {wp}, which does not exist"
    for rel in SECLISTS_FILES:
        for root in SECLISTS_ROOTS:
            base = Path(root).expanduser()
            for cand in (base / rel, base / Path(rel).name):
                if cand.is_file():
                    return str(cand), f"wordlist: SecLists {Path(rel).name} at {cand}"
    if Path(KALI_DIRBUSTER).is_file():
        return KALI_DIRBUSTER, f"wordlist: Kali dirbuster list at {KALI_DIRBUSTER}"
    return None, ("no directory wordlist found (looked for --wordlist, BUGBRO_WORDLIST, SecLists "
                  "raft-medium-directories.txt / common.txt under " + ", ".join(SECLISTS_ROOTS[:4]) + ", ~/tools/wordlists, "
                  "and Kali's dirbuster list). Install SecLists (brew install seclists / apt install seclists) "
                  "or pass --wordlist")


def step_dirs(ctx: Ctx) -> StepResult:
    t0 = time.time()
    if not have("feroxbuster"):
        return StepResult("dir-fuzz", "SKIP", time.time() - t0, detail="feroxbuster not installed")
    if not ctx.traffic_ok(ctx.domain):
        return StepResult("dir-fuzz", "SKIP", time.time() - t0, detail=f"{ctx.domain} itself is not in scope")

    if not ctx.port_ok(443):
        return StepResult("dir-fuzz", "SKIP", time.time() - t0, detail="port 443 is not allowed by the scope file")
    if "waf" in brain.collect_host_tags(ctx.workdir).get(ctx.domain, set()):
        return StepResult("dir-fuzz", "SKIP", time.time() - t0,
                          detail=f"{ctx.domain} is behind a WAF/CDN (04_visual profile); brute-forcing folders "
                                 f"there gets blocked and mostly measures the WAF")

    wordlist, which = find_wordlist(getattr(ctx.args, "wordlist", None))
    if wordlist is None:
        return StepResult("dir-fuzz", "SKIP", time.time() - t0, detail=which)

    # Random-path baseline: on a catch-all host every made-up folder "exists", so lines
    # that look like the random path's answer are dropped instead of reported.
    base = http_fetch(f"https://{ctx.domain}/bugbro-baseline-{randstr(10)}", timeout=10, scope_check=ctx.traffic_ok)
    catch_all = 200 <= base.status < 300
    rate = tool_rate(ctx)
    # --silent --json: one JSON object per response, with status and size, so the catch-all filter
    # can work (plain --silent prints bare URLs only).
    r = run_capture(["feroxbuster", "-u", f"https://{ctx.domain}", "--silent", "--json", "-d", "6", "-w", wordlist]
                    + (["--rate-limit", str(max(1, int(rate)))] if rate else []), timeout=ctx.tool_timeout(3))
    found: dict = {}
    for ln in r.stdout.splitlines():
        ln = ln.strip()
        try:
            rec = json.loads(ln) if ln.startswith("{") else None
        except ValueError:
            rec = None
        if isinstance(rec, dict):
            if rec.get("type", "response") == "response" and isinstance(rec.get("url"), str):
                found[rec["url"]] = (rec.get("status"), rec.get("content_length"))
        elif _URL_LINE_RE.match(ln):  # an older feroxbuster without --json support: URLs only
            found.setdefault(ln, (None, None))
    dropped = 0
    if catch_all:
        blen = len(base.body or b"")
        for url, (st, size) in list(found.items()):
            if st == base.status and isinstance(size, int) and abs(size - blen) <= max(16, blen // 100):
                del found[url]
                dropped += 1
    lines = sorted(found)
    write_lines(ctx.path("directories.txt"), lines)
    detail = which + (f"; catch-all host: {dropped} line(s) matching a random path's page dropped" if catch_all else "")
    if r.timed_out:
        return StepResult("dir-fuzz", "PARTIAL", time.time() - t0, count=len(lines),
                          detail=("timed out, partial results kept; " + detail).rstrip("; "))
    return StepResult("dir-fuzz", "OK", time.time() - t0, count=len(lines), detail=detail)


def step_params(ctx: Ctx) -> StepResult:
    t0 = time.time()
    alive = read_lines(ctx.path("subdomains", "subdomains_alive.txt"))
    all_params: set[str] = set()
    notes = []

    if have("waybackurls") and alive:
        r = run_capture(["waybackurls"], timeout=ctx.tool_timeout(), input_text="\n".join(alive))
        all_params.update(clean_urls(r.stdout.splitlines()))
        notes.append("waybackurls:ok" if r.ok else "waybackurls:fail")

    if have("gau"):
        r = run_capture(["gau", ctx.domain], timeout=ctx.tool_timeout())
        all_params.update(clean_urls(r.stdout.splitlines()))
        notes.append("gau:ok" if r.ok else "gau:fail")
    else:
        notes.append("gau:missing")

    if have("gauplus"):
        r = run_capture(["gauplus", ctx.domain], timeout=ctx.tool_timeout())
        all_params.update(clean_urls(r.stdout.splitlines()))
        notes.append("gauplus:ok" if r.ok else "gauplus:fail")

    if have("hakrawler") and alive and ctx.traffic_ok(ctx.domain):
        # -subs lets hakrawler wander onto sibling subdomains on its own; in
        # strict mode (scope file / --deny) it must stay on the seed host.
        r = run_capture(["hakrawler", "-d", "2"] + ([] if ctx.strict else ["-subs"]),
                         timeout=ctx.tool_timeout(), input_text=f"https://{ctx.domain}")
        all_params.update(clean_urls(r.stdout.splitlines()))
        notes.append("hakrawler:ok" if r.ok else "hakrawler:fail")

    if have("arjun") and alive:
        with make_pool(ctx.args.concurrency) as ex:
            def run_arjun(url):
                return run_capture(["arjun", "-u", url, "-oT", "/dev/stdout"], timeout=30)
            futs = {ex.submit(run_arjun, u): u for u in alive[: ctx.args.limit or len(alive)]}
            for fut in cf.as_completed(futs):
                r = fut.result()
                all_params.update(clean_urls(r.stdout.splitlines()))
        notes.append("arjun:ok")
    else:
        notes.append("arjun:skipped")

    in_scope_params, dropped = scope_filter(ctx, sorted(all_params))
    write_lines(ctx.path("parameter_files", "all_parameters_raw.txt"), sorted(all_params))
    write_lines(ctx.path("parameter_files", "all_parameters.txt"), in_scope_params)

    if not in_scope_params:
        # Finding nothing is a result, not a failure: later steps simply get an empty list.
        return StepResult("params", "OK", time.time() - t0, count=0,
                          detail="no in-scope parameters/URLs found; " + ", ".join(notes))
    return StepResult("params", "OK", time.time() - t0, count=len(in_scope_params),
                       out_of_scope_dropped=len(dropped), detail=", ".join(notes))


def _fetch_robots_sitemaps(ctx: Ctx) -> list[str]:
    urls = []
    for p in ("/robots.txt", "/sitemap.xml", "/sitemap_index.xml"):
        for scheme in ("https", "http"):
            u = f"{scheme}://{ctx.domain}{p}"
            f = http_fetch(u, timeout=10, allow_redirects=True, scope_check=ctx.in_scope)
            if 200 <= f.status < 300:
                body = f.body.decode(errors="ignore")
                urls.append(u)
                urls += re.findall(r'https?://[^"\s<]+', body)
    return clean_urls(urls)


def _fetch_openapi_swagger(ctx: Ctx) -> list[str]:
    urls = []
    candidates = ["/swagger.json", "/swagger/v1/swagger.json", "/v2/api-docs", "/v3/api-docs",
                  "/openapi.json", "/.well-known/openapi.json", "/api-docs", "/docs", "/redoc"]
    for p in candidates:
        for scheme in ("https", "http"):
            u = f"{scheme}://{ctx.domain}{p}"
            f = http_fetch(u, timeout=10, allow_redirects=True, scope_check=ctx.in_scope)
            if 200 <= f.status < 300:
                body = f.body.decode(errors="ignore")
                urls += re.findall(r'https?://[^"\s]+', body)
    return clean_urls(urls)


def _body_findings(url: str, f: Fetch, text: str) -> list:
    """Listings, stack traces and serialized objects in a 2xx body: [(name, {url, detail, links})]."""
    if not (200 <= f.status < 300):
        return []
    found, links = brain.scan_body(text, url)
    return [(name, {"url": url, "detail": detail, **({"links": links[:100]} if name == "dir_listing" else {})})
            for name, detail in found]


def step_enrichment(ctx: Ctx) -> StepResult:
    t0 = time.time()
    params_file = ctx.path("parameter_files", "all_parameters.txt")
    alive_file = ctx.path("subdomains", "subdomains_alive.txt")
    all_params = set(read_lines(params_file))
    notes = []

    robots_urls = _fetch_robots_sitemaps(ctx)
    kept, dropped = scope_filter(ctx, robots_urls)
    all_params.update(kept)
    notes.append(f"robots/sitemaps:+{len(kept)}")

    # light secrets sweep over whatever is already collected, scope-safe
    sample = sorted(all_params)[: ctx.args.limit] if ctx.args.limit else sorted(all_params)
    secrets_hits: dict[str, list[str]] = {}
    body_hits: dict = {}

    def fetch_and_scan(u):
        f = http_fetch(u, timeout=10, allow_redirects=False)
        if f.body:
            text = f.body.decode(errors="ignore")
            return scan_secrets(text), _body_findings(u, f, text)
        return {}, []

    with make_pool(ctx.args.concurrency) as ex:
        for res, found in with_progress(ex.map(fetch_and_scan, sample), len(sample), "url"):
            for k, v in res.items():
                secrets_hits.setdefault(k, []).extend(v)
            for name, item in found:
                body_hits.setdefault(name, []).append(item)
    for k in secrets_hits:
        secrets_hits[k] = sorted(set(secrets_hits[k]))
    (ctx.path("secrets_grep", "findings.json")).write_text(json.dumps(secrets_hits, indent=2))
    ctx.path("secrets_grep", "body_findings.json").write_text(json.dumps(body_hits, indent=2))
    notes.append(f"secrets-light:{sum(len(v) for v in secrets_hits.values())} shape-matches")

    if ctx.mode != "quick":
        openapi_urls = _fetch_openapi_swagger(ctx)
        kept2, _ = scope_filter(ctx, openapi_urls)
        all_params.update(kept2)
        notes.append(f"openapi:+{len(kept2)}")

        if ctx.args.no_katana or ctx.prohibited("crawl"):
            # katana is the only ACTIVE deep-crawler in enrichment; --no-katana
            # gives a lighter/faster run with a smaller footprint (at the cost of
            # the JS/crawl-only endpoints only it finds).
            notes.append("katana:disabled (--no-katana)")
        elif have("katana") and alive_file.exists():
            # Give katana its OWN bounded budget instead of letting it share (and
            # exhaust) the whole enrichment step-timeout. On a JS-heavy site it
            # could otherwise eat every second before paramspider/waymore/subjs/
            # getJS/linkfinder ever ran. Its partial output (katana -silent
            # streams found URLs) is still kept if it hits that budget.
            katana_budget = max(10, min(ctx.args.katana_timeout, ctx.tool_timeout(2)))
            # katana's default field scope is the root domain, so it can crawl
            # into excluded siblings; strict mode pins each crawl to its own host.
            r = run_capture(["katana", "-list", str(alive_file), "-d", "2", "-jc", "-kf", "all", "-silent"]
                            + (["-fs", "fqdn"] if ctx.strict else [])
                            + (["-rl", str(ctx.args.rate_limit)] if ctx.args.rate_limit else []),
                             timeout=katana_budget)
            kept3, _ = scope_filter(ctx, clean_urls(r.stdout.splitlines()))
            all_params.update(kept3)
            if r.timed_out:
                notes.append(f"katana:+{len(kept3)} (hit its {katana_budget}s budget; partial kept)")
            else:
                notes.append(f"katana:+{len(kept3)}" if r.ok else "katana:fail")
        else:
            notes.append("katana:skipped")

        paramspider_bin = resolve_bin("paramspider")
        if paramspider_bin:
            out = ctx.path("params_paramspider.txt")
            r = run_capture([paramspider_bin, "-d", ctx.domain, "--exclude",
                              "woff,css,png,jpg,jpeg,gif,svg", "-o", str(out)], timeout=ctx.tool_timeout())
            kept4, _ = scope_filter(ctx, clean_urls(read_lines(out)))
            all_params.update(kept4)
            notes.append(f"paramspider:+{len(kept4)}" if r.ok else "paramspider:fail")
        else:
            notes.append("paramspider:missing")

        if have("waymore") and alive_file.exists():
            out = ctx.path("params_waymore.txt")
            # bug.sh used `-o` which is ambiguous on current waymore and
            # crashes the whole script; `-oU` (URLs-only output) is correct.
            r = run_capture(["waymore", "-i", str(alive_file), "-mode", "U", "-oU", str(out)],
                             timeout=ctx.tool_timeout(2))
            kept5, _ = scope_filter(ctx, clean_urls(read_lines(out)))
            all_params.update(kept5)
            notes.append(f"waymore:+{len(kept5)}" if r.ok else f"waymore:fail({r.rc})")
        else:
            notes.append("waymore:skipped")

        if have("subjs") and alive_file.exists():
            r = run_capture(["subjs", "-i", str(alive_file)], timeout=ctx.tool_timeout())
            kept6, _ = scope_filter(ctx, clean_urls(r.stdout.splitlines()))
            all_params.update(kept6)
            notes.append(f"subjs:+{len(kept6)}")
        if have("getJS") and alive_file.exists():
            # -resolve makes getJS request every JS URL it finds, including
            # third-party CDNs; in strict mode only collect the URLs.
            r = run_capture(["getJS", "-input", str(alive_file), "-complete"]
                            + ([] if ctx.strict else ["-resolve"]), timeout=ctx.tool_timeout())
            kept7, _ = scope_filter(ctx, clean_urls(r.stdout.splitlines()))
            all_params.update(kept7)
            notes.append(f"getJS:+{len(kept7)}")

        linkfinder_bin = resolve_bin("linkfinder")
        if linkfinder_bin:
            js_urls = [u for u in all_params if re.search(r"\.js(\?|$)", u)]
            live_js = [u for u in js_urls if http_fetch(u, method="HEAD", timeout=5).status not in (0,)]
            found_links: list[str] = []
            for js in live_js[: ctx.args.limit or len(live_js)]:
                r = run_capture([linkfinder_bin, "-i", js, "-o", "cli"], timeout=20)
                found_links += r.stdout.splitlines()
            kept8, _ = scope_filter(ctx, clean_urls(found_links))
            all_params.update(kept8)
            notes.append(f"linkfinder:+{len(kept8)}/{len(live_js)} js")
        else:
            notes.append("linkfinder:missing")

    kept_final, dropped_final = scope_filter(ctx, sorted(all_params))
    write_lines(params_file, kept_final)
    return StepResult("enrichment", "OK", time.time() - t0, count=len(kept_final),
                       out_of_scope_dropped=len(dropped_final), detail=", ".join(notes))


def step_fuzz_and_regex(ctx: Ctx) -> StepResult:
    t0 = time.time()
    params = read_lines(ctx.path("parameter_files", "all_parameters.txt"))
    urls_only = [u for u in params if u.startswith("http://") or u.startswith("https://")]

    # Produce one FUZZ-marked variant PER query parameter, not just the first.
    # The old `re.sub(..., count=1)` only ever marked the first "=value", so
    # SSRF/NoSQLi/traversal/open-redirect probes silently tested only the first
    # parameter of every multi-param URL and ignored the rest. This yields a
    # strict superset (each URL still contributes at least its old single
    # variant), with each parameter isolated as its own injection point.
    fuzz_set: set[str] = set()
    for u in urls_only:
        if "=" not in u:
            continue
        if "?" in u:
            base, query = u.split("?", 1)
            parts = query.split("&")
            made = False
            for i, part in enumerate(parts):
                if "=" in part:
                    key = part.split("=", 1)[0]
                    variant = list(parts)
                    variant[i] = f"{key}=FUZZ"
                    fuzz_set.add(base + "?" + "&".join(variant))
                    made = True
            if not made:   # "=" only in path/fragment, no real query param
                fuzz_set.add(re.sub(r"=[^&]*", "=FUZZ", u, count=1))
        else:
            fuzz_set.add(re.sub(r"=[^&]*", "=FUZZ", u, count=1))
    fuzzable = sorted(fuzz_set)
    kept, dropped = scope_filter(ctx, fuzzable)
    write_lines(ctx.path("fuzz.txt"), kept)
    # Route each fuzz URL by its parameter name (redirect/ssrf/lfi/idor/rce/sqli), so steps
    # 10 and 11 send each probe only where the parameter suggests it (see --fuzz-all).
    routes = brain.route_params(kept)
    for cls, urls in routes.items():
        write_lines(ctx.path("parameter_files", "routes", f"{cls}.txt"), urls)

    gf_counts = {}
    if have("gf"):
        for pat in ("ssrf", "xss", "lfi", "sqli", "redirect", "rce", "s3-buckets"):
            r = run_capture(["gf", pat], timeout=30, input_text="\n".join(urls_only))
            lines = sorted(set(r.stdout.splitlines()))
            write_lines(ctx.path("regex", f"gf_{pat.replace('-', '_')}.txt"), lines)
            gf_counts[pat] = len(lines)

    # deep secret regex over bodies of in-scope URLs only (fixes the
    # YouTube-false-positive-secrets finding: those bodies were never
    # in-scope to begin with).
    per_host_cap = ctx.args.fetch_bodies_per_host
    by_host: dict[str, list[str]] = {}
    for u in kept:
        by_host.setdefault(host_of(u), []).append(u)
    to_fetch = []
    for h, us in by_host.items():
        to_fetch += us[:per_host_cap] if per_host_cap else us

    deep_hits: dict[str, list[str]] = {}
    body_hits: dict = {}

    def fetch_scan(u):
        f = http_fetch(u, timeout=10, allow_redirects=False)
        if not f.body:
            return {}, []
        text = f.body.decode(errors="ignore")
        return scan_secrets(text), _body_findings(u, f, text)

    with make_pool(ctx.args.concurrency) as ex:
        for res, found in with_progress(ex.map(fetch_scan, to_fetch), len(to_fetch), "url"):
            for k, v in res.items():
                deep_hits.setdefault(k, []).extend(v)
            for name, item in found:
                body_hits.setdefault(name, []).append(item)
    for k in deep_hits:
        deep_hits[k] = sorted(set(deep_hits[k]))
    ctx.path("regex", "secrets_hits.json").write_text(json.dumps(deep_hits, indent=2))
    ctx.path("regex", "body_findings.json").write_text(json.dumps(body_hits, indent=2))

    truncated = per_host_cap is not None and any(len(v) > per_host_cap for v in by_host.values())
    return StepResult("fuzz-and-regex", "OK", time.time() - t0,
                       processed=len(to_fetch), discovered=len(kept), truncated=truncated,
                       out_of_scope_dropped=len(dropped),
                       detail=f"gf:{gf_counts}, deep-secret-shape-matches:{sum(len(v) for v in deep_hits.values())}, "
                              f"body-findings:{sum(len(v) for v in body_hits.values())}, routes:"
                              + ",".join(f"{c}={len(u)}" for c, u in routes.items() if u))


def step_tierA(ctx: Ctx) -> StepResult:
    t0 = time.time()
    params = read_lines(ctx.path("parameter_files", "all_parameters.txt"))
    notes = []

    # --- CORS ---
    hosts = sorted({host_of(u) for u in params if u.startswith("http")})
    in_scope_hosts, dropped_hosts = scope_filter(ctx, hosts)
    cors_urls = []
    for h in in_scope_hosts:
        cors_urls += [u for u in params if host_of(u) == h][:5]
    cors_findings = []

    def cors_check(u):
        f = http_fetch(u, method="HEAD", headers={"Origin": ctx.args.cors_test_origin}, timeout=8)
        aco = f.headers.get("Access-Control-Allow-Origin") or f.headers.get("access-control-allow-origin")
        acac = f.headers.get("Access-Control-Allow-Credentials") or f.headers.get("access-control-allow-credentials")
        if aco:
            dangerous = str(acac).lower() == "true" and aco in ("*", ctx.args.cors_test_origin)
            return (u, aco, acac, dangerous)
        return None

    with make_pool(ctx.args.concurrency) as ex:
        for res in with_progress(ex.map(cors_check, cors_urls), len(cors_urls), "cors url"):
            if res:
                cors_findings.append(res)
    write_lines(ctx.path("cors_findings.txt"),
                [f"{u} | ACO={a} | ACAC={c}{' | DANGEROUS' if d else ''}" for u, a, c, d in cors_findings])
    notes.append(f"cors:{len(cors_findings)} findings ({sum(1 for *_, d in cors_findings if d)} dangerous)")

    # --- GraphQL discovery ---
    graphql_candidates = [u for u in params if re.search(r"/graphql|/graphiql|/playground", u, re.I)]
    graphql_candidates, _ = scope_filter(ctx, graphql_candidates)
    # One query per endpoint (scheme://host:port/path): query-string variants of the same
    # endpoint used to fill all 10 slots and hide the other endpoints.
    by_endpoint: dict = {}
    for u in graphql_candidates:
        ep_key = brain.endpoint_of(u)
        if ep_key and ep_key not in by_endpoint:
            by_endpoint[ep_key] = ep_key
    graphql_candidates = list(by_endpoint.values())
    graphql_notes = []
    for ep in graphql_candidates[:10]:
        f = http_fetch(ep, method="POST", headers={"Content-Type": "application/json"},
                        data=b'{"query":"query{__schema{types{name}}}"}', timeout=10)
        introspection = b"__schema" in f.body
        graphql_notes.append(f"{ep}: {'INTROSPECTION-ENABLED' if introspection else 'no introspection'}")
    write_lines(ctx.path("graphql", "notes.txt"), graphql_notes)
    notes.append(f"graphql:{len(graphql_candidates)} endpoint(s), {min(10, len(graphql_candidates))} checked")

    # --- JWT linting (tokens must already come from in-scope bodies) ---
    secrets_json = ctx.path("regex", "secrets_hits.json")
    jwt_tokens = []
    if secrets_json.exists():
        data = json.loads(secrets_json.read_text())
        jwt_tokens = data.get("jwt_like", [])
    write_lines(ctx.path("jwt_tokens.txt"), jwt_tokens)
    # Offline review only. The old call passed the token as jwt_tool's -t, which is the TARGET
    # URL (the token is positional), and "-M at" sends requests outside http_fetch and the scope
    # guard. Decoding, alg checks and a small weak-secret list need no network at all.
    jwt_notes = []
    weak = 0
    for t in jwt_tokens[:50]:
        try:
            out = brain.analyze_jwt(t)
        except Exception as e:  # noqa: BLE001 - analyze_jwt should not raise; belt and braces
            jwt_notes.append(f"{brain.token_label(t)} [error] could not analyze ({type(e).__name__})")
            continue
        weak += any("the secret is" in r for r in out.results)
        jwt_notes.append(f"{brain.token_label(t)} [{out.severity}] " + "; ".join(out.results))
    write_lines(ctx.path("jwt_findings.txt"), jwt_notes)
    notes.append(f"jwt:{len(jwt_tokens)} tokens reviewed offline" + (f", {weak} with a weak secret" if weak else ""))

    # --- SSRF OAST ---
    oast_notes = []
    fuzz = read_lines(ctx.path("fuzz.txt"))
    fuzz_in_scope, _ = scope_filter(ctx, fuzz)
    # Parameter routing: each probe goes only to parameters whose name suggests that bug
    # (url/next/callback -> SSRF, file/path -> traversal, id/q/search -> NoSQLi). --fuzz-all
    # restores the old "every parameter gets every probe" behaviour.
    fuzz_all = bool(getattr(ctx.args, "fuzz_all", False))
    routes = brain.route_params(fuzz_in_scope)
    ssrf_targets = fuzz_in_scope if fuzz_all else routes["ssrf"]
    lfi_targets = fuzz_in_scope if fuzz_all else routes["lfi"]
    nosql_targets = fuzz_in_scope if fuzz_all else list(dict.fromkeys(routes["sqli"] + routes["idor"]))
    notes.append("routing:all parameters (--fuzz-all)" if fuzz_all else
                 f"routing:ssrf={len(ssrf_targets)} lfi={len(lfi_targets)} nosql={len(nosql_targets)} "
                 f"of {len(fuzz_in_scope)}")
    oast_root = ctx.args.oast_root
    session = None
    if ssrf_targets and not oast_root and getattr(ctx.args, "oast", False):
        session = OastSession(ctx)
        oast_root = session.start()
        notes.append(session.note)
    if ssrf_targets and oast_root:
        sample = ssrf_targets[: ctx.args.oast_max_per_host * 5]
        for turl in sample:
            token = randstr()  # one unique token per request: a callback names exactly one URL and parameter
            oast_url = f"http://{token}.{oast_root}"
            real_url = turl.replace("FUZZ", oast_url)
            f = http_fetch(real_url, timeout=8)
            log_oast_token(ctx, token, real_url, turl)
            oast_notes.append(f"{real_url} -> {f.status}")
        if session is not None:
            session.collect(getattr(ctx.args, "oast_wait", 30))
            res = write_oast_results(ctx, correlate_oast(read_jsonl(ctx.path("oast", "tokens.jsonl")),
                                                         read_jsonl(session.out)))
            conf = sum(1 for r in res if r["status"] == "CONFIRMED")
            notes.append(f"ssrf-oast:{len(oast_notes)} attempts, {conf} CONFIRMED (HTTP callback), "
                         f"{len(res) - conf} LIKELY (DNS only)")
        else:
            notes.append(f"ssrf-oast:{len(oast_notes)} attempts; tokens in oast/tokens.jsonl (match callbacks later "
                         f"with --collect-oast <interactsh JSON file>)")
    else:
        notes.append("ssrf-oast:skipped (no --oast-root/--oast or no SSRF-style parameters)")
    write_lines(ctx.path("oast", "ssrf_attempts.txt"), oast_notes)

    # --- NoSQLi / traversal (scope-restricted) ---
    nosqli_notes, trav_notes = [], []
    if nosql_targets or lfi_targets:
        payloads = ['%7B%22%24ne%22%3Anull%7D', '%7B%22%24gt%22%3A%22%22%7D']
        targets = nosql_targets if not ctx.args.limit else nosql_targets[: ctx.args.limit]
        trav_targets = lfi_targets if not ctx.args.limit else lfi_targets[: ctx.args.limit]

        def probe_nosqli(u):
            res = []
            for p in payloads:
                real = u.replace("FUZZ", p)
                f = http_fetch(real, timeout=8)
                res.append(f"[NoSQL] {real} | {f.status} {len(f.body)}")
            return res

        with make_pool(ctx.args.concurrency) as ex:
            for res in with_progress(ex.map(probe_nosqli, targets), len(targets), "nosql url"):
                nosqli_notes += res

        trav_payload = "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd"

        def probe_trav(u):
            real = u.replace("FUZZ", trav_payload)
            f = http_fetch(real, timeout=8)
            body = f.body.decode(errors="ignore")
            if "root:x:" in body[:2000]:
                return f"[TRAV-HIT] {real}"
            return f"[TRAV] {real} | len={len(body)}"

        with make_pool(ctx.args.concurrency) as ex:
            trav_notes = list(with_progress(ex.map(probe_trav, trav_targets), len(trav_targets), "traversal url"))
        notes.append(f"nosqli:{len(nosqli_notes)} probes ({len(targets)}/{len(fuzz_in_scope)} targets)")
        notes.append(f"traversal:{sum(1 for n in trav_notes if 'HIT' in n)} hits / {len(trav_notes)} probes")
    write_lines(ctx.path("nosqli_signals.txt"), nosqli_notes)
    write_lines(ctx.path("traversal_signals.txt"), trav_notes)

    # --- cache-poisoning diffs ---
    static_urls = [u for u in params if re.search(r"\.(js|css|png|jpg|jpeg|svg)(\?|$)", u, re.I)]
    static_urls, _ = scope_filter(ctx, static_urls)
    cache_anoms = []
    by_host2: dict[str, list[str]] = {}
    for u in static_urls:
        by_host2.setdefault(host_of(u), []).append(u)
    cache_targets = []
    for h, us in by_host2.items():
        cache_targets += us[: ctx.args.cache_sample_per_host]

    def cache_diff(u):
        base = http_fetch(u, method="HEAD", timeout=8)
        var = http_fetch(u, method="HEAD", headers={"X-Forwarded-Host": "poison.example",
                                                      "X-HTTP-Method-Override": "GET"}, timeout=8)
        if (base.status, base.headers.get("Content-Length"), base.headers.get("X-Cache")) != \
           (var.status, var.headers.get("Content-Length"), var.headers.get("X-Cache")):
            return f"[ANOMALY] {u}"
        return None

    with make_pool(ctx.args.concurrency) as ex:
        for res in with_progress(ex.map(cache_diff, cache_targets), len(cache_targets), "cache url"):
            if res:
                cache_anoms.append(res)
    write_lines(ctx.path("cache_anomalies.txt"), cache_anoms)
    notes.append(f"cache-poison:{len(cache_anoms)} anomalies / {len(cache_targets)} tested")

    return StepResult("tierA-active-checks", "OK", time.time() - t0,
                       out_of_scope_dropped=len(dropped_hosts), detail="; ".join(notes))


def _reflection_check(ctx: Ctx, fuzz_urls: list) -> list:
    """kxss-style lines ("URL: <url> Param: <p> Unfiltered: [?]") for fuzz URLs whose
    parameter value comes back in the response. Light: one GET each, capped per host."""
    canary = "bbr" + randstr(10)
    fuzz_urls, _ = scope_filter(ctx, fuzz_urls)
    per_host = ctx.args.fetch_bodies_per_host
    by_host: dict = {}
    for u in fuzz_urls:
        by_host.setdefault(host_of(u), []).append(u)
    targets = [u for us in by_host.values() for u in (us[:per_host] if per_host else us)]
    if ctx.args.limit:
        targets = targets[: ctx.args.limit]

    def check(u):
        real = u.replace("FUZZ", canary)
        f = http_fetch(real, timeout=8, scope_check=ctx.traffic_ok)
        if canary.encode() in (f.body or b""):
            return f"URL: {real} Param: {brain.fuzzed_param(u)} Unfiltered: [?]"
        return None

    with make_pool(ctx.args.concurrency) as ex:
        return [x for x in with_progress(ex.map(check, targets), len(targets), "reflection url") if x]


# ---------------------------------------------------------------------------
# OAST (out-of-band) correlation. Every SSRF probe carries its own random token, logged to
# oast/tokens.jsonl. Callbacks come from interactsh-client's JSON output (run by Bugbro with
# --oast, or by you, then matched with --collect-oast FILE). An HTTP (or any non-DNS)
# callback naming a token = CONFIRMED; DNS lookups only = LIKELY (resolvers and scanners
# also look names up). No pip packages: interactsh-client is a separate program.
# ---------------------------------------------------------------------------
PUBLIC_OAST_SERVERS = ("oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me",
                       "interact.sh", "interactsh.com")
_OAST_DOMAIN_RE = re.compile(r"\b([a-z0-9]{16,}\.(?:[a-z0-9-]+\.)*[a-z]{2,})\b")


def read_jsonl(path: Path) -> list:
    out = []
    for ln in read_lines(path):
        try:
            v = json.loads(ln)
        except ValueError:
            continue
        if isinstance(v, dict):
            out.append(v)
    return out


def log_oast_token(ctx: "Ctx", token: str, url: str, fuzz_url: str) -> None:
    rec = {"token": token, "url": url[:2000], "fuzz_url": fuzz_url[:2000], "param": brain.fuzzed_param(fuzz_url),
           "step": _CUR_STEP, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    with open(ctx.path("oast", "tokens.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")


def correlate_oast(tokens: list, interactions: list) -> list:
    """[{token, url, param, status CONFIRMED|LIKELY, protocols, remote, first_seen}] for tokens that called back."""
    hits: dict = {}
    by_tok = {str(t.get("token", "")).lower(): t for t in tokens if t.get("token")}
    for it in interactions:
        blob = (str(it.get("full-id", "")) + " " + str(it.get("unique-id", "")) + " "
                + str(it.get("raw-request", ""))[:20000]).lower()
        proto = str(it.get("protocol", "")).lower() or "unknown"
        for tok, t in by_tok.items():
            if tok and tok in blob:
                h = hits.setdefault(tok, {"token": tok, "url": t.get("url"), "param": t.get("param"),
                                          "protocols": [], "remote": [], "first_seen": it.get("timestamp")})
                if proto not in h["protocols"]:
                    h["protocols"].append(proto)
                ra = str(it.get("remote-address") or "")
                if ra and ra not in h["remote"]:
                    h["remote"].append(ra)
    out = []
    for h in hits.values():
        h["status"] = "CONFIRMED" if any(p != "dns" for p in h["protocols"]) else "LIKELY"
        out.append(h)
    return sorted(out, key=lambda h: (h["status"] != "CONFIRMED", str(h.get("url"))))


def write_oast_results(ctx: "Ctx", results: list) -> list:
    write_lines(ctx.path("oast", "results.jsonl"), [json.dumps(r) for r in results])
    write_lines(ctx.path("oast", "confirmed.txt"),
                [f"[{r['status']}] {r.get('param')}: {r.get('url')} (via {', '.join(r['protocols'])})" for r in results])
    return results


class OastSession:
    """Runs interactsh-client for one step: gets a payload domain, then collects callbacks."""

    def __init__(self, ctx: "Ctx"):
        self.ctx = ctx
        self.server = getattr(ctx.args, "oast_server", None) or os.environ.get("BUGBRO_OAST_SERVER")
        self.token = getattr(ctx.args, "oast_token", None) or os.environ.get("BUGBRO_OAST_TOKEN")
        self.out = ctx.path("oast", "interactions.jsonl")
        self.payload = ctx.path("oast", "payload.txt")
        self.log = ctx.path("oast", "interactsh-client.log")
        self.proc: Optional[subprocess.Popen] = None
        self.note = ""

    def start(self, wait: float = 30.0) -> Optional[str]:
        if not have("interactsh-client"):
            self.note = "ssrf-oast:interactsh-client not installed (--oast needs it)"
            return None
        public = not self.server or any(self.server.rstrip("/").endswith(d) for d in PUBLIC_OAST_SERVERS)
        if public:
            warn("OAST: using a PUBLIC interactsh server. Its operator sees every callback URL, which contains "
                 "the target's URLs and parameters. For client work run your own interactsh-server and pass "
                 "--oast-server (or BUGBRO_OAST_SERVER).")
        cmd = ["interactsh-client", "-json", "-o", str(self.out), "-n", "1", "-ps", "-psf", str(self.payload),
               "-pi", "5"] + (["-s", self.server] if self.server else []) + (["-t", self.token] if self.token else [])
        try:
            logf = open(self.log, "w")
            self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT,
                                         start_new_session=True)
        except OSError as e:
            self.note = f"ssrf-oast:interactsh-client failed to start ({e})"
            return None
        _track_proc(self.proc)
        deadline = time.time() + wait
        domain = None
        while time.time() < deadline and domain is None and self.proc.poll() is None and not _cancelled():
            for src in (self.payload, self.log):
                m = _OAST_DOMAIN_RE.search(src.read_text(errors="ignore").lower()) if src.exists() else None
                if m:
                    domain = m.group(1)
                    break
            if domain is None:
                time.sleep(0.2)
        if domain is None:
            self.stop()
            self.note = "ssrf-oast:interactsh-client gave no payload domain"
            return None
        self.note = (f"ssrf-oast:interactsh payload {domain} via "
                     + ("a PUBLIC server (it sees the target URLs)" if public else f"your server {self.server}"))
        return domain

    def collect(self, wait: float) -> None:
        """Cool-down: keep polling for late callbacks, then stop the client."""
        end = time.time() + max(0.0, float(wait))
        while time.time() < end and self.proc is not None and self.proc.poll() is None and not _cancelled():
            time.sleep(min(1.0, max(0.05, end - time.time())))
        self.stop()

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            kill_proc_tree(self.proc, "interactsh-client")
        if self.proc is not None:
            _untrack_proc(self.proc)


def collect_oast(ctx: "Ctx", interactions_file: str) -> list:
    """--collect-oast: match callbacks recorded later (an interactsh-client -json file) with the
    tokens a run logged. Sends nothing."""
    return write_oast_results(ctx, correlate_oast(read_jsonl(ctx.path("oast", "tokens.jsonl")),
                                                  read_jsonl(Path(interactions_file).expanduser())))


def step_deep_scanners(ctx: Ctx) -> StepResult:
    t0 = time.time()
    if ctx.mode == "quick":
        return StepResult("deep-scanners", "SKIP", time.time() - t0, detail="quick mode")
    notes = []
    params_file = ctx.path("parameter_files", "all_parameters.txt")

    if have("uro"):
        r = pipe_capture(["cat", str(params_file)], ["uro"], timeout=60)
        write_lines(ctx.path("parameter_files", "all_parameters_uro.txt"), r.stdout.splitlines())
        notes.append("uro:ok" if r.ok else "uro:fail")

    reflections = []
    uro_file = ctx.path("parameter_files", "all_parameters_uro.txt")
    if have("kxss") and uro_file.exists():
        r = run_capture(["kxss"], timeout=60, input_text=uro_file.read_text())
        reflections = r.stdout.splitlines()
        write_lines(ctx.path("parameter_files", "reflections.txt"), reflections)
        notes.append(f"kxss:{len(reflections)} reflections")
    elif have("dalfox"):
        # No kxss: find reflected parameters ourselves (one harmless GET per fuzz URL, through
        # the scope guard), so dalfox still only gets URLs that actually reflect input.
        reflections = _reflection_check(ctx, read_lines(ctx.path("fuzz.txt")))
        write_lines(ctx.path("parameter_files", "reflections.txt"), reflections)
        notes.append(f"reflections (built-in check, kxss missing):{len(reflections)}")

    # dalfox - only on in-scope reflection candidates
    if reflections and have("dalfox"):
        cand = [ln.split(" ")[1] for ln in reflections if " " in ln]
        cand, _ = scope_filter(ctx, cand)
        if cand:
            cand_file = ctx.path("xss_candidates.txt")
            cand, _ = scope_filter(ctx, sorted(set(cand)), traffic=True)  # dalfox does its own DNS
            write_lines(cand_file, cand)
            # --mass/--only-poc/--ignore-min-length do not exist on current
            # dalfox ("file" mode already scans every line of the list;
            # --silence is the real flag for quiet output).
            rate = tool_rate(ctx)
            r = run_capture(["dalfox", "file", str(cand_file), "--silence"]
                            + (["--delay", str(max(1, int(1000 / rate)))] if rate else []), timeout=ctx.tool_timeout(2))
            write_lines(ctx.path("xss_dalfox.txt"), r.stdout.splitlines())
            notes.append("dalfox:ok" if r.ok else "dalfox:fail")
    else:
        notes.append("dalfox:skipped")

    # open redirect - scope-restricted, and only on redirect-style parameters (unless --fuzz-all)
    fuzz = read_lines(ctx.path("fuzz.txt"))
    fuzz, _ = scope_filter(ctx, fuzz)
    if not getattr(ctx.args, "fuzz_all", False):
        fuzz = brain.route_params(fuzz)["redirect"]
    redirs = []
    for u in fuzz:
        real = u.replace("FUZZ", "https://example.com")
        f = http_fetch(real, timeout=8)
        loc = f.headers.get("Location") or f.headers.get("location")
        if loc:
            redirs.append(f"[REDIR] {real} -> {loc}")
    write_lines(ctx.path("open_redirects.txt"), redirs)
    notes.append(f"open-redirect:{len(redirs)} findings")

    # corsy - scope-restricted target list
    alive = read_lines(ctx.path("subdomains", "subdomains_alive.txt"))
    alive, _ = scope_filter(ctx, alive)
    corsy_bin = resolve_bin("corsy")
    if corsy_bin and alive:
        target_file = ctx.path("corsy_targets.txt")
        write_lines(target_file, alive)
        r = run_capture([corsy_bin, "-i", str(target_file), "-t", "50", "-o", str(ctx.path("corsy.txt"))],
                         timeout=ctx.tool_timeout(2))
        notes.append("corsy:ok" if r.ok else "corsy:fail")
    else:
        notes.append("corsy:skipped")

    # sqlmap - scope-restricted, gated, low risk/level like bug.sh
    if have("sqlmap"):
        sqli_cand = [u for u in read_lines(params_file)
                     if re.search(r"[?&](id|q|s|search|page|redirect|next)=", u)]
        sqli_cand, _ = scope_filter(ctx, sqli_cand)
        if sqli_cand:
            cand_file = ctx.path("sqli_candidates.txt")
            sqli_cand, _ = scope_filter(ctx, sqli_cand, traffic=True)  # sqlmap does its own DNS
            write_lines(cand_file, sqli_cand[: ctx.args.limit or len(sqli_cand)])
            rate = tool_rate(ctx)
            r = run_capture(["sqlmap", "-m", str(cand_file), "--batch", "--smart", "--level=1"]
                            + ([f"--delay={round(1 / rate, 3)}"] if rate else []) + [
                              "--risk=1", "--timeout=10", "--output-dir", str(ctx.path("sqlmap_out", "x").parent)],
                             timeout=ctx.tool_timeout(3))
            notes.append("sqlmap:ok" if r.ok else "sqlmap:fail")
        else:
            notes.append("sqlmap:no-candidates")
    else:
        notes.append("sqlmap:missing")

    return StepResult("deep-scanners", "OK", time.time() - t0, detail="; ".join(notes))


def step_secretfinder(ctx: Ctx) -> StepResult:
    t0 = time.time()
    if ctx.mode == "quick":
        return StepResult("secretfinder", "SKIP", time.time() - t0, detail="quick mode")
    secretfinder_bin = resolve_bin("secretfinder")
    if not secretfinder_bin:
        return StepResult("secretfinder", "SKIP", time.time() - t0,
                           detail="secretfinder not installed (tools_fixed.py installs it as 'secretfinder')")

    params = read_lines(ctx.path("parameter_files", "all_parameters.txt"))
    js_urls = sorted({u for u in params if re.search(r"\.js(\?|$)", u) and not re.search(r"://www\.", u)})
    js_urls, dropped = scope_filter(ctx, js_urls)

    valid = []
    for u in js_urls:
        f = http_fetch(u, method="HEAD", timeout=8)
        if f.status and f.status != 0:
            valid.append(u)

    hits = []
    for u in valid[: ctx.args.limit or len(valid)]:
        r = run_capture([secretfinder_bin, "-i", u, "-o", "cli"], timeout=30)
        hits += r.stdout.splitlines()
    write_lines(ctx.path("secret.txt"), hits)

    return StepResult("secretfinder", "OK", time.time() - t0, processed=len(valid), discovered=len(js_urls),
                       out_of_scope_dropped=len(dropped), detail=f"{len(hits)} output lines")


def _load_nuclei_rate(ctx: Ctx) -> float:
    """The last real observed seconds/host for *this* target, if any exists.

    A single global default can't actually know how slow nuclei will be on a
    given target in advance - a flat 45s/host guess was wrong by ~3x on real
    Tesla hosts (genuine rate: ~130s/host). Once a chunk has actually run,
    its real timing is a far better estimate than any constant, and it's
    specific to this target's network conditions, template set, and the rest
    of --only this invocation enables - so it's persisted per-workdir rather
    than relearned from scratch every run.
    """
    p = ctx.path("nuclei_timing.json")
    if p.exists():
        try:
            return float(json.loads(p.read_text()).get("seconds_per_host", ctx.args.nuclei_seconds_per_host))
        except Exception:
            pass
    return ctx.args.nuclei_seconds_per_host


def _save_nuclei_rate(ctx: Ctx, rate: float) -> None:
    try:
        ctx.path("nuclei_timing.json").write_text(json.dumps({"seconds_per_host": round(rate, 1)}))
    except Exception:
        pass


def _hosts_signature(hosts: list[str]) -> str:
    return hashlib.sha256("\n".join(hosts).encode()).hexdigest()[:16]


def _load_chunk_state(path: Path, hosts_sig: str) -> set:
    """Chunk-done state is only valid for the exact host list it was computed
    against - "chunk 2" is a meaningless index on its own, since it names a
    position, not a set of hosts. Found live: a 12-host sample run's chunk
    state ([0, 1, 2]) would otherwise get reused once --resume ran against
    the real 359-host list, silently skipping three chunks' worth of hosts
    that were never actually scanned, just because they happened to land at
    the same indices. Any mismatch invalidates the saved state instead.
    """
    if path.exists():
        try:
            data = json.loads(path.read_text())
            if isinstance(data, dict) and data.get("hosts_sig") == hosts_sig:
                return set(data.get("done", []))
            if isinstance(data, dict) and data.get("hosts_sig") is not None:
                warn("nuclei: host list changed since the last chunk-state save - "
                     "discarding it and rescanning from chunk 0 (not skipping stale indices)")
        except Exception:
            pass
    return set()


def _save_chunk_state(path: Path, hosts_sig: str, done: set) -> None:
    try:
        path.write_text(json.dumps({"hosts_sig": hosts_sig, "done": sorted(done)}))
    except Exception:
        pass


def step_nuclei_takeover(ctx: Ctx) -> StepResult:
    t0 = time.time()
    if ctx.mode == "quick":
        return StepResult("nuclei-takeover", "SKIP", time.time() - t0, detail="quick mode")
    notes = []
    alive_file = ctx.path("subdomains", "subdomains_alive.txt")
    nuclei_complete = True

    if have("nuclei") and alive_file.exists():
        hosts, _ = scope_filter(ctx, read_lines(alive_file), traffic=True)
        # Scan in small chunks instead of one single call across every host:
        # on a real 359-host target, the full list can genuinely need ~13
        # hours (observed ~130s/host) - one giant call has no way to survive
        # a step-timeout except losing everything not yet flushed. Chunking
        # gives two things a single call can't: (1) each completed chunk's
        # *real* elapsed time teaches the budget for the next one, instead of
        # trusting one static guess for the whole run; (2) a chunk already
        # written to nuclei_findings.txt and marked done is never re-scanned
        # on --resume, so a run that can only fit, say, 40 of 359 hosts into
        # today's time budget picks up at host 41 next time instead of
        # starting over (or being all-or-nothing).
        chunk_size = max(1, ctx.args.nuclei_chunk_size)
        # --nuclei-tech (opt-in): hosts with the same detected technology share chunks, and those
        # chunks also run the host's tech 'panel' templates. The tech only narrows safe categories
        # (nuclei_filter_args); the deny list always applies. Chunks never mix tag sets.
        tech = host_tech_tags(ctx) if getattr(ctx.args, "nuclei_tech", False) else {}
        groups: dict = {}
        for h in hosts:
            groups.setdefault(tuple((tech.get(h) or {}).get("tags") or []), []).append(h)
        chunks = [(tags, groups[tags][i:i + chunk_size])
                  for tags in sorted(groups) for i in range(0, len(groups[tags]), chunk_size)]
        # The state is signed with the host list only, and each chunk has its own key, so a
        # template update or a different grouping re-runs some chunks but never forgets the
        # ones already done (and never wipes their findings).
        hosts_sig = _hosts_signature(sorted(hosts))
        keys = [hashlib.sha256((",".join(t) + "|" + "\n".join(part)).encode()).hexdigest()[:16] for t, part in chunks]
        if tech:
            ctx.path("nuclei_tech_tags.json").write_text(json.dumps(tech, indent=2))
            tagged = [f"{','.join(t)}({len(hs)})" for t, hs in sorted(groups.items()) if t]
            notes.append("tech-tags:" + (" ".join(tagged) if tagged else "none matched"))
        elif getattr(ctx.args, "nuclei_tech", False):
            notes.append("tech-tags:none (no httpx JSON profile or nuclei-templates stats)")
        else:
            notes.append("tech-tags:off (opt in with --nuclei-tech)")
        state_file = ctx.path("nuclei_chunks_state.json")
        done_chunks = {k for k in _load_chunk_state(state_file, hosts_sig) if k in set(keys)}
        findings_file = ctx.path("nuclei_findings.txt")
        if not done_chunks and not (getattr(ctx.args, "resume", False) or getattr(ctx.args, "resume_trust", False)):
            write_lines(findings_file, [])  # a new run starts clean; a resume always keeps earlier findings
        per_host_rate = _load_nuclei_rate(ctx)
        step_deadline = t0 + max(60, ctx.args.step_timeout - 30)
        chunk_fail = False
        stopped_early = False

        chunk_t0 = time.time()
        for idx, (chunk_tags, chunk) in enumerate(chunks):
            if keys[idx] in done_chunks:
                continue
            remaining = step_deadline - time.time()
            if remaining < 30:
                stopped_early = True
                break
            chunk_budget = min(int(per_host_rate * len(chunk)) + 60, int(remaining - 10))
            if chunk_budget < 20:
                stopped_early = True
                break
            chunk_file = ctx.path(f".nuclei_chunk_{idx}.txt")
            write_lines(chunk_file, chunk)
            r = run_capture_tracked(
                ["nuclei", "-l", str(chunk_file)] + nuclei_filter_args(chunk_tags) + [
                 "-rate-limit", str(min(ctx.args.nuclei_rate, ctx.args.rate_limit or ctx.args.nuclei_rate)), "-silent",
                 # Explicit, tighter than nuclei's own defaults (10s/1 retry/30
                 # errors) - bounds how long one slow/dead host can stall a
                 # chunk before nuclei gives up on it and moves on.
                 "-timeout", "5", "-retries", "1", "-mhe", "10"]
                # Some templates follow redirects, possibly off-scope; strict
                # mode turns redirects off for every HTTP template.
                + (["-dr"] if ctx.strict else []),
                timeout=chunk_budget, progress_path=ctx.path("nuclei_progress.txt"), progress_interval=60)
            append_lines(findings_file, r.stdout.splitlines())
            try:
                chunk_file.unlink()
            except Exception:
                pass
            if r.timed_out:
                chunk_fail = True
                notes.append(f"nuclei:chunk {idx + 1}/{len(chunks)} timed out after {r.elapsed:.0f}s "
                             f"for {len(chunk)} host(s) (partial output kept) - run --resume to retry it")
                break
            observed = (r.elapsed / len(chunk)) * 1.3 if chunk else per_host_rate
            per_host_rate = max(per_host_rate, observed)
            _save_nuclei_rate(ctx, per_host_rate)
            done_chunks.add(keys[idx])
            emit_progress(len(done_chunks), len(chunks), "nuclei chunk", chunk_t0, force=True)
            _save_chunk_state(state_file, hosts_sig, done_chunks)

        # A chunk that timed out still has its partial output kept (never
        # silently discarded); if --resume later retries that same chunk
        # successfully, nuclei re-reports matches already seen in the partial
        # output, so dedupe (preserving order) rather than double-count them.
        deduped = list(dict.fromkeys(read_lines(findings_file)))
        write_lines(findings_file, deduped)
        total_findings = len(deduped)
        if len(done_chunks) >= len(chunks):
            notes.append(f"nuclei:{total_findings} findings ({len(hosts)} hosts, "
                         f"{len(chunks)} chunk(s) complete, ~{per_host_rate:.0f}s/host observed)")
        else:
            nuclei_complete = False
            if stopped_early:
                notes.append(f"nuclei:{total_findings} findings so far - {len(done_chunks)}/{len(chunks)} "
                             f"chunk(s) done, stopped early (step-timeout budget) - run --resume to continue "
                             f"the remaining {len(chunks) - len(done_chunks)} chunk(s)")
            elif chunk_fail:
                notes.append(f"nuclei:{total_findings} findings so far - {len(done_chunks)}/{len(chunks)} "
                             f"chunk(s) done - run --resume to retry the rest")
    else:
        notes.append("nuclei:skipped")

    if have("subjack"):
        cleaned_file = ctx.path("subdomains", "cleaned_subdomains.txt")
        r = run_capture(["subjack", "-w", str(cleaned_file), "-t", "100", "-timeout", "30", "-ssl"],
                         timeout=ctx.tool_timeout(2))
        write_lines(ctx.path("takeovers.txt"), r.stdout.splitlines())
        notes.append(f"subjack:{len(r.stdout.splitlines())} candidates" if r.ok else "subjack:fail")
    else:
        notes.append("subjack:skipped")

    status = "OK" if nuclei_complete else "PARTIAL"
    return StepResult("nuclei-takeover", status, time.time() - t0, detail="; ".join(notes))


def brain_tier(ctx: Ctx) -> str:
    """The highest tier the smart follow-ups may use. --brain wins; otherwise deep
    mode allows active rules and quick mode stays light (GET-only)."""
    t = getattr(ctx.args, "brain", None)
    t = t if t else ("light" if ctx.mode == "quick" else "active")
    if t == "active" and ctx.prohibited("smart_active"):
        t = "light"  # the scope file's hard limit wins over --brain
    return t


def step_brain(ctx: Ctx) -> StepResult:
    """Smart follow-ups: bugbro_brain reads what the earlier steps wrote, turns it
    into signals (WordPress seen, GraphQL endpoint, JWT, bucket name, login page,
    ...) and picks extra checks with its rules. A rule can only reach the network
    through the fetch below: http_fetch with scope_check=ctx.traffic_ok (and, with
    --scope-file, the pinned guard), no redirects, within --brain-budget and
    --rate-limit, and never above the --brain tier."""
    t0 = time.time()
    tier = brain_tier(ctx)
    if tier == "off":
        return StepResult("smart-followups", "SKIP", time.time() - t0, detail="--brain off")
    engine = build_brain(ctx, tier)
    state_file = ctx.ckpt_dir / "brain_state.json"
    if getattr(ctx.args, "resume", False) and state_file.exists():
        try:
            prior = [json.loads(x) for x in read_lines(ctx.path("brain", "decisions.jsonl"))]
            engine.load_state(json.loads(state_file.read_text()), prior)
        except ValueError:
            pass

    def save_state(_d=None) -> None:
        try:
            ctx.ckpt_dir.mkdir(parents=True, exist_ok=True)
            state_file.write_text(json.dumps(engine.export_state()))
        except OSError:
            pass

    shown = engine.on_decision

    def on_decision(d) -> None:
        shown(d)
        save_state()
    engine.on_decision = on_decision
    engine.run(brain.collect_signals(ctx.workdir, ctx.in_scope))
    save_state()
    for path, n in brain.write_report(ctx.path("brain", "summary.json").parent, engine):
        _file_event(path, "write", n)
    s = engine.summary()
    detail = (f"tier {tier}: {s['signals']} signals ({s['signals_out_of_scope']} outside scope), "
              f"{s['checks_run']} checks run, {s['reused']} reused, {s['requests']}/{s['budget']} requests, "
              f"{s['findings']} findings")
    for k, txt in (("needs_approval", "need approval (see brain/queue.md)"), ("queued", "queued for a human"),
                   ("over_budget", "over budget"), ("skipped_host", "skipped (host paused)"),
                   ("blocked_scope", "blocked by scope")):
        if s[k]:
            detail += f", {s[k]} {txt}"
    return StepResult("smart-followups", "OK", time.time() - t0, count=s["findings"], detail=detail)


def build_brain(ctx: Ctx, tier: str) -> "brain.Brain":
    """The rule engine wired to this run: every request through http_fetch with
    scope_check=ctx.traffic_ok (pinned guard with --scope-file), no redirects, the host
    circuit breaker, --brain-budget, --rate-limit and the WAF tags from 04_visual."""

    def fetch(method, url, headers, data):
        f = http_fetch(url, method=method, headers=headers, data=data, timeout=10, allow_redirects=False,
                       max_body=1_000_000, scope_check=ctx.traffic_ok)
        return brain.Response(f.status, {str(k).lower(): v for k, v in (f.headers or {}).items()},
                              f.body or b"", f.error, url=url)

    def on_decision(d) -> None:
        emit("decision", **d.event())
        if not EVENTS:
            log(f"brain: {d.line()}")

    def on_blocked(url: str, why: str) -> None:
        ctx.record_oos([f"brain: {url} ({why})"])

    return brain.Brain(brain.RULES, max_tier=tier, fetch=fetch, scope_ok=ctx.traffic_ok, in_scope=ctx.in_scope,
                       budget=ctx.args.brain_budget, rate=ctx.args.rate_limit, facts=brain.Facts(ctx.workdir),
                       on_decision=on_decision, on_blocked=on_blocked, should_stop=_cancelled,
                       host_tags=brain.collect_host_tags(ctx.workdir), host_paused=host_paused)


def _brain_summary(ctx: Ctx) -> Optional[dict]:
    p = ctx.path("brain", "summary.json")
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text())
    except ValueError:
        return None


def step_summary(ctx: Ctx) -> StepResult:
    t0 = time.time()
    takeovers = read_lines(ctx.path("takeovers.txt"))
    cors = read_lines(ctx.path("cors_findings.txt"))
    chains = []
    for t in takeovers:
        host = t.split()[0] if t.split() else t
        if any("DANGEROUS" in c for c in cors):
            chains.append(f"[CHAIN] {host} takeover + dangerous CORS on sibling -> consider pivot")
        else:
            chains.append(f"[NOTE] {host} takeover candidate (check related origins' CORS)")
    write_lines(ctx.path("takeover_chains.txt"), chains)

    summary = {
        "domain": ctx.domain,
        "mode": ctx.mode,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "subdomains_total": len(read_lines(ctx.path("subdomains", "cleaned_subdomains.txt"))),
        "subdomains_alive": len(read_lines(ctx.path("subdomains", "subdomains_alive.txt"))),
        "parameters_in_scope": len(read_lines(ctx.path("parameter_files", "all_parameters.txt"))),
        "fuzzable_in_scope": len(read_lines(ctx.path("fuzz.txt"))),
        "cors_dangerous": sum(1 for c in cors if "DANGEROUS" in c),
        "ssrf_attempts": len(read_lines(ctx.path("oast", "ssrf_attempts.txt"))),
        "jwt_tokens": len(read_lines(ctx.path("jwt_tokens.txt"))),
        "nosqli_probes": len(read_lines(ctx.path("nosqli_signals.txt"))),
        "traversal_hits": sum(1 for t in read_lines(ctx.path("traversal_signals.txt")) if "TRAV-HIT" in t),
        "cache_anomalies": len(read_lines(ctx.path("cache_anomalies.txt"))),
        "nuclei_findings": len(read_lines(ctx.path("nuclei_findings.txt"))),
        "takeovers": len(takeovers),
        "out_of_scope_requests_blocked": ctx.out_of_scope_total,
    }
    oast = read_jsonl(ctx.path("oast", "results.jsonl"))
    summary["oast_confirmed"] = sum(1 for r in oast if r.get("status") == "CONFIRMED")
    summary["oast_likely"] = sum(1 for r in oast if r.get("status") == "LIKELY")
    summary["paused_hosts"] = paused_hosts()
    summary["hosts_paused"] = len(summary["paused_hosts"])
    b = _brain_summary(ctx)
    if b is not None:
        summary["smart_findings"] = b.get("findings", 0)
        summary["smart_checks"] = b.get("checks_run", 0) + b.get("reused", 0)
        summary["brain"] = b
    ctx.path("summary.json").write_text(json.dumps(summary, indent=2))
    _file_event(ctx.path("summary.json"), "write", len(summary) + 2)
    emit("summary", **summary)
    return StepResult("summary", "OK", time.time() - t0, detail=f"out-of-scope blocked total: {ctx.out_of_scope_total}")


# Tools each step may run (for showing the plan; a missing tool is skipped).
# "bugbro" means requests Bugbro makes itself, through the scope guard.
STEP_TOOLS: dict = {
    "01_nmap": ["nmap"],
    "02_subdomains": ["subfinder", "findomain", "assetfinder", "crt.sh"],
    "03_liveness": ["httpx", "httprobe"],
    "04_visual": ["puredns", "httpx", "aquatone"],
    "05_ports": ["naabu", "rustscan"],
    "06_dirs": ["feroxbuster"],
    "07_params": ["waybackurls", "gau", "gauplus", "hakrawler", "arjun"],
    "08_enrich": ["bugbro", "katana", "paramspider", "waymore", "subjs", "getJS", "linkfinder"],
    "09_regex": ["gf", "bugbro"],
    "10_tierA": ["bugbro"],
    "11_deep": ["uro", "kxss", "dalfox", "corsy", "sqlmap"],
    "12_secretfinder": ["secretfinder"],
    "13_takeover": ["nuclei", "subjack"],
    "13b_brain": ["bugbro"],
    "14_summary": [],
}

STEPS: list[tuple[str, str, Callable[[Ctx], StepResult]]] = [
    ("01_nmap", "Nmap baseline on apex", step_nmap),
    ("02_subdomains", "Subdomain enumeration & cleaning", step_subdomains),
    ("03_liveness", "Alive probing (httpx/httprobe)", step_liveness),
    ("04_visual", "Profiling & visual recon", step_profile_visual),
    ("05_ports", "Naabu + rustscan port scan", step_ports),
    ("06_dirs", "Directory fuzzing", step_dirs),
    ("07_params", "Parameter/URL collection", step_params),
    ("08_enrich", "Enrichment (robots/js/openapi/katana/...)", step_enrichment),
    ("09_regex", "Fuzz list & secret regex scans", step_fuzz_and_regex),
    ("10_tierA", "Tier-A active checks (CORS/SSRF/NoSQLi/...)", step_tierA),
    ("11_deep", "Deep scanners (dalfox/corsy/sqlmap/...)", step_deep_scanners),
    ("12_secretfinder", "SecretFinder pass", step_secretfinder),
    ("13_takeover", "Nuclei + subjack", step_nuclei_takeover),
    ("13b_brain", "Smart follow-ups (rule brain)", step_brain),
    ("14_summary", "Chain hints & summary", step_summary),
]


# ============================================================================
# Checkpoint / resume
# ============================================================================

# Files each step reads. A finished step's .done file stores a fingerprint of them (taken
# when the step ended, so a step that updates its own input, like 08_enrich, still matches),
# plus the mode, the scope, the tools that were installed and the options that change what
# the step does. --resume re-runs a step when any of these changed since it finished.
STEP_INPUTS: dict = {
    "03_liveness": ["subdomains/cleaned_subdomains.txt"],
    "04_visual": ["subdomains/cleaned_subdomains.txt", "subdomains/subdomains_alive.txt"],
    "05_ports": ["subdomains/subdomains_alive.txt", "subdomains/httpx_profile.txt"],
    "06_dirs": ["subdomains/httpx_profile.txt"],
    "07_params": ["subdomains/subdomains_alive.txt"],
    "08_enrich": ["subdomains/subdomains_alive.txt", "parameter_files/all_parameters.txt"],
    "09_regex": ["parameter_files/all_parameters.txt"],
    "10_tierA": ["parameter_files/all_parameters.txt", "fuzz.txt", "regex/secrets_hits.json"],
    "11_deep": ["parameter_files/all_parameters.txt", "fuzz.txt", "subdomains/subdomains_alive.txt"],
    "12_secretfinder": ["parameter_files/all_parameters.txt"],
    "13_takeover": ["subdomains/subdomains_alive.txt", "subdomains/cleaned_subdomains.txt"],
    "13b_brain": ["subdomains/httpx_profile.txt", "subdomains/subdomains_alive.txt", "directories.txt",
                  "parameter_files/all_parameters.txt", "fuzz.txt", "regex/secrets_hits.json",
                  "regex/body_findings.json", "secrets_grep/findings.json", "secrets_grep/body_findings.json",
                  "jwt_tokens.txt", "graphql/notes.txt", "nuclei_findings.txt", "port_scanning/naabu.txt",
                  "port_scanning/rustscan.txt"],
}
# Steps that do something different in quick and deep mode (the others ignore the mode).
MODE_DEPENDENT = {"08_enrich", "11_deep", "12_secretfinder", "13_takeover", "13b_brain"}
ALWAYS_RUN = {"14_summary"}  # cheap, and must reflect this invocation
HEARTBEAT_SECS = 20
CHECKPOINT_VERSION = 1


def tool_present(name: str) -> bool:
    if name in BIN_CANDIDATES:
        return resolve_bin(name) is not None
    if name == "httpx":
        return have("httpx") or have("httpx-toolkit")
    return have(name)


def _scope_fingerprint(ctx: Ctx) -> str:
    base = ctx.guard.sha256 if ctx.guard is not None else f"apex={ctx.domain}"
    return hashlib.sha256(f"{base};deny={','.join(sorted(ctx.deny))}".encode()).hexdigest()


def _step_options(ctx: Ctx, tag: str) -> dict:
    a = ctx.args
    opts = {"limit": getattr(a, "limit", None)}
    opts.update({
        "06_dirs": lambda: {"wordlist": find_wordlist(getattr(a, "wordlist", None))[0]},
        "08_enrich": lambda: {"katana": not a.no_katana},
        "10_tierA": lambda: {"oast_root": a.oast_root, "fuzz_all": bool(getattr(a, "fuzz_all", False)),
                             "cors_origin": a.cors_test_origin},
        "11_deep": lambda: {"fuzz_all": bool(getattr(a, "fuzz_all", False))},
        "13b_brain": lambda: {"brain": brain_tier(ctx), "budget": a.brain_budget},
    }.get(tag, dict)())
    return opts


def step_fingerprint(ctx: Ctx, tag: str) -> dict:
    h = hashlib.sha256()
    for rel in STEP_INPUTS.get(tag, []):
        h.update(rel.encode() + b"\0")
        fp = ctx.workdir / rel
        if fp.is_file():
            with open(fp, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
        else:
            h.update(b"<missing>")
    return {"v": CHECKPOINT_VERSION, "inputs_sha": h.hexdigest()[:32],
            "mode": ctx.mode if tag in MODE_DEPENDENT else "any",
            "scope_sha256": _scope_fingerprint(ctx),
            "tools_present": sorted(t for t in STEP_TOOLS.get(tag, []) if t not in ("bugbro", "crt.sh") and tool_present(t)),
            "options": _step_options(ctx, tag)}


def is_done(ctx: Ctx, tag: str, trust: bool = False) -> tuple:
    """(done?, why). Only a step that finished OK and whose fingerprint still matches is done.
    trust=True (--resume=trust) is the old behaviour: any .done file counts."""
    path = ctx.ckpt_dir / f"{tag}.done"
    if tag in ALWAYS_RUN:
        return False, "always re-run"
    if not path.exists():
        return False, "it did not finish OK before"
    if trust:
        return True, "trusted (--resume=trust)"
    try:
        saved = json.loads(path.read_text() or "null")
    except ValueError:
        saved = None
    if not isinstance(saved, dict) or saved.get("v") != CHECKPOINT_VERSION:
        return False, "an old checkpoint without a fingerprint (use --resume=trust to keep it)"
    now = step_fingerprint(ctx, tag)
    why = []
    if saved.get("mode") != now["mode"]:
        why.append(f"mode was {saved.get('mode')}, now {now['mode']}")
    if saved.get("scope_sha256") != now["scope_sha256"]:
        why.append("the scope changed")
    added = sorted(set(now["tools_present"]) - set(saved.get("tools_present") or []))
    gone = sorted(set(saved.get("tools_present") or []) - set(now["tools_present"]))
    if added:
        why.append("newly installed: " + ", ".join(added))
    if gone:
        why.append("no longer installed: " + ", ".join(gone))
    if saved.get("options") != now["options"]:
        changed = sorted(k for k in set(now["options"]) | set(saved.get("options") or {})
                         if (saved.get("options") or {}).get(k) != now["options"].get(k))
        why.append("options changed: " + ", ".join(changed))
    if saved.get("inputs_sha") != now["inputs_sha"]:
        why.append("its input files changed")
    return (not why), ("; ".join(why) or "unchanged since it finished")


def mark_done(ctx: Ctx, tag: str) -> None:
    ctx.ckpt_dir.mkdir(parents=True, exist_ok=True)
    rec = dict(step_fingerprint(ctx, tag), status="OK", finished=time.strftime("%Y-%m-%d %H:%M:%S"))
    (ctx.ckpt_dir / f"{tag}.done").write_text(json.dumps(rec, indent=2))


def reset_checkpoints(ctx: Ctx) -> None:
    if ctx.ckpt_dir.exists():
        shutil.rmtree(ctx.ckpt_dir)
    ctx.ckpt_dir.mkdir(parents=True, exist_ok=True)
    try:
        (ctx.workdir / "host_health.json").unlink()
    except OSError:
        pass


def run_stage(ctx: Ctx, tag: str, title_: str, fn: Callable[[Ctx], StepResult], resume, step_timeout: int) -> None:
    """resume: False, True / "check" (re-run a step whose fingerprint changed) or "trust"."""
    global _CUR_STEP
    if resume:
        done, why = is_done(ctx, tag, trust=resume == "trust")
        if done:
            log(f"[RESUME] skipping {tag} ({title_}) - already completed ({why})")
            emit("step_end", tag=tag, title=title_, status="SKIP", secs=0, detail=f"already completed (resume: {why})")
            return
        if tag not in ALWAYS_RUN and ((ctx.ckpt_dir / f"{tag}.done").exists()
                                      or (ctx.ckpt_dir / f"{tag}.inprogress").exists()):
            log(f"[RESUME] re-running {tag} ({title_}): {why}")
    if ctx.guard is not None:
        closed = ctx.guard.window_problem()
        why_not = (f"outside the engagement window ({closed})" if closed else
                   "prohibited by the scope file" if tag in ctx.guard.prohibited_tags() else None)
        if why_not:
            result = StepResult(title_, "SKIP", 0.0, detail=why_not)
            ctx.record(result)
            ctx.results_by_tag[tag] = result
            emit("step_end", tag=tag, title=title_, status="SKIP", secs=0, detail=why_not)
            return
    ctx.ckpt_dir.mkdir(parents=True, exist_ok=True)
    # A step that re-runs is not "done" until it finishes OK again, and the sentinel tells a
    # later --resume that it was interrupted.
    (ctx.ckpt_dir / f"{tag}.done").unlink(missing_ok=True)
    inprog = ctx.ckpt_dir / f"{tag}.inprogress"
    inprog.write_text(json.dumps({"started": time.strftime("%Y-%m-%d %H:%M:%S"), "pid": os.getpid()}))
    refresh_host_hints(ctx)
    title(title_)
    _CUR_STEP = tag
    _DROPPED.pop(tag, None)
    emit("step_start", tag=tag, title=title_, tools=STEP_TOOLS.get(tag, []))
    t0 = time.time()
    beat_stop = threading.Event()

    def heartbeat() -> None:  # so a long step never looks frozen
        while not beat_stop.wait(HEARTBEAT_SECS):
            emit("progress", heartbeat=True, elapsed_s=int(time.time() - t0))
            if not EVENTS:
                log(f"{tag} still running ({int(time.time() - t0)}s)")
    threading.Thread(target=heartbeat, daemon=True).start()
    try:
        result, timed_out = step_timeout_guard(fn, step_timeout, ctx)
        if timed_out:
            result = StepResult(title_, "TIMEOUT", time.time() - t0,
                                 detail=f"step exceeded {step_timeout}s wall-clock budget; "
                                        f"partial output (if any) was kept, moving on")
    except Exception as e:  # noqa: BLE001 - a single step must never kill the run
        result = StepResult(title_, "FAIL", time.time() - t0, detail=f"unhandled exception: {e}")
    beat_stop.set()
    dropped = _DROPPED.pop(tag, 0)
    if dropped and result.status == "OK":
        # Some requests were never sent: this step is not complete, so it must not be checkpointed
        # as done. An immediate retry would hit the same paused host, so only --resume retries it.
        result.status = "PARTIAL"
        result.retry_now = False
        result.detail = (result.detail + "; " if result.detail else "") + \
            f"{dropped} request(s) not sent because a host was paused or asked to wait (run --resume later)"
    ctx.record(result)
    ctx.results_by_tag[tag] = result
    emit("step_end", tag=tag, title=title_, status=result.status, secs=round(result.duration, 1),
         detail=result.detail[:400], count=result.count, oos=result.out_of_scope_dropped,
         http=_HTTP_SEEN.get(tag, 0))
    _CUR_STEP = ""
    # Allowlist, not denylist: only OK/SKIP genuinely mean "nothing left to
    # do here". FAIL and PARTIAL clearly shouldn't count as done - and a real
    # run just proved TIMEOUT must not either: when the *outer* step-timeout
    # guard fires (as opposed to a step's own internal PARTIAL return), it
    # never gets a chance to report what it actually finished, so treating
    # that as "done" silently threw away every chunk still queued behind the
    # one nuclei was mid-way through - exactly what chunking/resumability
    # was built to prevent. A denylist here missed TIMEOUT once already;
    # listing the few statuses that truly mean "done" can't miss a new one.
    save_host_health(ctx)
    try:
        inprog.unlink()
    except OSError:
        pass
    # Only OK means done. SKIP used to count too, so a "--mode quick" run followed by
    # "--resume --mode deep" never ran 11/12/13 (they had SKIPped with "quick mode"), and a
    # tool installed after the first run was never used. The fingerprint covers the rest.
    if result.status == "OK" and tag not in ALWAYS_RUN:
        mark_done(ctx, tag)


# ============================================================================
# Folder resolution - fixes bug.sh's double-cd / nested-folder bug
# ============================================================================

def resolve_workdir(domain: str, explicit: Optional[str]) -> Path:
    folder_name = sanitize_name(domain)
    if explicit:
        target = Path(explicit).expanduser().resolve()
    else:
        cwd = Path.cwd()
        # bug.sh's bug: it always did `mkdir -p "$folder_name"; cd "$folder_name"`
        # even when already sitting inside that folder on a resumed run,
        # producing <domain>/<domain>/... . Check first instead.
        target = cwd if cwd.name == folder_name else cwd / folder_name
    target.mkdir(parents=True, exist_ok=True)
    return target


# ============================================================================
# Report
# ============================================================================

def print_summary(ctx: Ctx) -> None:
    print(f"\n{C.BOLD}{'=' * 70}{C.RESET}")
    print(f"{C.BOLD} RESULTS - {ctx.domain} ({ctx.mode} mode){C.RESET}")
    print(f"{C.BOLD}{'=' * 70}{C.RESET}")
    for r in ctx.results:
        color = {"OK": C.GREEN, "PARTIAL": C.YELLOW, "SKIP": C.DIM,
                 "FAIL": C.RED, "TIMEOUT": C.RED}[r.status]
        line = f"  {color}{r.status:<8}{C.RESET} {r.name:<28} {r.duration:6.1f}s"
        if r.count is not None:
            line += f"  count={r.count}"
        if r.out_of_scope_dropped:
            line += f"  {C.CYAN}scope-blocked={r.out_of_scope_dropped}{C.RESET}"
        print(line)
    print_brain_decisions(ctx)
    print(f"{C.BOLD}{'-' * 70}{C.RESET}")
    for h, why in sorted(paused_hosts().items()):
        print(f"  {C.YELLOW}Paused host{C.RESET} {h}: {why}")
    print(f"  Total out-of-scope requests blocked: {C.CYAN}{ctx.out_of_scope_total}{C.RESET}")
    bad = sum(1 for r in ctx.results if r.status in BAD_STATES)
    print(f"  Steps failed/timed-out: {C.RED if bad else C.GREEN}{bad}{C.RESET} / {len(ctx.results)}")
    print(f"  Full JSON report: {ctx.path('report.json')}")


def print_brain_decisions(ctx: Ctx, limit: int = 12) -> None:
    """The 'why' behind the smart follow-ups: what was seen, where, which rule ran
    and what it found (from brain/decisions.jsonl, so it also works after --resume)."""
    p = ctx.path("brain", "decisions.jsonl")
    if not p.exists():
        return
    rows = []
    for ln in read_lines(p):
        try:
            rows.append(json.loads(ln))
        except ValueError:
            pass
    if not rows:
        return
    rank = {s: i for i, s in enumerate(brain.SEVERITIES)}
    acted = sorted((r for r in rows if r.get("action") in ("ran", "reused")),
                   key=lambda r: -rank.get(r.get("severity"), 0))
    other = [r for r in rows if r.get("action") not in ("ran", "reused")]
    print(f"{C.BOLD}{'-' * 70}{C.RESET}")
    print(f"  {C.BOLD}Smart decisions{C.RESET} ({len(rows)}; full list: {p.parent / 'decisions.md'})")
    sev_color = {"high": C.RED, "medium": C.YELLOW, "low": C.YELLOW, "info": C.DIM}
    for r in (acted + other)[:limit]:
        res = (r.get("results") or [""])[0]
        sev = r.get("severity", "info") if r.get("action") in ("ran", "reused") else "-"
        what = r.get("action", "?") if r.get("action") != "ran" else "ran"
        print(f"  {sev_color.get(sev, C.DIM)}{sev:<7}{C.RESET} {r.get('signal', '?')} {str(r.get('seen', ''))[:60]}"
              f" -> {r.get('rule', '?')} [{what}] {res[:110]}")
    if len(rows) > limit:
        print(f"  {C.DIM}... {len(rows) - limit} more in {p.parent / 'decisions.md'}{C.RESET}")


def _read_json(path: Path):
    try:
        return json.loads(path.read_text()) if path.exists() else None
    except ValueError:
        return None


def write_json_report(ctx: Ctx) -> None:
    """Persist step results keyed by their stable step tag, merged with
    whatever was already on disk, instead of overwriting report.json wholesale.

    Found live: running `--only 13_takeover` after an earlier full run wiped
    report.json down to just that one step, silently losing the record of
    every earlier step (subdomain-enum, liveness, ...) that had already
    completed. A resumed/partial run should only ever *add to* the picture,
    never erase the parts it didn't touch this time.
    """
    report_path = ctx.path("report.json")
    merged: dict[str, dict] = {}
    if report_path.exists():
        try:
            merged.update(json.loads(report_path.read_text()).get("steps_by_tag", {}))
        except Exception:
            pass
    merged.update({tag: vars(r) for tag, r in ctx.results_by_tag.items()})
    ordered_steps = [merged[tag] for tag, _, _ in STEPS if tag in merged]

    data = {
        "domain": ctx.domain,
        "mode": ctx.mode,
        "workdir": str(ctx.workdir),
        # out_of_scope_skipped.txt is append-only across every invocation,
        # so its line count - unlike ctx.out_of_scope_total, which only
        # counts drops seen in *this* invocation - is always the true
        # all-time total regardless of how many partial/resumed runs it took.
        "out_of_scope_blocked": len(read_lines(ctx.oos_file)),
        "paused_hosts": paused_hosts(),
        "nuclei_tech_tags": _read_json(ctx.path("nuclei_tech_tags.json")),
        "tools": {t: {k: v for k, v in r.items() if k in ("status", "version", "path")}
                  for t, r in (getattr(ctx, "tools", None) or {}).items()},
        "steps_by_tag": merged,
        "steps": ordered_steps,
    }
    report_path.write_text(json.dumps(data, indent=2))
    _file_event(report_path, "write", len(ordered_steps))


# ============================================================================
# CLI
# ============================================================================

# ============================================================================
# --doctor: preflight (tools, versions, httpx flavour, wordlist, templates, OAST)
# ============================================================================

# How to ask each tool for its version (ProjectDiscovery tools get -duc: no update check).
VERSION_ARGS: dict = {
    "nmap": [["--version"]], "nuclei": [["-version", "-duc"], ["-version"]],
    "httpx": [["-version", "-duc"], ["-version"]], "subfinder": [["-version", "-duc"], ["-version"]],
    "naabu": [["-version", "-duc"], ["-version"]], "katana": [["-version", "-duc"], ["-version"]],
    "dalfox": [["version"]], "feroxbuster": [["--version"]], "sqlmap": [["--version"]],
    "rustscan": [["--version"]], "findomain": [["--version"]], "puredns": [["--version"]],
    "waymore": [["--version"]], "aquatone": [["-version"]], "gau": [["--version"]],
}
_VERSION_RE = re.compile(r"\bv?(\d+\.\d+(?:\.\d+)?)")


def _quick(cmd: list, timeout: int = 8) -> str:
    """stdout+stderr of a short local command ('' on any problem). Never reads stdin."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return strip_ansi((r.stdout or "") + "\n" + (r.stderr or ""))
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""


def _tool_path(name: str) -> Optional[str]:
    if name in BIN_CANDIDATES:
        b = resolve_bin(name)
        return shutil.which(b) if b else None
    if name == "httpx":
        return shutil.which("httpx") or shutil.which("httpx-toolkit")
    return shutil.which(name)


def _tool_version(name: str, path: str) -> Optional[str]:
    for extra in VERSION_ARGS.get(name, []):
        m = _VERSION_RE.search(_quick([path] + extra))
        if m:
            return m.group(1)
    return None


def all_step_tools() -> list:
    return sorted({t for ts in STEP_TOOLS.values() for t in ts if t not in ("bugbro", "crt.sh")})


def tool_inventory(tools: Optional[list] = None, versions: bool = True) -> dict:
    """{tool: {"status": OK|MISSING, "path", "version"}} from the local PATH (fast, parallel)."""
    tools = tools or all_step_tools()
    out = {t: {"status": "MISSING", "path": None, "version": None} for t in tools}
    found = {t: _tool_path(t) for t in tools}

    def one(t):
        return t, (_tool_version(t, found[t]) if versions else None)
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        for t, ver in ex.map(one, [t for t in tools if found[t]]):
            out[t] = {"status": "OK", "path": found[t], "version": ver}
    return out


def vaptools_cmd() -> Optional[list]:
    exe = shutil.which("vaptools")
    if exe:
        return [exe]
    env = os.environ.get("VAPTOOLS")
    if env and Path(env).expanduser().is_file():
        pth = str(Path(env).expanduser())
        return [sys.executable, pth] if pth.endswith(".py") else [pth]
    return None


def vaptools_inventory(tools: list) -> Optional[dict]:
    """Vaptools' read-only audit (--check --json --only ...), mapped to Bugbro's tool names.
    Vaptools 2.1+ also reports OUTDATED (for example dalfox v1, getJS v1) and BROKEN."""
    cmd = vaptools_cmd()
    if not cmd:
        return None
    raw = _quick(cmd + ["--check", "--json", "--no-color", "--only", ",".join(tools)], timeout=300)
    start = raw.find("{")
    try:
        data = json.loads(raw[start:raw.rfind("}") + 1]) if start >= 0 else None
    except ValueError:
        data = None
    if not isinstance(data, dict) or not isinstance(data.get("summary"), list):
        return None
    rows = {}
    for r in data["summary"]:
        if isinstance(r, dict):
            name = str(r.get("tool", "")).lower()
            rows[name[:-3] if name.endswith(".py") else name] = r
    out = {}
    for t in tools:
        r = rows.get(t.lower()) or rows.get(t.lower() + ".py")
        if r and r.get("status") != "SKIP":
            out[t] = {"status": r.get("status"), "path": r.get("path"), "version": r.get("version"),
                      "note": r.get("note") or ""}
        else:
            out[t] = {"status": "MISSING", "path": None, "version": None, "note": "not reported by vaptools"}
    return out


def httpx_flavour() -> tuple:
    """("projectdiscovery" | "python" | "missing" | "unknown", explanation)."""
    if have("httpx-toolkit") and not have("httpx"):
        return "projectdiscovery", "httpx-toolkit (ProjectDiscovery's httpx, Kali name)"
    if not have("httpx"):
        return "missing", "httpx is not installed (03_liveness falls back to a slower built-in check)"
    out = _quick(["httpx", "-h"])
    if "tech-detect" in out or "projectdiscovery" in out.lower():
        return "projectdiscovery", f"{shutil.which('httpx')} is ProjectDiscovery's httpx"
    if "Usage: httpx" in out or "HTTP client" in out or "--http2" in out:
        return "python", (f"{shutil.which('httpx')} is the Python 'httpx' HTTP client CLI, not ProjectDiscovery's "
                          "httpx. Steps 03/04 need ProjectDiscovery's (go install github.com/projectdiscovery/httpx/"
                          "cmd/httpx@latest, or run Vaptools), and it must come first in PATH")
    return "unknown", f"could not tell which httpx {shutil.which('httpx')} is"


def nuclei_templates_info() -> dict:
    cands = [os.environ.get("NUCLEI_TEMPLATES")]
    cfg = Path("~/.config/nuclei/.templates-config.json").expanduser()
    try:
        cands.append(json.loads(cfg.read_text()).get("nuclei-templates-directory"))
    except (OSError, ValueError, AttributeError):
        pass
    cands += [str(Path("~/nuclei-templates").expanduser()), str(Path("~/.local/nuclei-templates").expanduser())]
    for d in cands:
        if d and Path(d).is_dir():
            marks = [Path(d)] + [Path(d) / n for n in ("templates-checksum.txt", ".version", "TEMPLATES-STATS.json")]
            newest = max(m.stat().st_mtime for m in marks if m.exists())
            return {"path": d, "age_days": int((time.time() - newest) // 86400)}
    return {"path": None, "age_days": None}


def run_doctor(args: argparse.Namespace) -> int:
    tools = all_step_tools()
    via = "vaptools"
    inv = vaptools_inventory(tools)
    if inv is None:
        via, inv = "PATH", tool_inventory(tools)
    flav, flav_why = httpx_flavour()
    wl, wl_why = find_wordlist(getattr(args, "wordlist", None))
    tpl = nuclei_templates_info()
    problems, hints = [], []
    if flav == "python":
        problems.append(flav_why)
    for t, r in sorted(inv.items()):
        if r["status"] in ("BROKEN", "FAILED"):
            problems.append(f"{t}: {r['status']} {r.get('note', '')}".strip())
        elif r["status"] in ("OUTDATED", "WARN"):
            hints.append(f"{t}: {r['status']} {r.get('note', '')}".strip())
    missing = [t for t, r in sorted(inv.items()) if r["status"] in ("MISSING", "NOTFOUND")]
    if missing:
        hints.append(f"{len(missing)} tool(s) missing, their parts of the scan are skipped: {', '.join(missing)} "
                     f"(Vaptools installs them: python3 vaptools.py --profile bugbro)")
    dal = inv.get("dalfox") or {}
    if str(dal.get("version") or "").startswith("1."):
        hints.append("dalfox v1 found: it works with Bugbro's 'dalfox file <f> --silence', but v2 finds more")
    if wl is None:
        hints.append(wl_why)
    if tpl["path"] is None and (inv.get("nuclei") or {}).get("status") == "OK":
        hints.append("nuclei-templates not found: run 'nuclei -update-templates'")
    elif tpl["age_days"] is not None and tpl["age_days"] > 14:
        hints.append(f"nuclei-templates are {tpl['age_days']} days old: run 'nuclei -update-templates'")
    if not args.oast_root:
        hints.append("no --oast-root: SSRF callbacks in 10_tierA are off (use your own interactsh server for client work)")
    report = {"python": sys.version.split()[0], "tools_checked_via": via, "tools": inv,
              "httpx": {"flavour": flav, "detail": flav_why}, "wordlist": {"path": wl, "detail": wl_why},
              "nuclei_templates": tpl, "oast_root": args.oast_root or None, "problems": problems, "hints": hints}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"{C.BOLD}Bugbro doctor{C.RESET}  (Python {report['python']}, tools checked via {via})")
        for t, r in sorted(inv.items()):
            col = C.GREEN if r["status"] == "OK" else (C.YELLOW if r["status"] in ("OUTDATED", "WARN", "MISSING") else C.RED)
            print(f"  {col}{r['status']:<9}{C.RESET} {t:<14} {r.get('version') or '':<12} {r.get('path') or ''}")
        print(f"  httpx:     {flav_why}")
        print(f"  wordlist:  {wl_why}")
        print(f"  templates: " + (f"{tpl['path']} ({tpl['age_days']} days old)" if tpl["path"] else "not found"))
        print(f"  OAST root: {args.oast_root or 'not set'}")
        for pr in problems:
            err(pr)
        for h in hints:
            warn(h)
        if not problems:
            ok("ready" + (" (see the hints above)" if hints else ""))
    return 1 if problems else 0


def _positive_int(v: str) -> int:
    """argparse type for flags where 0/negative is a footgun. In particular
    --limit used the idiom `args.limit or len(seq)`, so --limit 0 silently meant
    "no cap" (0 is falsy) instead of "process zero" - reject it up front with a
    clear message rather than carry that ambiguity into every capped step."""
    iv = int(v)
    if iv < 1:
        raise argparse.ArgumentTypeError("must be a positive integer (>= 1); omit the flag for no cap")
    return iv


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bugscan.py",
        description="Scope-safe, crash-resistant recon orchestrator (Python rewrite of bug.sh).")
    p.add_argument("target", nargs="?", help="domain, or a file containing one domain per line")
    p.add_argument("--doctor", action="store_true",
                   help="check the setup and exit: tools and versions (through Vaptools when installed), "
                        "ProjectDiscovery httpx vs the Python httpx CLI, wordlist, nuclei-templates age, OAST root")
    p.add_argument("--mode", choices=["quick", "deep"], default="deep")
    p.add_argument("--workdir", default=None, help="explicit output directory (default: ./<sanitized-domain>)")
    p.add_argument("--resume", action="store_true",
                   help="continue in the same folder: skip steps that finished OK and whose inputs, mode, scope, "
                        "installed tools and options are unchanged; re-run the rest. --resume=trust skips every "
                        "step with a checkpoint, like older versions")
    p.add_argument("--resume-trust", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--fresh", action="store_true", help="wipe checkpoints and start over")
    p.add_argument("--yes", "-y", action="store_true", help="non-interactive (assume yes)")
    p.add_argument("--json", action="store_true", help="only print the final JSON report, no colored UI")
    p.add_argument("--events", action="store_true",
                   help="print one JSON event line (prefixed '@@BB ') per step, tool command, saved file and request; "
                        "used by the web UI to show everything live")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--timeout", type=int, default=120, help="base per-tool-call timeout in seconds (default 120)")
    p.add_argument("--step-timeout", type=int, default=900,
                   help="hard wall-clock budget per pipeline step, in seconds (default 900 = 15 min)")
    p.add_argument("--concurrency", type=int, default=10, help="parallel workers for per-host/per-url checks")
    p.add_argument("--limit", type=_positive_int, default=None,
                   help="optional cap (>= 1) on how many in-scope URLs a step processes; omit for no cap (process all)")
    p.add_argument("--httpx-threads", type=int, default=200)
    p.add_argument("--naabu-concurrency", type=int, default=50)
    p.add_argument("--nuclei-rate", type=int, default=50)
    p.add_argument("--nuclei-seconds-per-host", type=float, default=45.0,
                   help="starting per-host time estimate for the nuclei step's chunk budgeting, used only "
                        "until a real chunk has run on this target - after that, nuclei_timing.json records "
                        "the actually-observed rate and that's used instead (a flat guess was wrong by ~3x "
                        "on a real Tesla run: estimated 30-45s/host, actual ~130s/host)")
    p.add_argument("--nuclei-chunk-size", type=int, default=10,
                   help="hosts per nuclei chunk (default 10) - each chunk's real elapsed time is used to "
                        "set the next chunk's budget, and a completed chunk is checkpointed so a run that "
                        "can't fit the whole host list in one --step-timeout picks up where it left off on "
                        "--resume instead of being all-or-nothing")
    p.add_argument("--max-partial-retries", type=int, default=20,
                   help="how many times a step is automatically re-entered after a PARTIAL result before "
                        "giving up and moving on (default 20) - lets a large chunked scan push through "
                        "several slow chunks unattended instead of needing a manual --resume each time, "
                        "while still bounding a step that genuinely never finishes (e.g. a permanently "
                        "unreachable host)")
    p.add_argument("--fetch-bodies-per-host", type=int, default=10)
    p.add_argument("--oast-max-per-host", type=int, default=12)
    p.add_argument("--cache-sample-per-host", type=int, default=4)
    p.add_argument("--oast-root", default="", help="your OAST provider's root domain, e.g. abc.oast.pro")
    p.add_argument("--cors-test-origin", default="https://attacker.example")
    p.add_argument("--nuclei-tech", action="store_true",
                   help="step 13: also run the 'panel' templates of each host's detected technology (from the "
                        "04_visual profile). Tech can only narrow safe categories; default-login, bruteforce, "
                        "rce, fuzzing and code/headless templates are always excluded")
    p.add_argument("--oast", action="store_true",
                   help="run interactsh-client during 10_tierA and match SSRF callbacks to the exact request "
                        "(HTTP callback = CONFIRMED, DNS only = LIKELY). Uses --oast-server / BUGBRO_OAST_SERVER when "
                        "set; otherwise a PUBLIC interactsh server, which sees the target URLs")
    p.add_argument("--oast-server", default=None, help="your own interactsh server URL (recommended for client work)")
    p.add_argument("--oast-token", default=None, help="auth token for a protected interactsh server")
    p.add_argument("--oast-wait", type=int, default=30, help="seconds to keep listening for late callbacks (default 30)")
    p.add_argument("--collect-oast", default=None, metavar="FILE",
                   help="only match an interactsh-client -json FILE against the tokens of an earlier run in the same "
                        "folder; sends nothing")
    p.add_argument("--no-katana", action="store_true",
                   help="skip the katana active crawler in the enrichment step (lighter/faster run, smaller "
                        "footprint; loses the JS/crawl-only endpoints only katana finds). Katana runs by "
                        "default in deep mode.")
    p.add_argument("--katana-timeout", type=_positive_int, default=180,
                   help="katana's OWN crawl budget in seconds (default 180), kept separate from the overall "
                        "enrichment step-timeout so a slow crawl can't starve paramspider/waymore/subjs/getJS/"
                        "linkfinder; capped below the step budget. Partial output is kept if katana hits it.")
    p.add_argument("--brain", choices=["off", "notes", "light", "active"], default=None,
                   help="highest tier the smart follow-ups (step 13b_brain) may use: off, notes (no requests), "
                        "light (GET only) or active (may POST, e.g. GraphQL introspection). Default: active in "
                        "deep mode, light in quick mode")
    p.add_argument("--wordlist", default=None,
                   help="directory wordlist for 06_dirs (default: BUGBRO_WORDLIST, then SecLists "
                        "raft-medium-directories.txt / common.txt, then Kali's dirbuster list)")
    p.add_argument("--host-rate-limit", type=float, default=10.0,
                   help="most requests per second Bugbro itself sends to one host (default 10; 0 = no limit). "
                        "Hosts that answered 403/429 or sit behind a WAF/CDN get half")
    p.add_argument("--max-host-errors", type=_positive_int, default=5,
                   help="pause a host for the rest of the run after this many network errors in a row (default 5)")
    p.add_argument("--fuzz-all", action="store_true",
                   help="send every probe (SSRF, NoSQLi, traversal, open redirect) to every parameter, instead "
                        "of routing each probe to parameters whose name suggests that bug")
    p.add_argument("--brain-budget", type=_positive_int, default=brain.DEFAULT_BUDGET,
                   help=f"most requests the smart follow-ups may send in total (default {brain.DEFAULT_BUDGET})")
    p.add_argument("--only", default=None, help="comma-separated step tags to run, e.g. 01_nmap,02_subdomains")
    p.add_argument("--deny", default="",
                   help="comma-separated hosts/suffixes to hard-exclude even though they match the apex domain "
                        "(e.g. a bug-bounty program's explicitly out-of-scope assets)")
    p.add_argument("--rate-limit", type=_positive_int, default=None,
                   help="global requests/second cap passed to tools that support one (httpx/katana/nuclei -rl; "
                        "naabu -rate gets 20x since port probes are single packets)")
    p.add_argument("--scope-file", default=None,
                   help="program scope file (+/- rules, wildcards, IP ranges; see scope_guard.py). Replaces the "
                        "'apex + all subdomains' rule, blocks names resolving to private IPs, and keeps crawlers "
                        "on their own host. Create one with: python3 bugbro_agent.py init")
    return p


def validate_domain(d: str) -> bool:
    return bool(re.match(r"^([A-Za-z0-9-]+\.)+[A-Za-z]{2,63}$", d))


def run_for_domain(domain: str, args: argparse.Namespace) -> int:
    workdir = resolve_workdir(domain, args.workdir)
    try:
        ctx = Ctx(args, domain, workdir)
    except ScopeError as e:
        err(f"scope file error: {e}")
        return 2
    if ctx.guard is not None:
        apex = ctx.domain
        covered = ctx.guard.check_host(apex, resolve=False).allowed or any(
            r.allow and r.kind in ("host", "wildcard") and (r.value == apex or r.value.endswith("." + apex))
            for r in ctx.guard.rules)
        if not covered:
            err(f"{apex} is not covered by the scope file {ctx.guard.source}")
            return 2
        log(f"scope file: {ctx.guard.source} (sha256 {ctx.guard.sha256[:12]})")
        closed = ctx.guard.window_problem()
        if closed:
            err(f"not starting: outside the engagement window in the scope file ({closed})")
            return 2
    ctx.ckpt_dir.mkdir(parents=True, exist_ok=True)
    if getattr(args, "collect_oast", None):
        res = collect_oast(ctx, args.collect_oast)
        conf = sum(1 for r in res if r["status"] == "CONFIRMED")
        ok(f"OAST: {conf} CONFIRMED, {len(res) - conf} LIKELY -> {ctx.path('oast', 'results.jsonl')}")
        for r in res:
            log(f"[{r['status']}] {r.get('param')}: {r.get('url')} ({', '.join(r['protocols'])})")
        return 0

    resume = "trust" if getattr(args, "resume_trust", False) else ("check" if args.resume else False)
    if args.fresh:
        reset_checkpoints(ctx)
        resume = False
    elif not args.resume and any(ctx.ckpt_dir.glob("*.done")) and not args.yes:
        ans = input(f"Found previous checkpoints in {ctx.ckpt_dir}. Resume? (Y/n): ").strip().lower()
        resume = "check" if ans != "n" else False
        if not resume:
            reset_checkpoints(ctx)

    only = set(args.only.split(",")) if args.only else None
    global _RUN_WORKDIR, _HTTP_SEEN
    _RUN_WORKDIR = workdir
    _HTTP_SEEN = {}
    reset_host_state()
    try:  # host health describes THIS run only: an old pause must never come back on a later run
        ctx.path("host_health.json").unlink()
    except OSError:
        pass
    interrupted = sorted(p.stem for p in ctx.ckpt_dir.glob("*.inprogress"))
    if resume:
        if interrupted:
            log(f"[RESUME] resuming {len(interrupted)} interrupted step(s): {', '.join(interrupted)}")
    for stale in ctx.ckpt_dir.glob("*.inprogress"):
        stale.unlink()
    planned = [t for t, _, _ in STEPS if not only or t in only or t == "14_summary"]
    emit("run_start", domain=domain, mode=args.mode, workdir=str(workdir.resolve()),
         scope=(ctx.guard.source if ctx.guard else f"{domain} and its subdomains"),
         scope_sha256=(ctx.guard.sha256 if ctx.guard else None),
         exclude=ctx.deny, rate_limit=getattr(args, "rate_limit", None), crawler=not args.no_katana,
         resume=resume or None, interrupted=interrupted if resume else [],
         steps=[{"tag": t, "title": ti, "tools": STEP_TOOLS.get(t, [])} for t, ti, _ in STEPS if t in planned])

    if not args.json:
        print(f"{C.BOLD}bugscan.py{C.RESET} - domain={domain} mode={args.mode} workdir={workdir}")
    inventory: dict = {}
    inv_thread = threading.Thread(target=lambda: inventory.update(tool_inventory()), daemon=True)
    inv_thread.start()

    for tag, title_, fn in STEPS:
        if only and tag not in only:
            continue
        run_stage(ctx, tag, title_, fn, resume, args.step_timeout)
        # PARTIAL means real progress was kept but the step's own safety
        # budget ran out before everything was done (e.g. nuclei-takeover's
        # chunked scan hitting one unusually slow chunk and stopping rather
        # than risk an unbounded wait on a host that might never respond).
        # Found live on a real 359-host/36-chunk Tesla run: launching once
        # with a huge --step-timeout did NOT mean it ran unattended for 14
        # hours - the process exited after the first slow chunk, and nothing
        # short of a human noticing and manually re-running --resume kept it
        # going. Re-entering the same step automatically removes exactly that
        # babysitting requirement for a large real-world target, while the
        # retry cap still stops a step that is never actually making progress
        # (e.g. the same host permanently unreachable) from looping forever.
        retries = 0
        while (ctx.results_by_tag.get(tag) is not None
               and ctx.results_by_tag[tag].status == "PARTIAL"
               and ctx.results_by_tag[tag].retry_now
               and retries < args.max_partial_retries):
            retries += 1
            log(f"[AUTO-RETRY {retries}/{args.max_partial_retries}] {title_} returned PARTIAL - "
                f"re-entering to continue")
            run_stage(ctx, tag, title_, fn, resume=True, step_timeout=args.step_timeout)

    # step_summary is cheap (no external tools - just counts existing output
    # files) and must reflect *this* invocation's final state. Found live: a
    # `--only 13_takeover` run left summary.json dated from hours earlier,
    # with totals that no longer matched what had actually just run, because
    # 14_summary itself was never in that --only set so never re-ran.
    if only is not None and "14_summary" not in only:
        run_stage(ctx, "14_summary", "Chain hints & summary", step_summary, resume=False,
                  step_timeout=args.step_timeout)

    inv_thread.join(timeout=30)
    ctx.tools = dict(inventory)
    write_json_report(ctx)
    rc = 1 if any(r.status in BAD_STATES for r in ctx.results) else 0
    emit("run_end", rc=rc, workdir=str(workdir.resolve()), report=str(ctx.path("report.json").resolve()),
         summary=str(ctx.path("summary.json").resolve()), out_of_scope_blocked=ctx.out_of_scope_total)
    if args.json:
        print(json.dumps({"domain": domain, "steps": [vars(r) for r in ctx.results],
                           "out_of_scope_blocked": ctx.out_of_scope_total}, indent=2))
    else:
        print_summary(ctx)

    return 1 if any(r.status in BAD_STATES for r in ctx.results) else 0


def normalize_argv(argv: list) -> list:
    """--resume=trust / --resume=check spelled with '=' (argparse can't take an optional value
    on a flag before the positional target without swallowing the target)."""
    out = []
    for a in argv:
        if a == "--resume=trust":
            out += ["--resume", "--resume-trust"]
        elif a == "--resume=check":
            out.append("--resume")
        else:
            out.append(a)
    return out


def main(argv: Optional[list] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(normalize_argv(sys.argv[1:] if argv is None else argv))
    global NO_COLOR, EVENTS, SHOW_COMMANDS
    if args.no_color:
        NO_COLOR = True
    EVENTS = bool(args.events)
    SHOW_COMMANDS = not args.json
    if args.doctor:
        return run_doctor(args)
    if not args.target:
        parser.error("the following arguments are required: target (or use --doctor)")

    target = args.target
    if Path(target).is_file():
        rc = 0
        for line in read_lines(Path(target)):
            d = line.split("://", 1)[-1].split("/", 1)[0]
            if validate_domain(d):
                rc |= run_for_domain(d, args)
            else:
                warn(f"skipping invalid domain entry: {d}")
        return rc

    d = target.split("://", 1)[-1].split("/", 1)[0]
    if not validate_domain(d):
        err(f"invalid domain: {d}")
        return 1
    return run_for_domain(d, args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        err("interrupted by user")
        sys.exit(130)
