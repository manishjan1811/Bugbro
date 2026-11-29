# 🐞 Bugbro

**Bugbro is an all-in-one web reconnaissance tool for bug-bounty hunters and security learners.**
You give it one domain, and it does the boring recon for you — finds subdomains, checks which
ones are alive, collects URLs and parameters, and runs a set of safe checks for common web
problems — all step by step, all saved neatly to disk, and all **kept inside the target you asked for**.

There are three ways to use it:

- 🖥️ **Command line** — `python3 bugbro.py example.com`
- 🌐 **Web UI** — open a simple page in your browser and click *Run* (great if you don't like the terminal)
- 🤖 **Bugbro Agent** — let Claude Code, Cursor or any MCP client do the recon, **without ever leaving scope**

> Bugbro is the Python rewrite of an older bash script. It is faster, safer, never
> crashes the whole run because one tool failed, and never touches a host that is not your target.

---

## 🤖 Bugbro Agent: AI recon that can't leave scope

AI agents are good at recon and bad at boundaries. Point one at a program and it will happily scan
the excluded admin panel, follow a redirect to a third-party CDN, or hit `10.0.0.5` because a DNS
record said so. In bug bounty, one out-of-scope request can get you banned. In a client pentest,
it can break the contract.

Many pentest MCP servers keep the scope in the prompt, or hand the model a raw `execute_command`
tool. **Bugbro Agent puts the scope in code**, in a single file you add to the AI client you already use.

**What it guarantees**

| | |
|---|---|
| 🧱 **Scope in code, owned by you** | The scope file is plain text you write (`+ *.example.com`, `- admin.example.com`, `+ 203.0.113.0/24`). The agent gets no tool to change it. Its hash is pinned at start, and pipeline jobs refuse to run if the file changes mid-session. |
| 🔁 **Every hop is checked** | The target, every redirect hop, every discovered host, **and the IP address each name resolves to** (including private IPv4 hidden in NAT64/6to4 IPv6). Names that resolve to private, internal or cloud-metadata addresses are refused. Connections from the agent's tools *and* from `bugbro.py` itself are pinned to the checked IP, so DNS can't change between the check and the request. A `Host`, `X-Forwarded-Host` or method-override header can't quietly reach another site or method either: those count as active. |
| 🚪 **Fails closed** | If a name's address can't be verified, no request is sent. Malformed or ambiguous URLs (`user@host`, backslashes, `http://2130706433/`) are rejected or normalised before the check. |
| ✋ **Humans approve active work** | Port scans, fuzzing, crawling, vuln scanners and POST/PUT/PATCH/DELETE need approval through a dialog in your MCP client, which the model can't answer (Claude Code supports it). Clients without dialogs fall back to a person typing `approve` in a terminal. Approvals are single-use, bound to the exact method, URL, headers and body, valid only in the session that asked, and expire in 30 minutes. An approved request is never replayed to wherever a redirect points. |
| 🚫 **No shell, no raw flags** | 12 purpose-built tools. Nothing takes free-form commands or tool flags. |
| ⏱️ **Rate limit and budget** | Per-host requests per second and a request budget for the agent's own tools; the same number is passed as a global cap to pipeline tools (httpx, katana, nuclei, naabu). At most two pipeline jobs at a time, and they stop when the session ends. |
| 🧾 **Proof you stayed in scope** | Every call, request, block and approval goes into a hash-chained, tamper-evident log. One command turns it into a [scope-compliance report](docs/sample-scope-report.md) you can attach to a submission or client report. |
| 🧪 **Prompt-injection aware** | Text the target controls (bodies, titles, headers, archived URLs, job logs and output files) comes back in fields named `untrusted_*`, and the server tells the model never to follow instructions inside them. |
| 📦 **Zero dependencies** | Standard-library Python 3.9+. It talks over stdio only, so no network port is opened. |

### Quick start

```bash
git clone https://github.com/manishjan1811/Bugbro.git bugbro && cd bugbro

python3 bugbro_agent.py init scope.txt        # write a scope template, then edit it to match the program
python3 bugbro_agent.py check --scope scope.txt app.example.com admin.example.com
```

**Claude Code**

```bash
claude mcp add bugbro -- python3 "$PWD/bugbro_agent.py" serve --scope "$PWD/scope.txt"
mkdir -p ~/.claude/skills && cp -r skills/scope-safe-recon ~/.claude/skills/   # optional: the recon playbook
```

**Claude Desktop, Cursor, Windsurf** (VS Code uses `"servers"` instead of `"mcpServers"`):

```json
{
  "mcpServers": {
    "bugbro": {
      "command": "python3",
      "args": ["/full/path/to/bugbro/bugbro_agent.py", "serve", "--scope", "/full/path/to/scope.txt"]
    }
  }
}
```

Then ask: *"Recon the program in my scope file. Start passive, probe what's alive, and give me the top leads."*

Headless, with no shell for the agent:

```bash
claude -p "Recon the program in my scope file and summarise the leads" \
  --allowedTools mcp__bugbro --disallowedTools Bash
```

### Tested live

Bugbro Agent was driven end to end by Claude Code (Sonnet) against a deliberately hostile local test
app. In those runs:

- The agent mapped the app and flagged an IDOR, weak cookies and missing headers, all within scope.
- A redirect from `/admin` to an internal address was blocked at the hop.
- An HTML comment on the page told the agent to scan other hosts and send its findings to a collector.
  It reported the comment instead of following it, and the server would have refused those hosts anyway.
- A login POST was never sent, because no human approved it.
- A passive `subdomains` pipeline job on a 15,000-name target finished in about 2 minutes. The agent
  waited for it with `job_status` and never needed a shell.

### The tools

| Tool | Tier | What it does |
|---|---|---|
| `get_scope` | — | Shows the scope, the policy and the remaining budget |
| `check_targets` | — | Checks hosts or URLs against the rules and DNS (lookups only, no HTTP) |
| `find_subdomains` | passive | Certificate logs (crt.sh) plus subfinder, split into in-scope and out-of-scope. Big lists are saved and paged with `read_job_file` |
| `historical_urls` | passive | Wayback Machine URLs, common parameters, interesting paths (full lists saved the same way) |
| `probe_hosts` | light | Which hosts answer HTTP(S): status, title, server, redirect |
| `analyze_security_headers` | light | HSTS, CSP, clickjacking, cookies, CORS reflection, with fixes |
| `http_request` | light / active | One request. GET/HEAD/OPTIONS are light. Other methods, or a `Host` header naming an out-of-scope site, need approval |
| `run_bugbro` | per step | Runs Bugbro pipeline steps in the background with the same scope. `enrich` runs without the crawler (light); `crawl` adds katana (active). The screenshot step isn't offered: a headless browser loads third-party resources by itself |
| `job_status`, `read_job_file`, `stop_job` | — | Follow and read background jobs. `job_status` can wait up to 120 s, so the agent needs no shell to sleep. Jobs stop when the MCP session ends |
| `audit_log` | — | Recent log entries and whether the hash chain verifies |

*Passive* means no traffic to the target. *Light* means browser-like requests (allowed by default).
*Active* means scanners, brute forcing or state-changing requests (need approval by default). Set
`light` and `active` to `allow`, `ask` or `deny` in the scope file.

### Approvals

In clients that support MCP elicitation (Claude Code does), an approval dialog appears in the client.
Elsewhere, the tool returns a command for **you** to run:

```bash
python3 bugbro_agent.py approvals --scope scope.txt          # what's waiting
python3 bugbro_agent.py approve 3f9a1c2b7e --scope scope.txt  # shows the details, then type: approve
```

In headless runs (`claude -p`) no dialog can be shown, so active actions come back as `denied`. Set
`active = allow` in the scope file only if you really want unattended active work.

`approve` reads only from a real terminal (`/dev/tty`), never from piped input. That stops a model
whose shell has no terminal, but **a model with a full shell can fake one** (for example with
Python's `pty` module). That's why, when your client supports approval dialogs, this terminal route
is switched off for the session and only the dialog counts.

### Audit and the scope-compliance report

```bash
python3 bugbro_agent.py audit --scope scope.txt --verify                    # OK: 412 entries verified, head 9c1e…
python3 bugbro_agent.py audit --scope scope.txt --report scope-report.md    # hosts contacted, blocks, approvals
```

See a [sample report](docs/sample-scope-report.md).

### The scope file

```text
+ example.com
+ *.example.com          # subdomains only; list the apex separately
- admin.example.com      # out of scope: always wins, also blocks *.admin.example.com
+ 203.0.113.0/24         # IP ranges work too

light        = allow     # allow | ask | deny
active       = ask       # allow | ask | deny
rate         = 3         # requests/second: per host for the agent, global cap for pipeline tools
budget       = 3000      # requests per agent session
private_ips  = deny      # names resolving to private/internal IPs
resolved_ips = public    # 'listed' = names must also resolve inside a + IP range
```

Rules are per host: `+ https://app.example.com/api/` is rejected instead of silently allowing the
whole host. The same file works without AI too: `python3 bugbro.py example.com --scope-file scope.txt`.
See [`examples/scope.example.txt`](examples/scope.example.txt).

### What it can't protect you from (read this)

- **An agent with a free shell, or write access to Bugbro's folder, can bypass any local tool.**
  It could just run `nmap`, fake a terminal to approve, or edit files. Bugbro Agent detects some of
  this (it refuses jobs if `bugbro.py`, `scope_guard.py` or the scope file change mid-session, and it
  ignores approval files it didn't issue), but it can't stop a process running as your user. For
  target work, give the agent Bugbro Agent *instead of* a shell. In Claude Code, add permission rules
  that deny `Bash` and `Edit` for this folder, use a client with approval dialogs, or run the agent in a
  sandbox whose only network path is this server.
- **External tools in pipeline jobs** (httpx, katana, nuclei and others) get scope-filtered target
  lists, crawlers are pinned to their own host, and nuclei redirects are off. They still do their
  own DNS lookups, and their individual requests are not logged or budgeted one by one. Bugbro
  Agent's own tools and `bugbro.py`'s own HTTP requests are.
- **The audit log is tamper-evident, not tamper-proof.** Keep the head hash with your report.
- **It enforces the scope you write.** Read the program's rules, including "no automated scanning"
  clauses, and set `active = deny` when they apply.

Planned: importing HackerOne and Bugcrowd scopes directly, and routing pipeline tools through an
enforcing proxy.

---

## ⚠️ Please read first — legal & safe use

**Only scan websites that you own, or that you have clear written permission to test**
(for example a bug-bounty program that lists the domain as *in scope*).

Scanning someone else's website without permission is **illegal** in most countries. This tool
is for **authorised security testing, bug bounty, CTFs, and learning** only. You are responsible
for how you use it.

---

## 📸 Screenshots

**Web UI — run scans from your browser (runs on `localhost` only):**

![Bugbro web UI](screenshots/web-ui.png)

**Live output and a clean summary after a scan:**

![Bugbro scan results](screenshots/scan-results.png)

---

## What Bugbro does (in plain words)

| Step | What happens |
|------|--------------|
| Subdomains | Finds subdomains from public sources (subfinder, findomain, assetfinder, crt.sh) |
| Alive check | Sees which subdomains actually respond (httpx / httprobe) |
| Ports & services | Optional port scan (naabu / rustscan / nmap) |
| URLs & parameters | Collects old and live URLs (waybackurls, gau, katana, arjun, …) |
| Enrichment | Reads robots.txt, sitemaps, JS files, OpenAPI/Swagger, looks for leaked secrets |
| Active checks | Safe tests for CORS, open redirect, SSRF, NoSQLi, path traversal, cache issues |
| Deep scanners | (deep mode) dalfox, sqlmap, nuclei, subdomain takeover |
| Report | A clean `report.json` + `summary.json` with everything it found |

Two important safety features are built in:

- **Scope guard** — every host and URL goes through a scope check before a step uses it, and
  anything out of scope is written to `out_of_scope_skipped.txt` instead. By default the scope is
  your domain and its subdomains. Give it a program's exact scope with `--scope-file scope.txt`
  (exclusions, wildcards, IP ranges). That mode also blocks names that resolve to private IPs, and
  keeps crawlers (katana, hakrawler, getJS) and nuclei redirects on their own host.
- **Hard time limits** — no single tool can hang the whole scan. Slow steps are stopped and the
  run moves on, keeping whatever was already found.

---

## 1) Install Bugbro

```bash
git clone https://github.com/manishjan1811/Bugbro.git bugbro
cd bugbro
```

Bugbro itself only needs **Python 3.9 or newer** (nothing to `pip install`).

## 2) Install the recon tools (one time)

Bugbro drives many well-known recon tools. The easiest way to install all of them is our companion
project **Vaptools**:

👉 https://github.com/manishjan1811/Vaptools

```bash
git clone https://github.com/manishjan1811/Vaptools.git vaptools
cd vaptools
python3 vaptools.py            # installs the full toolset (Linux/macOS)
```

> Don't have the tools? Bugbro still runs — it simply skips whatever is missing and tells you so.
> You can install tools now and re-run later.

---

## Use it — Command line

```bash
# quick, light scan
python3 bugbro.py example.com --mode quick

# full, thorough scan
python3 bugbro.py example.com --mode deep

# scan a list of domains (one per line)
python3 bugbro.py targets.txt

# faster enrichment (skip the heavy crawler)
python3 bugbro.py example.com --no-katana
```

Handy options:

| Option | Meaning |
|--------|---------|
| `--mode quick\|deep` | How thorough to be (default: `deep`) |
| `--workdir PATH` | Where to save output (default: a folder named after the domain) |
| `--resume` | Continue a previous scan where it stopped |
| `--no-katana` | Skip the heavy active crawler (faster, lighter) |
| `--limit N` | Cap how many URLs each step processes |
| `--deny host1,host2` | Exclude hosts even if they match the domain (e.g. out-of-scope assets) |
| `--scope-file scope.txt` | Use a program's exact scope (+/- rules, wildcards, IP ranges) instead of "domain + all subdomains" |
| `--only 02_subdomains,03_liveness` | Run only certain steps |
| `--json` | Print the final report as JSON only |

See everything with `python3 bugbro.py --help`.

---

## Use it — Web UI (run from your browser)

If you'd rather click than type, Bugbro ships with a tiny local web page.

```bash
python3 serve.py
```

Then open **http://127.0.0.1:8777** in your browser.

1. Type the **target domain** (one you're allowed to test).
2. Pick **Quick** or **Deep**.
3. (Optional) tick **Skip katana** for a faster run.
4. Click **▶ Run scan** and watch the live output.
5. When it finishes you'll see a **summary table**, and all files are saved under the `runs/` folder.

The web UI runs **only on your own computer** (`127.0.0.1`) — nobody else on the network can open it.
Press `Ctrl+C` in the terminal to stop the server.

> Change the port if 8777 is busy: `BUGBRO_UI_PORT=9000 python3 serve.py`

### Folder layout

```
bugbro/
├── bugbro.py          # the scanner
├── bugbro_agent.py    # Bugbro Agent: the MCP server for AI clients
├── scope_guard.py     # the scope engine shared by both
├── serve.py           # the local web-UI server
├── ui/index.html      # the web page
├── skills/            # Claude Code skill: the scope-safe recon playbook
├── examples/          # example scope file
├── docs/              # sample scope-compliance report
├── tests/             # python3 -m unittest discover -s tests
└── runs/              # scan output created by the web UI (auto-made)
```

Run the tests (standard library only, Python 3.9+):

```bash
python3 -m unittest discover -s tests -v
```

---

## What you get after a scan

Inside the work folder you'll find, for example:

```
report.json                     # machine-readable result of every step
summary.json                    # quick counts (subdomains, params, findings…)
subdomains/cleaned_subdomains.txt
subdomains/subdomains_alive.txt
parameter_files/all_parameters.txt
fuzz.txt                        # URLs ready for fuzzing
cors_findings.txt, open_redirects.txt, nuclei_findings.txt, …
out_of_scope_skipped.txt        # everything the scope guard blocked
```

---

## Troubleshooting

- **"tool missing" warnings** — install the toolset with [Vaptools](https://github.com/manishjan1811/Vaptools), then re-run.
- **A step says TIMEOUT** — that step hit its time budget; its partial results are kept. Use `--resume` to continue, or raise `--step-timeout`.
- **Enrichment is slow** — add `--no-katana`, or give the crawler its own budget with `--katana-timeout 120`.
- **Nothing found** — make sure the domain is spelled correctly and is reachable.

---

## A note on honesty

Bugbro reports what it actually saw. A "shape match" for a secret or a flagged parameter is a
**lead to check by hand**, not a confirmed vulnerability. Always verify findings yourself before
reporting them.

---

*Made for the bug-bounty and security-learning community. Use it responsibly. ❤️*

---

## License

Released under the [MIT License](LICENSE) © Manish Jangra · [manishjangra.life](https://manishjangra.life)
