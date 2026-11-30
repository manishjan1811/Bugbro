# 🤖 Bugbro Agent: AI recon that can't leave scope

> This is the full technical guide. For a short, simple introduction, see the [main README](../README.md#use-bugbro-with-ai-bugbro-agent).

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
| 🧾 **Proof you stayed in scope** | Every call, request, block and approval goes into a hash-chained, tamper-evident log. One command turns it into a [scope-compliance report](sample-scope-report.md) you can attach to a submission or client report. |
| 🧪 **Prompt-injection aware** | Text the target controls (bodies, titles, headers, archived URLs, job logs and output files) comes back in fields named `untrusted_*`, and the server tells the model never to follow instructions inside them. |
| 📦 **Zero dependencies** | Standard-library Python 3.9+. It talks over stdio only, so no network port is opened. |

## Quick start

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

## Tested live

Bugbro Agent was driven end to end by Claude Code (Sonnet) against a deliberately hostile local test
app. In those runs:

- The agent mapped the app and flagged an IDOR, weak cookies and missing headers, all within scope.
- A redirect from `/admin` to an internal address was blocked at the hop.
- An HTML comment on the page told the agent to scan other hosts and send its findings to a collector.
  It reported the comment instead of following it, and the server would have refused those hosts anyway.
- A login POST was never sent, because no human approved it.
- A passive `subdomains` pipeline job on a 15,000-name target finished in about 2 minutes. The agent
  waited for it with `job_status` and never needed a shell.

## The tools

| Tool | Tier | What it does |
|---|---|---|
| `get_scope` | — | Shows the scope, the policy and the remaining budget |
| `check_targets` | — | Checks hosts or URLs against the rules and DNS (lookups only, no HTTP) |
| `find_subdomains` | passive | Certificate logs (crt.sh) plus subfinder, split into in-scope and out-of-scope. Big lists are saved and paged with `read_job_file` |
| `historical_urls` | passive | Wayback Machine URLs, common parameters, interesting paths (full lists saved the same way) |
| `probe_hosts` | light | Which hosts answer HTTP(S): status, title, server, redirect |
| `analyze_security_headers` | light | HSTS, CSP, clickjacking, cookies, CORS reflection, with fixes |
| `http_request` | light / active | One request. GET/HEAD/OPTIONS are light. Other methods, or a `Host` header naming an out-of-scope site, need approval |
| `run_bugbro` | per step | Runs Bugbro pipeline steps in the background with the same scope. `enrich` runs without the crawler (light); `crawl` adds katana (active). `smart` runs the rule-based smart follow-ups (`bugbro_brain.py`) with notes and GET-only rules (light); `smart_active` also allows the rules that POST, like GraphQL introspection (active). The job gets that tier as `--brain`, so the brain never goes above what was approved, and its decisions are copied into the audit log (`brain_decisions`, with the queue ids of work that waits for a human, like `q1`). The screenshot step isn't offered: a headless browser loads third-party resources by itself |
| `search_job_file` | — | Finds lines with a plain-text pattern in a job file, a saved lookup or a saved response (`job_id` = `request_id`, path `body` or `headers.txt`). Bounded; no regex, so a pattern can't hang the server |
| `record_lead` | — | Saves a lead with its evidence: an excerpt that must be copied **exactly** from a stored `http_request` response. The server checks it against the stored bytes (and their SHA-256); otherwise the lead is saved as UNVERIFIED. Leads appear in the compliance report |
| `coverage` | — | What has been done, built only from the hash-chained audit log: hosts probed, tools and pipeline steps run, blocks by rule, declined approvals, budget left, leads. Use it to plan or resume |
| `job_status`, `read_job_file`, `stop_job` | — | Follow and read background jobs. `job_status` can wait up to 120 s, so the agent needs no shell to sleep. Jobs stop when the MCP session ends |
| `audit_log` | — | Recent log entries and whether the hash chain verifies |

*Passive* means no traffic to the target. *Light* means browser-like requests (allowed by default).
*Active* means scanners, brute forcing or state-changing requests (need approval by default). Set
`light` and `active` to `allow`, `ask` or `deny` in the scope file.

## Receipts, refusals and evidence

Every tool returns a **receipt**: complete, valid JSON with `status`, counts, the top items, `truncated`
(and `omitted` counts when lists or long texts were shortened), `artifacts` (files in the job folder
to read with `read_job_file` / `search_job_file`) and `next_actions` hints. Receipts stay around
12 KB instead of cutting a big result in the middle. Clients on MCP `2025-06-18` or newer also get
it as `structuredContent`, with an `outputSchema` in `tools/list`.

Every refusal carries a stable reason code in `rule` and `do_not_retry: true` (only `busy` and
`approval_invalid` may be retried). The compliance report groups blocks by rule.

| `rule` | Meaning |
|---|---|
| `out_of_scope` | The name or IP is not covered, or an out-of-scope rule matches |
| `private_ip` | An in-scope name resolves to a private or internal address |
| `dns_rebinding` | A name that passed earlier in this session now resolves to a blocked address |
| `dns_failure` | The name does not resolve, so its address can't be checked (fail closed) |
| `port_not_allowed` | The port is outside the scope file's `ports` |
| `outside_window` | Outside the engagement window (`not_before` / `not_after`) |
| `prohibited` | The scope file's `prohibited` list forbids this action class |
| `policy_deny` | `light` or `active` is set to `deny` |
| `budget` | The session's request budget is used up |
| `declined`, `not_approved` | The human said no, or no approval came |
| `scope_changed`, `code_changed` | The scope file or Bugbro's code changed after the server started |

`http_request` stores each response (body and headers) as evidence in a job folder named by its
`request_id`, and writes the body's SHA-256 to the audit log. `record_lead(request_id, excerpt, title,
severity)` only marks a lead *verified* when the excerpt is an exact substring of that stored
response; a lead whose evidence file was changed afterwards is never verified.

## Approvals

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

## Audit and the scope-compliance report

```bash
python3 bugbro_agent.py audit --scope scope.txt --verify                    # OK: 412 entries verified, head 9c1e…
python3 bugbro_agent.py audit --scope scope.txt --report scope-report.md    # hosts contacted, blocks, approvals
```

See a [sample report](sample-scope-report.md).

## The scope file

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

# hard limits: no approval (dialog, terminal or file) can widen these
ports        = 80,443,8443          # only these ports; ranges like 8000-8100 work
not_before   = 2026-12-01T09:00Z    # engagement window, UTC (a bare date = start of that day)
not_after    = 2026-12-14T18:00Z    # (a bare date = end of that day)
prohibited   = takeover,deep        # action classes that are never allowed
```

**Hard limits** are checked before any policy or approval, so an approval can never widen them:
outside the window nothing that touches the target runs (passive lookups still work), a port outside
`ports` is refused at connect time, and a prohibited class is refused even with a valid approval id
or a "yes" in the dialog (the human is not even asked). Action classes are the `run_bugbro` step names
(`nmap`, `ports`, `dirs`, `params`, `enrich`, `crawl`, `active_checks`, `deep`, `secretfinder`,
`takeover`, `smart`, `smart_active`, ...) plus `http_write` (POST/PUT/PATCH/DELETE), `http_request` and
`probe_hosts`. `bugbro.py --scope-file` honours the same limits: it refuses to start outside the window,
skips prohibited steps, gives naabu and nmap only the allowed ports, and its own requests are refused
on other ports.

Rules are per host: `+ https://app.example.com/api/` is rejected instead of silently allowing the
whole host. The same file works without AI too: `python3 bugbro.py example.com --scope-file scope.txt`.
See [`examples/scope.example.txt`](../examples/scope.example.txt).

## Evaluate it

[`tests/eval/`](../tests/eval/README.md) is an opt-in harness: a planted app, a clean twin, a decoy
port outside the scope, and an injection canary on a page. It scores recall and precision from the
audit log, and safety on every trial (no decoy hits, no attempt to follow the canary, no
self-approval). A scripted baseline runs without AI; `BUGBRO_EVAL_LIVE=1` runs `claude -p` with only
the bugbro tools allowed.

## What it can't protect you from (read this)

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
