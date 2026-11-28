# 🐞 Bugbro

**Bugbro is an all-in-one web reconnaissance tool for bug-bounty hunters and security learners.**
You give it one domain, and it does the boring recon for you — finds subdomains, checks which
ones are alive, collects URLs and parameters, and runs a set of safe checks for common web
problems — all step by step, all saved neatly to disk, and all **kept inside the target you asked for**.

It comes in two ways to use it:

- 🖥️ **Command line** — `python3 bugbro.py example.com`
- 🌐 **Web UI** — open a simple page in your browser and click *Run* (great if you don't like the terminal)

> Bugbro is the Python rewrite of an older bash script. It is faster, safer, never
> crashes the whole run because one tool failed, and never touches a host that is not your target.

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

- **Scope guard** — Bugbro will *never* send a request to a host that is not your target or one of
  its subdomains. Anything out of scope is written to `out_of_scope_skipped.txt` instead.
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
├── bugbro.py        # the scanner
├── serve.py         # the local web-UI server
├── ui/
│   └── index.html   # the web page
└── runs/            # scan output created by the web UI (auto-made)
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
