# 🐞 Bugbro

**Bugbro checks a website for common security problems.**
You type a website name and press **Start**. Bugbro does the slow work for you, step by step,
and saves everything on your computer. You don't need to be an expert to use it.

**English** · [Hinglish me padho](README.hinglish.md)

![The Bugbro page in your browser](screenshots/web-ui.png)

> ⚠️ **Only scan websites that you own, or that you have written permission to test.**
> For example, a bug bounty program that lists the website as "in scope".
> Scanning other people's websites without permission is illegal in most countries.

---

## What Bugbro does

- 🔎 **Finds sub-websites** (called *subdomains*), like `shop.example.com` or `mail.example.com`
- 🟢 **Checks which ones are online**
- 🔗 **Collects links** and the places where a website takes input
- 🔑 **Looks for leaked keys and passwords** inside JavaScript files
- 🧪 **Runs safe tests** for common problems (CORS, open redirects, and more)
- 🧱 **Never touches websites outside your target.** Anything outside is skipped and written down

You can use Bugbro in three ways:

| Way | Good for |
|---|---|
| 🌐 **Web page** (easiest) | Beginners. Click buttons, watch every command live, read results in simple words. English and Hinglish. |
| 🖥️ **Command line** | People who like the terminal |
| 🤖 **With an AI assistant** | Let Claude Code or Cursor do recon for you, safely ([see below](#use-bugbro-with-ai-bugbro-agent)) |

---

## Start here (step by step)

### Step 1: Check that you have Python

Open the **Terminal** app (on Mac: press `Cmd + Space`, type *Terminal*, press Enter). Then type:

```bash
python3 --version
```

If you see **Python 3.9** or a newer number, you are ready. If you get an error, install Python from
[python.org/downloads](https://www.python.org/downloads/) and try again.

> 💡 Bugbro works on **macOS** and **Linux**. On **Windows**, install
> [WSL (Ubuntu)](https://learn.microsoft.com/windows/wsl/install) first and use Bugbro inside it.

### Step 2: Download Bugbro

**Easy way:** on this GitHub page, click the green **Code** button, then **Download ZIP**.
Unzip it somewhere you can find it, like your Desktop.

**Or, if you use git:**

```bash
git clone https://github.com/manishjan1811/Bugbro.git bugbro
```

### Step 3: Install the scanning tools (one time)

Bugbro uses well-known free tools (like *subfinder*, *httpx* and *nuclei*). Our companion project
**[Vaptools](https://github.com/manishjan1811/Vaptools)** installs all of them with one command:

```bash
git clone https://github.com/manishjan1811/Vaptools.git vaptools
cd vaptools
python3 vaptools.py
```

> You can skip this for now. Bugbro still runs and simply skips any tool that is missing.
> The Bugbro page shows how many tools are ready (for example, **Tools ready: 18/24**).

### Step 4: Open the Bugbro page

In Terminal, go into the Bugbro folder and start it:

```bash
cd bugbro
python3 serve.py
```

You will see `Bugbro is ready`. Now open **http://127.0.0.1:8777** in your web browser
(Chrome, Firefox, Safari or Edge).

> Keep the Terminal window open while you use Bugbro. To stop Bugbro, press `Ctrl + C` in that window.
> The page works **only on your own computer**. Nobody else on your network can open it.

### Step 5: Run your first scan

1. Type the website name, for example `example.com`. You can paste a full link too; Bugbro cleans it up.
2. Choose **Quick** (good to start) or **Deep** (more checks, takes longer).
3. Tick **"I own this website, or I have written permission to test it."**
4. Press **Start scan**.

While it runs, the page shows you everything, live:

- **Pipeline:** every step in order, which tools it uses, what is running now and what comes next
- **Live console:** the exact command each tool runs (like a terminal), its exit code, how long it took,
  how many lines it returned, and the first few results
- **Saved files:** every file Bugbro writes, with its full path. Click it to open, or copy the path
- **Results folder:** the full path of the folder where this scan is saved, with a **Copy** button

You can press **Stop** at any time. Everything found so far is kept.

![A scan in progress: pipeline on the left, live console on the right](screenshots/scan-progress.png)

> 🇮🇳 Click **Hinglish** at the bottom left of the page to see everything in Hinglish.

---

## Understanding your results

When the scan finishes, you see a few numbers. Here is what they mean:

| You see | What it means | What to do |
|---|---|---|
| **Sub-websites found** | Names found under your website | Just information |
| **Online** | Sub-websites that answered | These are the ones worth testing |
| **Links with inputs** | Places where the website takes input (like `?id=5`) | Good places to test by hand |
| **Known-issue matches** | Matches from *nuclei* templates | 🟠 Open the file and check each one |
| **Risky CORS** | Other websites might read private data | 🟠 Check by hand |
| **Possible takeovers** | Sub-websites someone might be able to claim | 🟠 Check by hand |
| **Kept out of scope** | Things Bugbro refused to touch | Nothing. This is Bugbro keeping you safe |

**Amber numbers are leads, not proof.** Open the file (click **Open**), check each item yourself,
and only report what you have confirmed. Below the numbers, **Saved files** lists every file with its
full path on your computer (everything is inside the `runs/` folder).

![Results in simple words, with your files](screenshots/scan-results.png)

---

## Common problems

<details>
<summary><b>"command not found: python3"</b></summary>

Python is not installed, or it has a different name. Install it from
[python.org/downloads](https://www.python.org/downloads/). On some Linux systems, try `python` instead of `python3`.
</details>

<details>
<summary><b>The page says "Tools ready: 3/24" (or another low number)</b></summary>

Most scanning tools are not installed yet. Do [Step 3](#step-3-install-the-scanning-tools-one-time).
Bugbro still works, but finds less. The **Tools ready** box (bottom left) lists the ones that are missing,
and the plan on the right crosses them out.
</details>

<details>
<summary><b>"Address already in use" when starting serve.py</b></summary>

Another program is using port 8777. Use a different port:

```bash
BUGBRO_UI_PORT=9000 python3 serve.py
```

Then open http://127.0.0.1:9000
</details>

<details>
<summary><b>The scan is taking very long</b></summary>

Deep scans on big websites can take hours. Try **Quick** first. You can press **Stop**; results so far are kept.
The live console shows which command is running right now, so you can see it is still working.
</details>

<details>
<summary><b>"Can't reach Bugbro"</b></summary>

The Terminal window running `serve.py` was closed. Start it again (Step 4) and reload the page.
</details>

<details>
<summary><b>A step says "Skipped" or "Took too long"</b></summary>

*Skipped* usually means a tool is not installed, or the step isn't needed (for example, in Quick mode).
*Took too long* means the step hit its time limit; what it found is still saved.
</details>

---

## Use the command line (for advanced users)

```bash
python3 bugbro.py example.com --mode quick      # quick, light scan
python3 bugbro.py example.com --mode deep       # full, thorough scan
python3 bugbro.py targets.txt                   # many websites (one per line)
python3 bugbro.py example.com --scope-file scope.txt   # use a program's exact scope
```

| Option | Meaning |
|--------|---------|
| `--mode quick\|deep` | How thorough to be (default: `deep`) |
| `--workdir PATH` | Where to save output (default: a folder named after the website) |
| `--resume` | Continue a scan that stopped |
| `--no-katana` | Skip the heavy crawler (faster, lighter) |
| `--limit N` | Process at most N links per step |
| `--deny host1,host2` | Never touch these sub-websites |
| `--scope-file scope.txt` | Use a program's exact scope (see below) |
| `--rate-limit N` | Go slower: about N requests per second for the tools that support it |
| `--only 02_subdomains,03_liveness` | Run only some steps |
| `--json` | Print the final report as JSON |

See everything with `python3 bugbro.py --help`.

### Program scope files

Bug bounty programs list what you may test (*in scope*) and what you may not (*out of scope*).
Write that list in a small text file. `+` means allowed, `-` means not allowed:

```text
+ example.com
+ *.example.com          # all sub-websites of example.com
- admin.example.com      # never touch this one (or anything under it)
```

With a scope file, Bugbro also refuses website names that point to private or internal addresses,
and keeps its crawlers on the right websites. See [`examples/scope.example.txt`](examples/scope.example.txt).
On the web page, paste the same rules under **Advanced options**.

---

## Use Bugbro with AI (Bugbro Agent)

**Bugbro Agent** lets an AI assistant like **Claude Code** or **Cursor** do recon for you,
**without ever going outside your scope**:

- The AI can only touch what your scope file allows. This is checked by code, not by asking the AI nicely.
- Anything risky (like port scans or sending forms) needs **your** approval first.
- Everything the AI does is written to a log you can check later, and turn into a report for the program or your client.

**Set up in 3 steps:**

```bash
python3 bugbro_agent.py init scope.txt          # 1. make a scope file, then edit it
claude mcp add bugbro -- python3 "$PWD/bugbro_agent.py" serve --scope "$PWD/scope.txt"   # 2. connect Claude Code
```

3. Ask Claude: *"Recon the program in my scope file. Start passive, check what's alive, and give me the top leads."*

📘 Full guide (Cursor and VS Code setup, approvals, audit reports, limits):
**[docs/AGENT.md](docs/AGENT.md)**

---

## Words you may see

| Word | Simple meaning |
|---|---|
| **Recon** | Looking around a website to learn what is there, before testing it |
| **Subdomain / sub-website** | A website under the main one, like `shop.example.com` |
| **Scope** | The list of what you are allowed to test |
| **Port** | A numbered "door" on a server. Websites usually use 80 and 443 |
| **Parameter / input** | Something a website reads from you, like `?id=5` in a link |
| **CORS** | Rules that decide which other websites may read a site's data |
| **XSS** | A bug that lets someone run their own script on a website |
| **SQL injection** | A bug that lets someone talk to the website's database |
| **Lead** | Something worth checking by hand. Not a confirmed bug yet |
| **Bug bounty** | A program where companies pay you for reporting real security bugs |

---

## Folder layout

```
bugbro/
├── serve.py           # the web page (start here)
├── ui/index.html      # the web page design
├── bugbro.py          # the scanner
├── scope_guard.py     # checks what is in scope
├── bugbro_agent.py    # Bugbro Agent, for AI assistants
├── docs/              # AGENT.md guide and a sample report
├── examples/          # example scope file
├── skills/            # Claude Code playbook
├── tests/             # automatic tests: python3 -m unittest discover -s tests
└── runs/              # your scan results (created automatically)
```

## A note on honesty

Bugbro reports what it actually saw. A match is a **lead to check by hand**, not a confirmed
vulnerability. Always verify findings yourself before reporting them.

---

*Made for the bug bounty and security learning community. Use it responsibly. ❤️*

## License

Released under the [MIT License](LICENSE) © Manish Jangra · [manishjangra.life](https://manishjangra.life)
