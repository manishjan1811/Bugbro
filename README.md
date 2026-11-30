<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <img alt="Bugbro: find common security problems in websites you are allowed to test" src="assets/banner-light.svg" width="100%">
</picture>

<p align="center">
  <a href="https://github.com/manishjan1811/Bugbro/actions/workflows/tests.yml"><img alt="Tests status" src="https://github.com/manishjan1811/Bugbro/actions/workflows/tests.yml/badge.svg"></a>
  <img alt="Python 3.9 or newer" src="https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white">
  <img alt="Nothing extra to install with pip" src="https://img.shields.io/badge/pip%20install-not%20needed-2f9e66">
  <img alt="Works on macOS and Linux" src="https://img.shields.io/badge/macOS%20%7C%20Linux-works-555555?logo=apple&logoColor=white">
  <img alt="MIT License" src="https://img.shields.io/badge/License-MIT-1f6feb">
</p>

<p align="center">
  <b>English</b> &nbsp;·&nbsp; <a href="README.hinglish.md">Hinglish me padho</a>
</p>

<p align="center">
  <a href="#-what-is-bugbro">What is it</a> &nbsp;·&nbsp;
  <a href="#-start-in-5-steps">Start</a> &nbsp;·&nbsp;
  <a href="#-run-your-first-scan">First scan</a> &nbsp;·&nbsp;
  <a href="#-understand-your-results">Results</a> &nbsp;·&nbsp;
  <a href="#-smart-follow-ups">Smart checks</a> &nbsp;·&nbsp;
  <a href="#-problems-and-fixes">Problems</a> &nbsp;·&nbsp;
  <a href="#-for-experts">For experts</a>
</p>

> [!CAUTION]
> **Only scan websites that you own, or websites you have written permission to test.**
> For example, a bug bounty program that says the website is "in scope".
> Scanning other people's websites without permission is against the law in most countries.

<br>

## 👋 What is Bugbro?

Bugbro is a **free tool** that checks a website for **common security problems**.

1. You type a website name.
2. Bugbro runs 14 checks, one by one. Then a **smart step** picks extra checks based on what it found.
3. Everything it finds is saved on **your** computer.

You don't need to know coding. You only copy a few lines into the Terminal, and then you use a simple web page.

```mermaid
flowchart LR
    A["⌨️<br/>You type<br/>a website<br/><b>example.com</b>"] --> B["⚙️<br/>Bugbro runs<br/>14 checks<br/>one by one"]
    B --> C["📁<br/>Results are<br/>saved on your<br/>computer"]
    classDef step fill:#e9f8ef,stroke:#2f9e66,stroke-width:1.5px,color:#0b1f14
    class A,B,C step
```

### What Bugbro looks for

| | Check | In simple words |
|:-:|---|---|
| 🔎 | **Sub-websites** | Other websites under your website, like `shop.example.com` |
| 🟢 | **Online check** | Which of them are working right now |
| 🚪 | **Open ports** | Open "doors" on the server |
| 🔗 | **Links and inputs** | Places where the website reads your input, like `?id=5` |
| 🔑 | **Leaked keys** | Passwords or keys left by mistake inside JavaScript files |
| 🧪 | **Safe tests** | Common mistakes, like bad CORS settings and open redirects |
| 🧠 | **Smart follow-ups** | Bugbro looks at what it found and picks the next checks by itself. No AI needed ([how it works](#-smart-follow-ups)) |
| 🛡️ | **Scope guard** | Bugbro **never** touches websites outside your target |

### You can see everything

Bugbro does not hide its work. While it runs, the page shows **every command** it runs, the result of each command, what runs next, and the **full path of every file** it saves.

<br>

---

<br>

## ✅ Before you start

| | You need | How to check |
|:-:|---|---|
| 💻 | A **Mac** or **Linux** computer | On Windows, first install [WSL (Ubuntu)](https://learn.microsoft.com/windows/wsl/install) and use Bugbro inside it |
| 🐍 | **Python 3.9** or newer | Step 2 below shows you how |
| 📝 | **Permission** to test the website | It is your own website, or a bug bounty program allows it |
| ⏱️ | About **10 minutes** | Only for the first setup |

<br>

---

<br>

## 🚀 Start in 5 steps

### Step 1 · Open the Terminal

The Terminal is an app where you type commands.

- **Mac:** press <kbd>Cmd</kbd> + <kbd>Space</kbd>, type **Terminal**, then press <kbd>Enter</kbd>
- **Linux:** press <kbd>Ctrl</kbd> + <kbd>Alt</kbd> + <kbd>T</kbd>

> [!TIP]
> **How to run a command:** copy it, paste it into the Terminal, then press <kbd>Enter</kbd>.
> On GitHub, every grey command box has a copy button on its right side.

### Step 2 · Check that you have Python

```bash
python3 --version
```

| You see | What it means |
|---|---|
| ✅ `Python 3.9` or a bigger number, like `Python 3.12.4` | You are ready. Go to Step 3 |
| ❌ `command not found` or an older number | Install Python from [python.org/downloads](https://www.python.org/downloads/). Then close the Terminal, open it again, and repeat this step |

### Step 3 · Download Bugbro

Choose **one** way.

**Way A · Download a ZIP (easiest, no git needed)**

1. At the top of this page, click the green **`<> Code`** button.
2. Click **Download ZIP**.
3. Open the ZIP file. You now have a folder called **`Bugbro-main`**. Move it to your Desktop.

**Way B · With git**

```bash
git clone https://github.com/manishjan1811/Bugbro.git
```

### Step 4 · Go into the Bugbro folder

- **If you used Way A (ZIP):** type `cd` and one space. Then drag the **`Bugbro-main`** folder from your Desktop into the Terminal window. Press <kbd>Enter</kbd>.
- **If you used Way B (git):**

  ```bash
  cd Bugbro
  ```

> [!TIP]
> When you drag a folder into the Terminal, the Terminal types the full path of that folder for you.

### Step 5 · Start Bugbro

```bash
python3 serve.py
```

✅ You should see **`Bugbro is ready.`**

Now open this address in your web browser (Chrome, Firefox, Safari or Edge):

<p align="center"><b><a href="http://127.0.0.1:8777">http://127.0.0.1:8777</a></b></p>

> [!IMPORTANT]
> **Keep this Terminal window open** while you use Bugbro. If you close it, the page stops working.
> To stop Bugbro, click the Terminal window and press <kbd>Ctrl</kbd> + <kbd>C</kbd>.
> The page works **only on your own computer**. Nobody else on your network can open it.

### Extra step · Install the scanning tools (one time)

Bugbro uses well-known free tools, like *subfinder*, *httpx* and *nuclei*. Our other project, **[Vaptools](https://github.com/manishjan1811/Vaptools)**, installs all of them for you. Open a **new** Terminal window and run:

```bash
git clone https://github.com/manishjan1811/Vaptools.git
cd Vaptools
python3 vaptools.py
```

When it finishes, close all Terminal windows. Then open a new one and start Bugbro again (Steps 4 and 5).

To check your setup at any time, run:

```bash
python3 bugbro.py --doctor
```

It lists every tool with its version, checks that `httpx` is the right one (ProjectDiscovery's, not the Python one with the same name), and says which folder wordlist will be used and how old your nuclei templates are.

> [!NOTE]
> You can skip this step. Bugbro still works, and simply skips any tool that is missing.
> The page shows how many tools are ready, for example **Tools ready 18/24**, and names the missing ones.

<br>

---

<br>

## 🎯 Run your first scan

![The Bugbro page: type a website, choose Quick or Deep, tick the box, start](screenshots/web-ui.png)

1. **Website:** type the website name, for example `example.com`. You can also paste a full link. Bugbro cleans it up.
2. **Scan depth:** choose **Quick** for your first scan.
3. **Permission:** tick *"I own this website, or I have written permission to test it"*.
4. Click **Start scan**.

On the right side, **What will run** shows every step and its tools. A crossed-out tool is not installed, so Bugbro will skip it. Below the form, **Where results are saved** shows the folder for your results.

### Quick or Deep?

| | ⚡ Quick | 🔬 Deep |
|---|---|---|
| **Time** | About 5 to 20 minutes | 1 hour or more |
| **Steps** | 12 of the 15 steps | All 15 steps |
| **Smart step** | Light checks only (GET requests) | Light and active checks |
| **Extra scanners** | No | Yes: nuclei, dalfox, sqlmap, SecretFinder |
| **Good for** | Your first scan, small websites | A full test, when you have time |

### While the scan runs

![A scan in progress: pipeline on the left, live console on the right](screenshots/scan-progress.png)

| Part of the page | What it shows you |
|---|---|
| 📁 **Results folder** | The full path of the folder where this scan is saved. Click **Copy** to copy it |
| ⌨️ **Command Bugbro is running** | The exact command line that started this scan |
| 🟩 **Green bar** | How many of the 15 steps are done. Below it: what runs **now** and what runs **next** |
| 📋 **Pipeline** (left) | Every step in order, with its tools. ✔️ done, 🔄 running, **Next**, or skipped. A running step shows how far it is, like *3 of 10 nuclei chunks done · about 2m left* |
| 🖥️ **Live console** (right) | Like a terminal: each tool's exact command, its exit code, the time it took, the first results, and every file it saved (with the full path) |
| ⏹️ **Stop** (top right) | Stops the scan. Everything found so far is kept |

> [!TIP]
> - Use the buttons above the console to show only **Commands**, only **Files**, or only **Requests**.
> - Click **Hinglish** at the bottom left to see the whole page in Hinglish.
> - An **exit code** of `0` means the command worked.

<br>

---

<br>

## 📊 Understand your results

When the scan ends, you see some numbers and a list of saved files.

![Results: numbers at the top, saved files with full paths below](screenshots/scan-results.png)

### What the colours mean

| Colour | Meaning | What to do |
|:-:|---|---|
| ⚪ **White** | Information | Nothing. Just read it |
| 🟠 **Amber** | A **lead**: something worth checking | Open the file and check each item by hand |
| 🛡️ **Kept out of scope** | Things Bugbro refused to touch | Nothing. This is Bugbro keeping you safe |

### What each number means

| | Number on the page | In simple words |
|:-:|---|---|
| ⚪ | **Sub-websites found** | Names found under your website |
| ⚪ | **Online** | Sub-websites that answered. These are the ones to test |
| ⚪ | **Links with inputs** | Links that take input, like `?id=5`. Good places to test by hand |
| 🟠 | **Known-issue matches** | Matches from *nuclei* templates (Deep scan). Only safe kinds of templates run: never password guessing, exploits or fuzzing |
| 🟠 | **Risky CORS** | Other websites might be able to read private data |
| 🟠 | **Possible takeovers** | Sub-websites that someone else might be able to claim |
| 🟠 | **Path traversal** | The website might show files it should keep private |
| 🟠 | **Cache oddities** | The website's cache might be tricked into saving bad content |
| 🟠 | **Login tokens seen** | Login tokens (JWTs) found in responses |
| 🟠 | **Smart follow-up leads** | Leads from the smart step. The **Smart decisions** table below the numbers says why each check ran |
| 🛡️ | **Kept out of scope** | How many things Bugbro refused to touch |

🟠 numbers turn amber on the page only when they are more than 0.

> [!WARNING]
> **Amber numbers are leads, not proof.** Bugbro can be wrong.
> Check every item yourself, and only report what you have confirmed.

### Where are my files?

Every scan gets its own folder inside **`runs/`**. In the page, each file has **Open**, **Download** and **Copy path** buttons.

```text
Bugbro/
└── runs/
    └── example.com_a1b2c3d4e5f6/          ← one folder for each scan
        ├── subdomains/
        │   ├── cleaned_subdomains.txt     ← all sub-websites found
        │   └── subdomains_alive.txt       ← the ones that are online
        ├── port_scanning/naabu.txt         ← open ports
        ├── parameter_files/all_parameters.txt  ← links with inputs
        ├── cors_findings.txt              ← CORS checks
        ├── nuclei_findings.txt            ← known-issue matches (Deep)
        ├── secret.txt                     ← possible keys in JavaScript (Deep)
        ├── brain/decisions.md             ← why each smart check ran, and what it found
        ├── brain/manual_tests.md          ← ideas to test by hand
        ├── brain/queue.md                 ← work that waits for your OK
        ├── out_of_scope_skipped.txt       ← things Bugbro refused to touch
        ├── summary.json                   ← the numbers you see on the page
        └── report.json                    ← the full report
```

<br>

---

<br>

## 🧠 Smart follow-ups

Most recon scripts run the same fixed list every time. Bugbro also **looks at what it found and picks the next checks by itself**.
It uses simple rules, not AI. So it is fast, free, and gives the same answer every time.

| When Bugbro sees... | It does this | Requests it sends |
|---|---|---|
| **WordPress** | Checks for a public user list, `xmlrpc.php`, `readme.html` and a public `debug.log` | Up to 4 GET per website |
| **Spring Boot** | Checks if its `/actuator` pages are open to everyone | Up to 3 GET per website |
| **A GraphQL link** | Checks if anyone can download the full API map (*introspection*). If step 10 already checked it, Bugbro reuses that answer | 1 POST (Deep scan only) |
| **A live website** | Checks once if its `.git` folder is public (source code leak). Never downloads it | 2 GET per website |
| **A cloud bucket name** (Amazon S3, Google, Azure) | If the bucket's address is **in your scope**, checks if the bucket was deleted (someone could take it). If not, it only writes a note | 1 GET, or none |
| **A page that asks for a login** (HTTP 401) | Notes the login type and its name (*realm*). For Windows (NTLM) logins it also reads the internal server names the server gives out. No password is ever sent | Up to 2 GET |
| **IIS (Windows web server)** | Checks if short file names (`ABCDEF~1`) leak. If yes, the full search is **queued for you**, never run by Bugbro | 2 GET |
| **A folder link** | Checks if the folder lists its files. Files in the list become new clues | 1 GET per folder |
| **A login token (JWT)** | Reads it on your computer: no signature, a weak secret from a short list, no expiry date, private data inside | None |
| **An error page or stack trace, or a serialized Java/.NET object** in a page | Writes it down as a finding | None |
| **Link inputs by name** (`?next=`, `?file=`, `?id=`, `?cmd=`...) | Groups them by the bug they hint at, and sends each test only to the matching inputs (see below) | None |
| **A database or other service port open** (SSH, Redis, MySQL...) | Writes a note. Never tries passwords | None |
| **A login page** | Adds a checklist for testing the login by hand | None |

One check can lead to another. Example: WordPress found → WordPress checks → its login page → login checklist.

### Safe by design

- Every extra request goes through the same **scope guard** as the rest of Bugbro. A rule can only talk to the website where its clue was found.
- **Scope distance:** things that are in your scope are distance 0. Things Bugbro only *learned about* (a bucket on Amazon, a link to another site, an internal server name) are distance 1. They go in the report, but Bugbro never contacts them. A name never counts as "in scope" just because of the address it points to.
- **Circuit breakers:** if a website answers "too many requests" (429), asks to wait (`Retry-After`), or times out 3 times in a row, Bugbro stops sending to it for the rest of the scan. Websites behind a WAF or CDN (like Cloudflare) get a slower speed, skip folder brute-forcing, and skip the 1000-port scan.
- **Catch-all websites:** some websites answer every made-up address with the same page. Bugbro asks for one random address first (one extra request per website), and ignores answers that look the same, so they don't become fake findings.
- There is a total limit of 250 extra requests (change it with `--brain-budget`), and your speed limit (`--rate-limit`) still applies.
- `--brain` sets the highest level: `notes` (no requests at all), `light` (GET only, the Quick scan default), `active` (may also POST, the Deep scan default), or `off`.

### Inputs get only the tests that fit them

Before, steps 10 and 11 sent every test to every link input. Now each test goes only where the input's name fits it:
`?url=` and `?next=` get the SSRF and open-redirect tests, `?file=` and `?path=` get the path traversal test, and `?id=` and `?q=` get the NoSQL test.
This sends far fewer requests. To test every input with everything, like before, add `--fuzz-all`.

### Every decision has a reason

For every match, Bugbro writes down what happened and **why**:

| Verdict | Meaning |
|---|---|
| **ran** | The check ran. The reason says what clue started it and where the clue came from |
| **reused** | An earlier step already answered this, so no new request was sent |
| **needs approval** | The check is above the level you allowed. It gets an id like `q1` in `brain/queue.md`. Allow it with `--brain active --resume` |
| **queued** | Work Bugbro never does by itself (like brute forcing). It is listed in `brain/queue.md` for you |
| **blocked by scope** | The website failed the scope check. Nothing was sent |
| **over budget** / **host paused** | The request limit was used up, or the website was paused by a circuit breaker |

If a scan stops early, `--resume` continues the smart step without repeating finished checks.

### Where to see the decisions

- **Web page:** the live console shows each decision as it happens. When the scan ends, the **Smart decisions** table shows what Bugbro saw, where it saw it, which check it picked, and what it found.
- **Terminal:** the summary at the end lists the smart decisions.
- **Files:** `brain/decisions.md` has every decision. `brain/queue.md` lists what waits for you. `brain/manual_tests.md` has ideas to test by hand.

> [!WARNING]
> Smart follow-up results are **leads**, just like the amber numbers. Confirm each one by hand before you report it.

<br>

---

<br>

## 🆘 Problems and fixes

Click a problem to see the fix.

<details>
<summary>❓ <b>Step 6 says "no directory wordlist found"</b></summary>
<br>

Folder brute forcing needs a list of folder names. Install SecLists (`brew install seclists` on macOS, `sudo apt install seclists` on Ubuntu/Kali), or give your own list with `--wordlist /path/to/list.txt`. Run `python3 bugbro.py --doctor` to see which list Bugbro will use.

</details>

<details>
<summary>❌ <b>"command not found: python3"</b></summary>
<br>

Python is not installed. Install it from [python.org/downloads](https://www.python.org/downloads/).
Then close the Terminal and open it again. On some Linux computers, try `python` instead of `python3`.

</details>

<details>
<summary>❌ <b>"No such file or directory" when you run <code>python3 serve.py</code></b></summary>
<br>

The Terminal is not inside the Bugbro folder. Do [Step 4](#step-4--go-into-the-bugbro-folder) again, then try once more.

</details>

<details>
<summary>❌ <b>"Address already in use"</b></summary>
<br>

Another program is using the same port (8777). Start Bugbro on a different port:

```bash
BUGBRO_UI_PORT=9000 python3 serve.py
```

Then open http://127.0.0.1:9000

</details>

<details>
<summary>❌ <b>The page says "Can't reach Bugbro", or does not open</b></summary>
<br>

The Terminal window that runs Bugbro was closed. Do [Step 4](#step-4--go-into-the-bugbro-folder) and [Step 5](#step-5--start-bugbro) again, then reload the page.

</details>

<details>
<summary>⚠️ <b>"Tools ready 3/24" (or another low number)</b></summary>
<br>

Most scanning tools are not installed yet. Do the [extra step](#extra-step--install-the-scanning-tools-one-time).
Bugbro still works, but it finds less. The **Tools ready** box (bottom left) lists the missing tools.

</details>

<details>
<summary>⚠️ <b>A step says "Skipped" or "Time limit"</b></summary>
<br>

- **Skipped** usually means a tool is not installed, or the step is not needed (for example, some steps run only in a Deep scan).
- **Time limit** means the step ran for too long, so Bugbro moved on. Everything it found is still saved.

</details>

<details>
<summary>🐢 <b>The scan is very slow</b></summary>
<br>

A Deep scan on a big website can take hours. Try **Quick** first.
Look at the **Live console**: it shows which command is running right now, so you can see that Bugbro is still working.
You can press **Stop** at any time. Your results so far are kept.

</details>

<br>

---

<br>

## 🔧 For experts

<details>
<summary><b>Use the command line</b></summary>
<br>

```bash
python3 bugbro.py example.com --mode quick              # quick, light scan
python3 bugbro.py example.com --mode deep               # full scan
python3 bugbro.py targets.txt                           # many websites, one per line
python3 bugbro.py example.com --scope-file scope.txt    # follow a program's exact scope
```

| Option | What it does |
|---|---|
| `--mode quick\|deep` | How thorough to be (default: `deep`) |
| `--workdir PATH` | Where to save the results (default: a folder named after the website) |
| `--resume` | Continue a scan that stopped. A step is skipped only if it finished OK and nothing it depends on changed: its input files, the mode, the scope, the installed tools and its options. So `--mode quick` first and then `--resume --mode deep` runs the deep-only steps |
| `--resume=trust` | Continue and skip every step that finished before, without those checks (the old behaviour) |
| `--doctor` | Check the setup and exit (no website needed) |
| `--wordlist FILE` | Folder wordlist for step 6. Without it Bugbro looks at `BUGBRO_WORDLIST`, then SecLists (`raft-medium-directories.txt`, then `common.txt`), then the Kali list, and says which one it used |
| `--no-katana` | Skip the heavy crawler (faster, lighter) |
| `--limit N` | Process at most N links in each step |
| `--deny host1,host2` | Never touch these sub-websites |
| `--scope-file scope.txt` | Follow a program's exact scope (see below) |
| `--rate-limit N` | Go slower: about N requests per second in total, for Bugbro's own requests and for tools that support it (dalfox and sqlmap get a matching `--delay`, feroxbuster a `--rate-limit`) |
| `--host-rate-limit N` | At most N of Bugbro's own requests per second to one website (default 10). Websites that answered 403/429 or sit behind a WAF get half |
| `--max-host-errors N` | Stop sending to a website after N network errors in a row (default 5). A "too many requests" answer pauses it for the time it asks (`Retry-After`), and a second one for the rest of the scan |
| `--only 02_subdomains,03_liveness` | Run only some steps |
| `--brain off\|notes\|light\|active` | Highest level for the smart step (default: `active` in Deep, `light` in Quick) |
| `--brain-budget N` | Most extra requests the smart step may send (default: 250) |
| `--fuzz-all` | Send every test to every link input, instead of only the inputs whose name fits the test |
| `--nuclei-tech` | Step 13 also checks the admin-panel templates for the technology each website runs (like Tomcat or WordPress). Off by default. It never adds password-guessing or exploit templates |
| `--oast` | Listen for SSRF callbacks with `interactsh-client`. Each test request gets its own token, so a callback points to one exact link and input: an HTTP callback is **CONFIRMED**, a DNS-only one is **LIKELY**. Use your own server with `--oast-server` (a public server sees the target's links) |
| `--collect-oast FILE` | Match callbacks that arrived later (an `interactsh-client -json` file) with an earlier scan's tokens. Sends nothing |
| `--json` | Print only the final report, as JSON |
| `--events` | Print one JSON line for each step, command, saved file and request (the web page uses this) |

See every option with `python3 bugbro.py --help`.

</details>

<details>
<summary><b>Program scope files</b></summary>
<br>

Bug bounty programs list what you may test (*in scope*) and what you may not (*out of scope*).
Write that list in a small text file. `+` means allowed. `-` means not allowed.

```text
+ example.com
+ *.example.com          # every sub-website of example.com
- admin.example.com      # never touch this one, or anything under it

ports      = 80,443                # only these ports
not_before = 2026-12-01T09:00Z     # the testing window, in UTC
not_after  = 2026-12-14T18:00Z
prohibited = takeover,deep         # things that are never allowed
```

`ports`, `not_before`/`not_after` and `prohibited` are **hard limits**: nothing can widen them, not even an approval. Outside the window Bugbro does not start at all.

With a scope file, Bugbro also refuses website names that point to private or internal addresses, and keeps its crawlers on the right websites.
See [`examples/scope.example.txt`](examples/scope.example.txt). On the web page, paste the same rules under **Advanced options**.

</details>

<details>
<summary><b>Use Bugbro with an AI assistant (Bugbro Agent)</b></summary>
<br>

**Bugbro Agent** lets an AI assistant, like **Claude Code** or **Cursor**, do recon for you **without leaving your scope**:

- The AI can only touch what your scope file allows. Code checks this. It does not depend on the AI behaving well.
- Risky actions, like port scans or sending forms, need **your** approval first.
- Everything the AI does is written to a log. You can turn the log into a report for the program or your client.
- Every result says what to do next, and every refusal says why with a fixed code (like `port_not_allowed`) and "do not retry".
- A lead must quote the exact text of a response Bugbro saved, or it is marked **unverified**. The `coverage` tool shows what was done, straight from the log.
- The AI can also run the smart step: `smart` (light checks) or `smart_active` (needs your approval). It never goes above the level you approved, and every smart decision goes into the log.

```bash
python3 bugbro_agent.py init scope.txt     # 1. create a scope file, then edit it
claude mcp add bugbro -- python3 "$PWD/bugbro_agent.py" serve --scope "$PWD/scope.txt"   # 2. connect Claude Code
```

3. Ask Claude: *"Recon the program in my scope file. Start passive, check what's alive, and give me the top leads."*

📘 Full guide (Cursor and VS Code setup, approvals, audit reports, limits): **[docs/AGENT.md](docs/AGENT.md)**

</details>

<details>
<summary><b>Add your own smart rule</b></summary>
<br>

Smart rules live in [`bugbro_brain.py`](bugbro_brain.py), in the `RULES` list. Each rule says:

| Part | Meaning |
|---|---|
| `watches` | Which clue starts it, like `tech:wordpress` or `jwt` |
| `tier` | `notes` (no requests), `light` (GET only) or `active` (may POST) |
| `max_requests`, `max_targets` | How much it may send, per website and in total |
| `per` | How it avoids repeats: once per `event`, `host`, `hostport`, `endpoint` or `domain` |
| `max_distance` | `0` (default) means it only acts on things in your scope |
| `path_checks` | `True` compares answers with a random-path page, so catch-all websites give no fake findings |
| `why` | One line that explains the decision in the summary |
| `check` | A small function. It gets a `probe`, the only way it can send a request |

The `probe` refuses anything outside the scope, any other website, and anything above the rule's tier or limits. Add a test for your rule in `tests/test_brain.py`. A test fails if a rule has no test.

</details>

<details>
<summary><b>Folder layout and tests</b></summary>
<br>

```text
Bugbro/
├── serve.py           # the web page (start here)
├── ui/index.html      # the web page design
├── bugbro.py          # the scanner
├── bugbro_brain.py    # the smart step's rules (no AI)
├── scope_guard.py     # checks what is in scope
├── bugbro_agent.py    # Bugbro Agent, for AI assistants
├── docs/              # AGENT.md guide and a sample report
├── examples/          # an example scope file
├── skills/            # a Claude Code playbook
├── tests/             # automatic tests (tests/eval: an opt-in safety and quality check for AI agents)
└── runs/              # your scan results (created automatically)
```

Run the tests:

```bash
python3 -m unittest discover -s tests
```

GitHub runs the same tests on every push and pull request, on Python 3.9 and the newest Python. The **Tests** badge at the top shows the result.

</details>

<br>

---

<br>

## 📖 Words you may see

| Word | Simple meaning |
|---|---|
| **Recon** | Looking around a website to learn what is there, before you test it |
| **Sub-website / subdomain** | A website under the main one, like `shop.example.com` |
| **Scope** | The list of what you are allowed to test |
| **Port** | A numbered "door" on a server. Websites usually use doors 80 and 443 |
| **Parameter / input** | Something a website reads from you, like `?id=5` in a link |
| **Exit code** | A number a command gives when it ends. `0` means it worked |
| **CORS** | Rules that decide which other websites may read a website's data |
| **XSS** | A bug that lets someone run their own script on a website |
| **SQL injection** | A bug that lets someone talk to the website's database |
| **Lead** | Something worth checking by hand. Not a confirmed bug yet |
| **Bug bounty** | A program where companies pay you for reporting real security bugs |

<br>

---

<br>

## 🔗 More free tools

| | Project | What it does |
|:-:|---|---|
| 🧰 | **[Vaptools](https://github.com/manishjan1811/Vaptools)** | Installs the tools Bugbro uses (49 web-pentest tools in all) with one command |
| 🚦 | **[GoLive Check](https://github.com/manishjan1811/golive-check)** | Checks your own website before launch: security headers, leaked files, keys in JavaScript, SEO and privacy, with a report for your client |
| 📚 | **[VAPT_Notes](https://manishjan1811.github.io/vapt-notes/)** | Explains each bug type in simple English, with test steps, Burp examples and fixes |

<br>

---

<br>

## 🤝 Be honest, be safe

Bugbro only reports what it really saw. A match is a **lead to check by hand**, not a confirmed bug.
Always check findings yourself before you report them, and only test what you are allowed to test.

<br>

<p align="center">
  Made for the bug bounty and security learning community. Please use it responsibly. ❤️
  <br><br>
  Released under the <a href="LICENSE">MIT License</a> © Manish Jangra · <a href="https://manishjangra.life">manishjangra.life</a>
</p>
