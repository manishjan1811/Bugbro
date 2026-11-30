<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-hinglish-dark.svg">
  <img alt="Bugbro: website ki common security problems dhundho, sirf jinki permission hai" src="assets/banner-hinglish-light.svg" width="100%">
</picture>

<p align="center">
  <a href="https://github.com/manishjan1811/Bugbro/actions/workflows/tests.yml"><img alt="Tests ka status" src="https://github.com/manishjan1811/Bugbro/actions/workflows/tests.yml/badge.svg"></a>
  <img alt="Python 3.9 ya naya" src="https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white">
  <img alt="pip se kuch install nahi karna" src="https://img.shields.io/badge/pip%20install-not%20needed-2f9e66">
  <img alt="macOS aur Linux pe chalta hai" src="https://img.shields.io/badge/macOS%20%7C%20Linux-works-555555?logo=apple&logoColor=white">
  <img alt="MIT License" src="https://img.shields.io/badge/License-MIT-1f6feb">
</p>

<p align="center">
  <a href="README.md">Read in English</a> &nbsp;·&nbsp; <b>Hinglish</b>
</p>

<p align="center">
  <a href="#-bugbro-kya-hai">Kya hai</a> &nbsp;·&nbsp;
  <a href="#-5-steps-me-shuru-karo">Shuru karo</a> &nbsp;·&nbsp;
  <a href="#-pehla-scan-chalao">Pehla scan</a> &nbsp;·&nbsp;
  <a href="#-results-samjho">Results</a> &nbsp;·&nbsp;
  <a href="#-smart-follow-ups">Smart checks</a> &nbsp;·&nbsp;
  <a href="#-problems-aur-unka-hal">Problems</a> &nbsp;·&nbsp;
  <a href="#-experts-ke-liye">Experts ke liye</a>
</p>

> [!CAUTION]
> **Sirf wahi website scan karo jo tumhari hai, ya jise test karne ki likhit (written) permission hai.**
> Jaise koi bug bounty program jisme website "in scope" likhi ho.
> Bina permission dusron ki website scan karna zyada-tar deshon me kanoon ke khilaaf hai.

<br>

## 👋 Bugbro kya hai?

Bugbro ek **free tool** hai jo website me **common security problems** dhundhta hai.

1. Tum website ka naam likhte ho.
2. Bugbro 14 checks ek-ek karke chalata hai. Phir ek **smart step** jo mila uske hisaab se extra checks khud chunta hai.
3. Jo bhi milta hai, wo **tumhare** computer pe save hota hai.

Coding aani zaroori nahi hai. Bas Terminal me kuch lines copy-paste karni hain, phir ek simple web page use karna hai.

```mermaid
flowchart LR
    A["⌨️<br/>Tum website<br/>likhte ho<br/><b>example.com</b>"] --> B["⚙️<br/>Bugbro<br/>14 checks<br/>chalata hai"]
    B --> C["📁<br/>Results<br/>tumhare<br/>computer pe"]
    classDef step fill:#e9f8ef,stroke:#2f9e66,stroke-width:1.5px,color:#0b1f14
    class A,B,C step
```

### Bugbro kya-kya check karta hai

| | Check | Simple shabdon me |
|:-:|---|---|
| 🔎 | **Sub-websites** | Tumhari website ke neeche ki dusri websites, jaise `shop.example.com` |
| 🟢 | **Online check** | Unme se kaunsi abhi chal rahi hain |
| 🚪 | **Khule ports** | Server ke khule "darwaze" |
| 🔗 | **Links aur inputs** | Wo jagah jahan website tumse input leti hai, jaise `?id=5` |
| 🔑 | **Leak hui keys** | JavaScript files me galti se chhoot gaye passwords ya keys |
| 🧪 | **Safe tests** | Common galtiyan, jaise kharab CORS settings aur open redirects |
| 🧠 | **Smart follow-ups** | Bugbro dekhta hai kya mila, aur agle checks khud chunta hai. AI ki zaroorat nahi ([kaise kaam karta hai](#-smart-follow-ups)) |
| 🛡️ | **Scope guard** | Bugbro target ke bahar ki website ko **kabhi nahi** chhuta |

### Sab kuch dikhta hai

Bugbro apna kaam chhupata nahi. Scan ke dauraan page pe **har command** dikhti hai, har command ka result, agla kya chalega, aur har saved file ka **poora path**.

<br>

---

<br>

## ✅ Shuru karne se pehle

| | Kya chahiye | Kaise check karein |
|:-:|---|---|
| 💻 | **Mac** ya **Linux** computer | Windows pe pehle [WSL (Ubuntu)](https://learn.microsoft.com/windows/wsl/install) install karo, aur Bugbro uske andar chalao |
| 🐍 | **Python 3.9** ya naya | Neeche Step 2 me bataya hai |
| 📝 | Website test karne ki **permission** | Website tumhari hai, ya bug bounty program allow karta hai |
| ⏱️ | Lagbhag **10 minute** | Sirf pehli baar setup ke liye |

<br>

---

<br>

## 🚀 5 steps me shuru karo

### Step 1 · Terminal kholo

Terminal ek app hai jisme commands likhte hain.

- **Mac:** <kbd>Cmd</kbd> + <kbd>Space</kbd> dabao, **Terminal** likho, phir <kbd>Enter</kbd> dabao
- **Linux:** <kbd>Ctrl</kbd> + <kbd>Alt</kbd> + <kbd>T</kbd> dabao

> [!TIP]
> **Command kaise chalayein:** command copy karo, Terminal me paste karo, phir <kbd>Enter</kbd> dabao.
> GitHub pe har grey command box ke right side me copy button hota hai.

### Step 2 · Check karo ki Python hai

```bash
python3 --version
```

| Tumhe dikhe | Matlab |
|---|---|
| ✅ `Python 3.9` ya usse bada number, jaise `Python 3.12.4` | Tum ready ho. Step 3 pe jao |
| ❌ `command not found` ya purana number | [python.org/downloads](https://www.python.org/downloads/) se Python install karo. Phir Terminal band karke dobara kholo, aur ye step dobara karo |

### Step 3 · Bugbro download karo

**Koi ek** tareeka chuno.

**Tareeka A · ZIP download karo (sabse aasan, git nahi chahiye)**

1. Is page ke upar hare (green) **`<> Code`** button pe click karo.
2. **Download ZIP** pe click karo.
3. ZIP file kholo. Ek folder milega **`Bugbro-main`**. Use Desktop pe rakh do.

**Tareeka B · git se**

```bash
git clone https://github.com/manishjan1811/Bugbro.git
```

### Step 4 · Bugbro folder ke andar jao

- **Agar Tareeka A (ZIP) use kiya:** `cd` likho aur ek space do. Phir Desktop se **`Bugbro-main`** folder ko Terminal window me drag karke chhod do. <kbd>Enter</kbd> dabao.
- **Agar Tareeka B (git) use kiya:**

  ```bash
  cd Bugbro
  ```

> [!TIP]
> Folder ko Terminal me drag karne se Terminal us folder ka poora path khud likh deta hai.

### Step 5 · Bugbro start karo

```bash
python3 serve.py
```

✅ Tumhe **`Bugbro is ready.`** dikhna chahiye.

Ab ye address apne browser (Chrome, Firefox, Safari ya Edge) me kholo:

<p align="center"><b><a href="http://127.0.0.1:8777">http://127.0.0.1:8777</a></b></p>

> [!IMPORTANT]
> Jab tak Bugbro use kar rahe ho, **ye Terminal window khuli rakho**. Band karoge to page kaam karna band kar dega.
> Bugbro band karne ke liye Terminal window pe click karo aur <kbd>Ctrl</kbd> + <kbd>C</kbd> dabao.
> Ye page **sirf tumhare computer pe** khulta hai. Network pe koi aur ise nahi khol sakta.

### Extra step · Scanning tools install karo (sirf ek baar)

Bugbro jaane-maane free tools use karta hai, jaise *subfinder*, *httpx* aur *nuclei*. Hamara dusra project **[Vaptools](https://github.com/manishjan1811/Vaptools)** ye sab tumhare liye install kar deta hai. Ek **nayi** Terminal window kholo aur chalao:

```bash
git clone https://github.com/manishjan1811/Vaptools.git
cd Vaptools
python3 vaptools.py
```

Khatam hone ke baad saari Terminal windows band karo. Phir nayi window kholo aur Bugbro dobara start karo (Step 4 aur 5).

Apna setup kabhi bhi check karne ke liye chalao:

```bash
python3 bugbro.py --doctor
```

Ye har tool ka version dikhata hai, check karta hai ki `httpx` sahi wala hai (ProjectDiscovery ka, us naam ka Python wala nahi), aur batata hai ki kaunsi folder wordlist use hogi aur nuclei templates kitne purane hain.

> [!NOTE]
> Ye step skip bhi kar sakte ho. Bugbro phir bhi chalega, bas jo tool missing hai use skip kar dega.
> Page pe dikhta hai kitne tools ready hain, jaise **Tools ready 18/24**, aur kaunse missing hain.

<br>

---

<br>

## 🎯 Pehla scan chalao

![Bugbro page: website likho, Quick ya Deep chuno, box tick karo, start karo](screenshots/web-ui.png)

1. **Website:** website ka naam likho, jaise `example.com`. Poora link bhi paste kar sakte ho. Bugbro khud saaf kar lega.
2. **Scan depth:** pehle scan ke liye **Quick** chuno.
3. **Permission:** *"I own this website, or I have written permission to test it"* pe tick karo.
4. **Start scan** pe click karo.

Right side me **What will run** har step aur uske tools dikhata hai. Kata hua (crossed-out) tool install nahi hai, isliye Bugbro use skip karega. Form ke neeche **Where results are saved** batata hai ki results kis folder me jayenge.

> [!TIP]
> Page pe neeche-left **Hinglish** pe click karo. Poora page Hinglish me ho jayega.

### Quick ya Deep?

| | ⚡ Quick | 🔬 Deep |
|---|---|---|
| **Time** | Lagbhag 5 se 20 minute | 1 ghanta ya zyada |
| **Steps** | 15 me se 12 steps | Saare 15 steps |
| **Smart step** | Sirf light checks (GET requests) | Light aur active checks |
| **Extra scanners** | Nahi | Haan: nuclei, dalfox, sqlmap, SecretFinder |
| **Kiske liye** | Pehla scan, chhoti websites | Poora test, jab time ho |

### Scan chalte waqt

![Chalta hua scan: left me pipeline, right me live console](screenshots/scan-progress.png)

| Page ka hissa | Kya dikhata hai |
|---|---|
| 📁 **Results folder** | Wo folder jahan ye scan save ho raha hai, poore path ke saath. **Copy** se copy karo |
| ⌨️ **Command Bugbro is running** | Wo exact command jisse ye scan shuru hua |
| 🟩 **Hari bar** | 15 me se kitne steps ho gaye. Neeche likha hai **abhi** kya chal raha hai aur **agla** kya chalega |
| 📋 **Pipeline** (left) | Har step order me, uske tools ke saath. ✔️ ho gaya, 🔄 chal raha, **Agla**, ya skip. Chal raha step batata hai kitna hua, jaise *10 me se 3 nuclei chunk ho gaye · lagbhag 2m baaki* |
| 🖥️ **Live console** (right) | Bilkul terminal jaisa: har tool ki exact command, exit code, kitna time laga, pehle kuch results, aur har saved file (poore path ke saath) |
| ⏹️ **Stop / Roko** (upar right) | Scan rok deta hai. Ab tak jo mila wo save rehta hai |

> [!TIP]
> - Console ke upar wale buttons se sirf **Commands**, sirf **Files**, ya sirf **Requests** dekh sakte ho.
> - **Exit code** `0` ka matlab command theek se chali.

<br>

---

<br>

## 📊 Results samjho

Scan khatam hone pe kuch numbers aur saved files ki list dikhti hai.

![Results: upar numbers, neeche saved files poore path ke saath](screenshots/scan-results.png)

### Rangon ka matlab

| Rang | Matlab | Kya karna hai |
|:-:|---|---|
| ⚪ **Safed** | Jaankari | Kuch nahi. Bas padh lo |
| 🟠 **Narangi (amber)** | Ek **lead**: check karne layak cheez | File kholo aur har item haath se check karo |
| 🛡️ **Scope ke bahar roka** | Jo cheezein Bugbro ne chhune se mana kiya | Kuch nahi. Ye Bugbro tumhe safe rakh raha hai |

### Har number ka matlab

| | Page pe number | Simple shabdon me |
|:-:|---|---|
| ⚪ | **Sub-websites mili** | Tumhari website ke neeche mile naam |
| ⚪ | **Online** | Jin sub-websites ne jawab diya. Inhi ko test karna hai |
| ⚪ | **Input wale links** | Jo links input lete hain, jaise `?id=5`. Haath se test karne ki achhi jagah |
| 🟠 | **Known issues** | *nuclei* templates ke matches (Deep scan). Sirf safe tarah ke templates chalte hain: password guess karna, exploit ya fuzzing kabhi nahi |
| 🟠 | **Risky CORS** | Dusri websites shayad private data padh sakti hain |
| 🟠 | **Possible takeovers** | Sub-websites jo shayad koi aur claim kar sakta hai |
| 🟠 | **Path traversal** | Website shayad wo files dikha rahi hai jo private honi chahiye |
| 🟠 | **Cache gadbad** | Website ka cache shayad galat content save karne me phansaya ja sakta hai |
| 🟠 | **Login tokens dikhe** | Responses me mile login tokens (JWT) |
| 🟠 | **Smart follow-up leads** | Smart step ki leads. Numbers ke neeche **Smart decisions** table batata hai ki har check kyun chala |
| 🛡️ | **Scope ke bahar roka** | Kitni cheezein Bugbro ne chhune se mana kiya |

🟠 wale numbers page pe tabhi narangi (amber) hote hain jab wo 0 se zyada hon.

> [!WARNING]
> **Narangi (amber) numbers leads hain, proof nahi.** Bugbro galat bhi ho sakta hai.
> Har item khud check karo, aur sirf wahi report karo jo confirm ho.

### Meri files kahan hain?

Har scan ka **`runs/`** ke andar apna folder banta hai. Page pe har file ke saath **Kholo**, **Download** aur **Copy path** buttons hote hain.

```text
Bugbro/
└── runs/
    └── example.com_a1b2c3d4e5f6/          ← har scan ka apna folder
        ├── subdomains/
        │   ├── cleaned_subdomains.txt     ← saari mili sub-websites
        │   └── subdomains_alive.txt       ← jo online hain
        ├── port_scanning/naabu.txt         ← khule ports
        ├── parameter_files/all_parameters.txt  ← input wale links
        ├── cors_findings.txt              ← CORS checks
        ├── nuclei_findings.txt            ← known issues (Deep)
        ├── secret.txt                     ← JavaScript me possible keys (Deep)
        ├── brain/decisions.md             ← har smart check kyun chala, aur kya mila
        ├── brain/manual_tests.md          ← haath se test karne ke ideas
        ├── brain/queue.md                 ← jo kaam tumhari OK ka intezaar kar raha hai
        ├── out_of_scope_skipped.txt       ← jo Bugbro ne chhune se mana kiya
        ├── summary.json                   ← page pe dikhne wale numbers
        └── report.json                    ← poori report
```

<br>

---

<br>

## 🧠 Smart follow-ups

Zyada-tar recon scripts har baar wahi fixed list chalati hain. Bugbro **dekhta hai ki kya mila, aur agle checks khud chunta hai**.
Ye simple rules use karta hai, AI nahi. Isliye ye tez hai, free hai, aur har baar same jawab deta hai.

| Jab Bugbro ko ye dikhe... | Ye karta hai | Kitni requests |
|---|---|---|
| **WordPress** | Public user list, `xmlrpc.php`, `readme.html` aur public `debug.log` check karta hai | Har website pe max 4 GET |
| **Spring Boot** | Check karta hai ki `/actuator` pages sabke liye khule to nahi | Har website pe max 3 GET |
| **GraphQL link** | Check karta hai ki koi bhi poora API map download kar sakta hai ya nahi (*introspection*). Agar step 10 ne pehle hi check kiya ho, to wahi jawab use karta hai | 1 POST (sirf Deep scan) |
| **Live website** | Ek baar check karta hai ki `.git` folder public to nahi (source code leak). Use kabhi download nahi karta | Har website pe 2 GET |
| **Cloud bucket ka naam** (Amazon S3, Google, Azure) | Agar bucket ka address **tumhare scope me** hai, to check karta hai ki bucket delete to nahi hua (koi aur use le sakta hai). Warna sirf note likhta hai | 1 GET, ya koi nahi |
| **Login maangne wala page** (HTTP 401) | Login ka type aur uska naam (*realm*) note karta hai. Windows (NTLM) login me server jo internal server names batata hai wo bhi padhta hai. Password kabhi nahi bhejta | Max 2 GET |
| **IIS (Windows web server)** | Check karta hai ki chhote file names (`ABCDEF~1`) leak to nahi hote. Agar haan, to poori search **tumhare liye queue** hoti hai, Bugbro khud nahi chalata | 2 GET |
| **Folder ka link** | Check karta hai ki folder apni files ki list dikhata hai ya nahi. List ki files naye clues ban jati hain | Har folder pe 1 GET |
| **Login token (JWT)** | Tumhare computer pe hi padhta hai: signature nahi, chhoti list ka kamzor secret, expiry date nahi, andar private data | Koi nahi |
| **Page me error, stack trace, ya serialized Java/.NET object** | Finding ke roop me likh leta hai | Koi nahi |
| **Link inputs ke naam** (`?next=`, `?file=`, `?id=`, `?cmd=`...) | Unhe us bug ke hisaab se group karta hai jiska wo ishara dete hain, aur har test sirf matching inputs ko bhejta hai (neeche dekho) | Koi nahi |
| **Database ya dusri service ka port khula** (SSH, Redis, MySQL...) | Note likhta hai. Password kabhi try nahi karta | Koi nahi |
| **Login page** | Login ko haath se test karne ki checklist jodta hai | Koi nahi |

Ek check se doosra check nikal sakta hai. Jaise: WordPress mila → WordPress checks → uska login page → login checklist.

### Design se hi safe

- Har extra request Bugbro ke baaki hisson jaise hi **scope guard** se hoke jaati hai. Rule sirf usi website se baat kar sakta hai jahan uska clue mila.
- **Scope distance:** jo cheezein tumhare scope me hain wo distance 0 hain. Jo cheezein Bugbro ko sirf *pata chali* (Amazon pe bucket, dusri site ka link, internal server ka naam) wo distance 1 hain. Wo report me aati hain, par Bugbro unhe kabhi contact nahi karta. Koi naam sirf isliye "scope me" nahi maana jata kyunki wo kisi address pe point karta hai.
- **Circuit breakers:** agar koi website "too many requests" (429) bole, rukne ko kahe (`Retry-After`), ya lagaatar 3 baar time out ho, to Bugbro baaki scan me us website ko kuch nahi bhejta. WAF ya CDN (jaise Cloudflare) ke peeche wali websites ko dheemi speed milti hai, aur unpe folder brute-force aur 1000-port scan skip hota hai.
- **Catch-all websites:** kuch websites har banaye hue address pe same page dikhati hain. Bugbro pehle ek random address maangta hai (har website pe ek extra request), aur jo jawab usi jaisa dikhe use ignore karta hai, taaki wo nakli findings na banein.
- Total 250 extra requests ki limit hai (`--brain-budget` se badlo), aur tumhari speed limit (`--rate-limit`) bhi lagti hai.
- `--brain` sabse upar ka level set karta hai: `notes` (koi request nahi), `light` (sirf GET, Quick scan ka default), `active` (POST bhi, Deep scan ka default), ya `off`.

### Har input ko sirf uske layak test

Pehle steps 10 aur 11 har test har link input ko bhejte the. Ab har test sirf wahan jata hai jahan input ka naam fit baithta hai:
`?url=` aur `?next=` ko SSRF aur open-redirect test, `?file=` aur `?path=` ko path traversal test, aur `?id=` aur `?q=` ko NoSQL test milta hai.
Isse bahut kam requests jaati hain. Pehle ki tarah har input ko sab kuch bhejna ho to `--fuzz-all` lagao.

### Har decision ki wajah

Har match ke liye Bugbro likhta hai ki kya hua aur **kyun**:

| Verdict | Matlab |
|---|---|
| **ran** | Check chala. Wajah me likha hai kaunse clue se shuru hua aur wo clue kahan se aaya |
| **reused** | Pichhle step ne pehle hi jawab de diya tha, isliye nayi request nahi gayi |
| **needs approval** | Check tumhare allow kiye level se upar hai. Use `brain/queue.md` me `q1` jaisi id milti hai. `--brain active --resume` se allow karo |
| **queued** | Aisa kaam jo Bugbro khud kabhi nahi karta (jaise brute force). `brain/queue.md` me tumhare liye likha jata hai |
| **blocked by scope** | Website scope check me fail hui. Kuch nahi bheja gaya |
| **over budget** / **host paused** | Request limit khatam ho gayi, ya circuit breaker ne website ko rok diya |

Agar scan beech me ruk jaye, to `--resume` smart step ko wahin se aage chalata hai, poore ho chuke checks dobara nahi chalte.

### Decisions kahan dikhenge

- **Web page:** live console har decision usi waqt dikhata hai. Scan khatam hone pe **Smart decisions** table batata hai ki Bugbro ne kya dekha, kahan dekha, kaunsa check chuna, aur kya mila.
- **Terminal:** aakhri summary me smart decisions ki list aati hai.
- **Files:** `brain/decisions.md` me har decision hai. `brain/queue.md` me wo kaam hai jo tumhara intezaar kar raha hai. `brain/manual_tests.md` me haath se test karne ke ideas hain.

> [!WARNING]
> Smart follow-up ke results **leads** hain, bilkul narangi (amber) numbers ki tarah. Report karne se pehle har ek ko haath se confirm karo.

<br>

---

<br>

## 🆘 Problems aur unka hal

Problem pe click karo, hal dikhega.

<details>
<summary>❓ <b>Step 6 bolta hai "no directory wordlist found"</b></summary>
<br>

Folder brute force ke liye folder names ki list chahiye. SecLists install karo (macOS pe `brew install seclists`, Ubuntu/Kali pe `sudo apt install seclists`), ya apni list do: `--wordlist /path/to/list.txt`. `python3 bugbro.py --doctor` chalao, wo batayega kaunsi list use hogi.

</details>

<details>
<summary>❌ <b>"command not found: python3"</b></summary>
<br>

Python install nahi hai. [python.org/downloads](https://www.python.org/downloads/) se install karo.
Phir Terminal band karke dobara kholo. Kuch Linux computers pe `python3` ki jagah `python` try karo.

</details>

<details>
<summary>❌ <b><code>python3 serve.py</code> chalane pe "No such file or directory"</b></summary>
<br>

Terminal Bugbro folder ke andar nahi hai. [Step 4](#step-4--bugbro-folder-ke-andar-jao) dobara karo, phir try karo.

</details>

<details>
<summary>❌ <b>"Address already in use"</b></summary>
<br>

Port 8777 koi aur program use kar raha hai. Bugbro ko dusre port pe start karo:

```bash
BUGBRO_UI_PORT=9000 python3 serve.py
```

Phir http://127.0.0.1:9000 kholo

</details>

<details>
<summary>❌ <b>Page pe "Bugbro se connect nahi ho pa raha", ya page khulta hi nahi</b></summary>
<br>

Bugbro wali Terminal window band ho gayi. [Step 4](#step-4--bugbro-folder-ke-andar-jao) aur [Step 5](#step-5--bugbro-start-karo) dobara karo, phir page reload karo.

</details>

<details>
<summary>⚠️ <b>"Tools ready 3/24" (ya koi kam number)</b></summary>
<br>

Zyada-tar scanning tools abhi install nahi hain. [Extra step](#extra-step--scanning-tools-install-karo-sirf-ek-baar) karo.
Bugbro phir bhi chalega, par kam cheezein milengi. **Tools ready** box (neeche-left) me missing tools ke naam hote hain.

</details>

<details>
<summary>⚠️ <b>Kisi step pe "Skip" ya "Time limit" likha hai</b></summary>
<br>

- **Skip** ka matlab aksar tool install nahi hai, ya us step ki zaroorat nahi (jaise kuch steps sirf Deep scan me chalte hain).
- **Time limit** ka matlab step bahut der tak chala, isliye Bugbro aage badh gaya. Jo mila wo phir bhi save hai.

</details>

<details>
<summary>🐢 <b>Scan bahut slow hai</b></summary>
<br>

Badi website pe Deep scan me ghante lag sakte hain. Pehle **Quick** try karo.
**Live console** dekho: usme dikhta hai abhi kaunsi command chal rahi hai, to pata chalta hai Bugbro kaam kar raha hai.
**Roko** kabhi bhi daba sakte ho. Ab tak ke results save rehte hain.

</details>

<br>

---

<br>

## 🔧 Experts ke liye

<details>
<summary><b>Command line se chalao</b></summary>
<br>

```bash
python3 bugbro.py example.com --mode quick              # quick, halka scan
python3 bugbro.py example.com --mode deep               # poora scan
python3 bugbro.py targets.txt                           # kai websites, ek line me ek
python3 bugbro.py example.com --scope-file scope.txt    # program ka exact scope follow karo
```

| Option | Kya karta hai |
|---|---|
| `--mode quick\|deep` | Kitna gehra scan (default: `deep`) |
| `--workdir PATH` | Results kahan save hon (default: website ke naam ka folder) |
| `--resume` | Ruka hua scan wahin se continue karo. Koi step tabhi skip hota hai jab wo OK khatam hua ho aur uski koi cheez na badli ho: input files, mode, scope, installed tools aur options. Isliye pehle `--mode quick` aur phir `--resume --mode deep` chalao to deep wale steps bhi chalte hain |
| `--resume=trust` | Continue karo aur pehle khatam hua har step bina in checks ke skip karo (purana tareeka) |
| `--doctor` | Setup check karo aur ruk jao (website ki zaroorat nahi) |
| `--wordlist FILE` | Step 6 ki folder wordlist. Iske bina Bugbro `BUGBRO_WORDLIST`, phir SecLists (`raft-medium-directories.txt`, phir `common.txt`), phir Kali wali list dekhta hai, aur batata hai kaunsi use ki |
| `--no-katana` | Bhaari crawler skip karo (tez aur halka) |
| `--limit N` | Har step me zyada se zyada N links |
| `--deny host1,host2` | In sub-websites ko kabhi mat chhuo |
| `--scope-file scope.txt` | Program ka exact scope follow karo (neeche dekho) |
| `--rate-limit N` | Dheere chalo: total lagbhag N requests per second, Bugbro ki apni requests aur jo tools support karte hain unke liye (dalfox aur sqlmap ko `--delay`, feroxbuster ko `--rate-limit` milta hai) |
| `--host-rate-limit N` | Ek website ko Bugbro ki apni max N requests per second (default 10). Jo websites 403/429 de chuki hain ya WAF ke peeche hain unhe aadhi |
| `--max-host-errors N` | Lagaatar N network errors ke baad website ko kuch mat bhejo (default 5). "Too many requests" aane pe utni der rukta hai jitna website kahe (`Retry-After`), aur doosri baar baaki scan ke liye ruk jata hai |
| `--only 02_subdomains,03_liveness` | Sirf kuch steps chalao |
| `--brain off\|notes\|light\|active` | Smart step ka sabse upar ka level (default: Deep me `active`, Quick me `light`) |
| `--brain-budget N` | Smart step zyada se zyada kitni extra requests bheje (default: 250) |
| `--fuzz-all` | Har test har link input ko bhejo, sirf un inputs ko nahi jinka naam test se match karta hai |
| `--nuclei-tech` | Step 13 har website ki technology (jaise Tomcat ya WordPress) ke admin-panel templates bhi chalata hai. Default me band. Password guess karne ya exploit wale templates kabhi nahi jodta |
| `--oast` | `interactsh-client` se SSRF callbacks suno. Har test request ka apna token hota hai, to callback ek exact link aur input batata hai: HTTP callback **CONFIRMED**, sirf DNS wala **LIKELY**. Apna server `--oast-server` se do (public server target ke links dekh leta hai) |
| `--collect-oast FILE` | Baad me aaye callbacks (`interactsh-client -json` file) ko pichhle scan ke tokens se milao. Kuch nahi bhejta |
| `--json` | Sirf aakhri report JSON me print karo |
| `--events` | Har step, command, saved file aur request ki ek JSON line print karo (web page yahi use karta hai) |

Saare options: `python3 bugbro.py --help`

</details>

<details>
<summary><b>Program scope files</b></summary>
<br>

Bug bounty programs batate hain kya test kar sakte ho (*in scope*) aur kya nahi (*out of scope*).
Wo list ek chhoti text file me likho. `+` matlab allowed. `-` matlab not allowed.

```text
+ example.com
+ *.example.com          # example.com ki saari sub-websites
- admin.example.com      # ise (aur iske neeche kuch bhi) kabhi mat chhuo

ports      = 80,443                # sirf ye ports
not_before = 2026-12-01T09:00Z     # testing ka time, UTC me
not_after  = 2026-12-14T18:00Z
prohibited = takeover,deep         # jo kabhi allowed nahi
```

`ports`, `not_before`/`not_after` aur `prohibited` **hard limits** hain: inhe koi nahi badha sakta, approval bhi nahi. Time window ke bahar Bugbro shuru hi nahi hota.

Scope file ke saath Bugbro un website names ko bhi mana kar deta hai jo private ya internal addresses pe point karte hain, aur apne crawlers ko sahi websites pe hi rakhta hai.
Example: [`examples/scope.example.txt`](examples/scope.example.txt). Web page pe yahi rules **Advanced options** me paste karo.

</details>

<details>
<summary><b>AI assistant ke saath Bugbro (Bugbro Agent)</b></summary>
<br>

**Bugbro Agent** se **Claude Code** ya **Cursor** jaisa AI assistant tumhare liye recon kar sakta hai, **scope ke bahar jaaye bina**:

- AI sirf wahi chhu sakta hai jo tumhari scope file allow karti hai. Ye code check karta hai, AI ke bharose nahi.
- Risky kaam, jaise port scan ya forms bhejna, pehle **tumhari** approval maangte hain.
- AI ka har kaam ek log me likha jata hai. Us log se program ya client ke liye report bana sakte ho.
- Har result batata hai aage kya karna hai, aur har mana kiya kaam ek fixed code (jaise `port_not_allowed`) aur "dobara mat try karo" ke saath wajah batata hai.
- Lead me Bugbro ke save kiye response ka exact text quote karna padta hai, warna wo **unverified** maani jati hai. `coverage` tool seedha log se batata hai kya-kya hua.
- AI smart step bhi chala sakta hai: `smart` (light checks) ya `smart_active` (tumhari approval chahiye). Ye tumhare approve kiye level se upar kabhi nahi jata, aur har smart decision log me jata hai.

```bash
python3 bugbro_agent.py init scope.txt     # 1. scope file banao, phir use edit karo
claude mcp add bugbro -- python3 "$PWD/bugbro_agent.py" serve --scope "$PWD/scope.txt"   # 2. Claude Code se jodo
```

3. Claude se pucho: *"Recon the program in my scope file. Start passive, check what's alive, and give me the top leads."*

📘 Poori guide (Cursor aur VS Code setup, approvals, audit reports, limits), English me: **[docs/AGENT.md](docs/AGENT.md)**

</details>

<details>
<summary><b>Apna smart rule jodo</b></summary>
<br>

Smart rules [`bugbro_brain.py`](bugbro_brain.py) me `RULES` list me hain. Har rule batata hai:

| Hissa | Matlab |
|---|---|
| `watches` | Kaunsa clue ise shuru karta hai, jaise `tech:wordpress` ya `jwt` |
| `tier` | `notes` (koi request nahi), `light` (sirf GET) ya `active` (POST bhi) |
| `max_requests`, `max_targets` | Kitna bhej sakta hai, har website pe aur total |
| `per` | Repeat kaise roke: har `event`, `host`, `hostport`, `endpoint` ya `domain` pe ek baar |
| `max_distance` | `0` (default) matlab sirf tumhare scope ki cheezon pe kaam karta hai |
| `path_checks` | `True` jawab ko random-path wale page se milata hai, taaki catch-all websites nakli findings na dein |
| `why` | Ek line jo summary me decision samjhati hai |
| `check` | Ek chhota function. Ise ek `probe` milta hai, request bhejne ka yahi ek raasta hai |

`probe` scope ke bahar ki cheez, koi dusri website, aur rule ke tier ya limit se upar ki har cheez mana kar deta hai. Apne rule ka test `tests/test_brain.py` me jodo. Agar kisi rule ka test nahi hai to ek test fail ho jata hai.

</details>

<details>
<summary><b>Folder layout aur tests</b></summary>
<br>

```text
Bugbro/
├── serve.py           # web page (yahan se shuru karo)
├── ui/index.html      # web page ka design
├── bugbro.py          # scanner
├── bugbro_brain.py    # smart step ke rules (AI nahi)
├── scope_guard.py     # check karta hai kya scope me hai
├── bugbro_agent.py    # Bugbro Agent, AI assistants ke liye
├── docs/              # AGENT.md guide aur ek sample report
├── examples/          # example scope file
├── skills/            # Claude Code playbook
├── tests/             # automatic tests (tests/eval: AI agents ke liye opt-in safety aur quality check)
└── runs/              # tumhare scan results (khud ban jata hai)
```

Tests chalao:

```bash
python3 -m unittest discover -s tests
```

GitHub har push aur pull request pe yahi tests Python 3.9 aur sabse naye Python pe chalata hai. Upar ka **Tests** badge result dikhata hai.

</details>

<br>

---

<br>

## 📖 Kuch shabd jo dikh sakte hain

| Shabd | Simple matlab |
|---|---|
| **Recon** | Test karne se pehle website ke baare me jaankari ikattha karna |
| **Sub-website / subdomain** | Main website ke neeche ki website, jaise `shop.example.com` |
| **Scope** | Kya test karne ki permission hai, uski list |
| **Port** | Server ka numbered "darwaza". Websites aam taur pe 80 aur 443 use karti hain |
| **Parameter / input** | Jo website tumse padhti hai, jaise link me `?id=5` |
| **Exit code** | Command khatam hone pe jo number deti hai. `0` matlab theek se chali |
| **CORS** | Rules jo decide karte hain kaunsi dusri websites kisi site ka data padh sakti hain |
| **XSS** | Bug jisse koi website pe apni script chala sakta hai |
| **SQL injection** | Bug jisse koi website ke database se baat kar sakta hai |
| **Lead** | Haath se check karne layak cheez. Abhi confirmed bug nahi |
| **Bug bounty** | Program jisme companies asli security bugs report karne ke paise deti hain |

<br>

---

<br>

## 🔗 Aur free tools

| | Project | Kya karta hai |
|:-:|---|---|
| 🧰 | **[Vaptools](https://github.com/manishjan1811/Vaptools)** | Bugbro jo tools use karta hai (kul 49 web-pentest tools) ek command se install karta hai |
| 🚦 | **[GoLive Check](https://github.com/manishjan1811/golive-check)** | Launch se pehle apni website check karta hai: security headers, leaked files, JavaScript me keys, SEO aur privacy, client ke liye report ke saath |
| 📚 | **[VAPT_Notes](https://manishjan1811.github.io/vapt-notes/)** | Har bug type simple English me samjhata hai, test steps, Burp examples aur fix ke saath |

<br>

---

<br>

## 🤝 Imaandaar raho, safe raho

Bugbro wahi report karta hai jo usne sach me dekha. Match ek **lead hai jise haath se check karna hai**, confirmed bug nahi.
Report karne se pehle hamesha khud check karo, aur sirf wahi test karo jiski permission hai.

<br>

<p align="center">
  Bug bounty aur security seekhne wali community ke liye banaya gaya. Zimmedari se use karo. ❤️
  <br><br>
  Released under the <a href="LICENSE">MIT License</a> © Manish Jangra · <a href="https://manishjangra.life">manishjangra.life</a>
</p>
