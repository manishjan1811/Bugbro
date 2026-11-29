# 🐞 Bugbro (Hinglish guide)

**Bugbro ek website me common security problems dhundhta hai.**
Tum website ka naam likho aur **Start** dabao. Bugbro saara lamba kaam step-by-step khud karta hai
aur sab kuch tumhare computer pe save karta hai. Expert hona zaroori nahi hai.

[English](README.md) · **Hinglish**

![Browser me Bugbro ka page](screenshots/web-ui.png)

> ⚠️ **Sirf wahi website scan karo jo tumhari hai, ya jise test karne ki likhit (written) permission hai.**
> Jaise koi bug bounty program jisme website "in scope" likhi ho.
> Bina permission dusron ki website scan karna zyada-tar deshon me illegal hai.

---

## Bugbro kya karta hai

- 🔎 **Sub-websites dhundhta hai** (inhe *subdomains* kehte hain), jaise `shop.example.com` ya `mail.example.com`
- 🟢 **Check karta hai kaunsi online hain**
- 🔗 **Links collect karta hai** aur wo jagah jahan website input leti hai
- 🔑 **JavaScript files me leak hui keys aur passwords dhundhta hai**
- 🧪 **Safe tests chalata hai** common problems ke liye (CORS, open redirect, aur bhi)
- 🧱 **Target ke bahar ki website ko kabhi nahi chhuta.** Jo bahar hai wo skip hota hai aur likh liya jata hai

Bugbro ko teen tarike se use kar sakte ho:

| Tarika | Kiske liye |
|---|---|
| 🌐 **Web page** (sabse aasan) | Beginners. Button dabao, har command live dekho, results simple shabdon me padho. English aur Hinglish. |
| 🖥️ **Command line** | Jinhe terminal pasand hai |
| 🤖 **AI assistant ke saath** | Claude Code ya Cursor se safe tarike se recon karwao ([neeche dekho](#ai-ke-saath-bugbro-bugbro-agent)) |

---

## Yahan se shuru karo (step by step)

### Step 1: Check karo ki Python hai ya nahi

**Terminal** app kholo (Mac pe: `Cmd + Space` dabao, *Terminal* likho, Enter dabao). Phir ye likho:

```bash
python3 --version
```

Agar **Python 3.9** ya usse naya number dikhe, to tum ready ho. Error aaye to
[python.org/downloads](https://www.python.org/downloads/) se Python install karo aur dobara try karo.

> 💡 Bugbro **macOS** aur **Linux** pe chalta hai. **Windows** pe pehle
> [WSL (Ubuntu)](https://learn.microsoft.com/windows/wsl/install) install karo aur Bugbro uske andar chalao.

### Step 2: Bugbro download karo

**Aasan tarika:** isi GitHub page pe hare (green) **Code** button pe click karo, phir **Download ZIP**.
ZIP ko aisi jagah unzip karo jahan aasani se mil jaye, jaise Desktop.

**Ya agar git use karte ho:**

```bash
git clone https://github.com/manishjan1811/Bugbro.git bugbro
```

### Step 3: Scanning tools install karo (sirf ek baar)

Bugbro jaane-maane free tools use karta hai (jaise *subfinder*, *httpx* aur *nuclei*). Hamara saathi project
**[Vaptools](https://github.com/manishjan1811/Vaptools)** ek hi command se sab install kar deta hai:

```bash
git clone https://github.com/manishjan1811/Vaptools.git vaptools
cd vaptools
python3 vaptools.py
```

> Ye step abhi skip bhi kar sakte ho. Bugbro phir bhi chalega, bas jo tool nahi hai use skip karega.
> Bugbro page pe neeche-left dikhta hai kitne tools ready hain (jaise **Tools ready 18/24**) aur kaunse missing hain.

### Step 4: Bugbro page kholo

Terminal me Bugbro folder me jao aur ise start karo:

```bash
cd bugbro
python3 serve.py
```

`Bugbro is ready` dikhega. Ab apne browser (Chrome, Firefox, Safari ya Edge) me **http://127.0.0.1:8777** kholo.

> Jab tak Bugbro use kar rahe ho, Terminal window khuli rakho. Band karne ke liye us window me `Ctrl + C` dabao.
> Ye page **sirf tumhare computer pe** khulta hai. Network pe koi aur ise nahi khol sakta.

### Step 5: Pehla scan chalao

1. Website ka naam likho, jaise `example.com`. Poora link bhi paste kar sakte ho; Bugbro khud saaf kar lega.
2. **Quick** chuno (shuru karne ke liye best) ya **Deep** (zyada checks, zyada time).
3. **"I own this website, or I have written permission to test it"** pe tick karo.
4. **Start scan** dabao.

Scan ke dauraan page pe sab kuch live dikhta hai:

- **Pipeline:** har step order me, uske tools, abhi kya chal raha hai aur agla kya chalega
- **Live console:** har tool ki exact command (bilkul terminal jaisi), exit code, kitna time laga,
  kitni lines aayi, aur pehle kuch results
- **Saved files:** Bugbro jo bhi file likhta hai, uska poora path. Click karke kholo ya path copy karo
- **Results folder:** wo folder jahan ye scan save ho raha hai, poore path ke saath aur **Copy** button

Kabhi bhi **Stop** daba sakte ho. Ab tak jo mila wo save rehta hai.

![Chalta hua scan: left me pipeline, right me live console](screenshots/scan-progress.png)

> 🇮🇳 Page pe neeche-left **Hinglish** pe click karo, poora page Hinglish me ho jayega.

---

## Results kaise samjhein

Scan khatam hone pe kuch numbers dikhte hain. Unka matlab:

| Tumhe dikhega | Matlab | Kya karna hai |
|---|---|---|
| **Sub-websites mili** | Tumhari website ke neeche mile naam | Bas jaankari |
| **Online** | Jo sub-websites ne jawab diya | Inhi ko test karna worth hai |
| **Input wale links** | Jahan website input leti hai (jaise `?id=5`) | Haath se test karne ki achhi jagah |
| **Known issues** | *nuclei* templates ke matches | 🟠 File kholo aur har ek check karo |
| **Risky CORS** | Dusri websites private data padh sakti hain | 🟠 Haath se check karo |
| **Possible takeovers** | Sub-websites jo koi aur claim kar sakta hai | 🟠 Haath se check karo |
| **Scope ke bahar roka** | Jo cheezein Bugbro ne chhune se mana kiya | Kuch nahi. Ye Bugbro tumhe safe rakh raha hai |

**Amber (narangi) numbers leads hain, proof nahi.** File kholo (**Kholo** pe click karo), har item khud check karo,
aur sirf wahi report karo jo confirm ho. Numbers ke neeche **Saved files** me har file uske poore path ke saath
list hoti hai (sab kuch `runs/` folder ke andar hota hai).

![Results simple shabdon me, files ke saath](screenshots/scan-results.png)

---

## Common problems

<details>
<summary><b>"command not found: python3"</b></summary>

Python install nahi hai, ya uska naam alag hai. [python.org/downloads](https://www.python.org/downloads/) se
install karo. Kuch Linux systems pe `python3` ki jagah `python` try karo.
</details>

<details>
<summary><b>Page pe "Tools ready 3/24" (ya koi kam number) dikh raha hai</b></summary>

Zyada-tar scanning tools abhi install nahi hain. [Step 3](#step-3-scanning-tools-install-karo-sirf-ek-baar) karo.
Bugbro phir bhi chalega, bas kam cheezein milengi. **Tools ready** box (neeche-left) me missing tools ke naam
likhe hote hain, aur right side ke plan me wo kate hue dikhte hain.
</details>

<details>
<summary><b>serve.py start karte waqt "Address already in use"</b></summary>

Port 8777 koi aur program use kar raha hai. Dusra port use karo:

```bash
BUGBRO_UI_PORT=9000 python3 serve.py
```

Phir http://127.0.0.1:9000 kholo
</details>

<details>
<summary><b>Scan bahut time le raha hai</b></summary>

Badi websites pe Deep scan me ghante lag sakte hain. Pehle **Quick** try karo. **Stop** daba sakte ho; ab tak ke results
save rehte hain. Live console me dikhta hai abhi kaunsi command chal rahi hai, to pata chalta hai kaam chal raha hai.
</details>

<details>
<summary><b>"Can't reach Bugbro" / "Bugbro se connect nahi ho pa raha"</b></summary>

`serve.py` wali Terminal window band ho gayi. Step 4 se dobara start karo aur page reload karo.
</details>

<details>
<summary><b>Kisi step pe "Skip" ya "Time limit" likha hai</b></summary>

*Skip* ka matlab aksar tool install nahi hai, ya us step ki zaroorat nahi (jaise Quick mode me).
*Time limit* ka matlab step apni time limit tak pahunch gaya; jo mila wo phir bhi save hai.
</details>

---

## Command line (advanced users ke liye)

```bash
python3 bugbro.py example.com --mode quick      # quick, halka scan
python3 bugbro.py example.com --mode deep       # poora, gehra scan
python3 bugbro.py targets.txt                   # kai websites (ek line me ek)
python3 bugbro.py example.com --scope-file scope.txt   # program ka exact scope use karo
```

| Option | Matlab |
|--------|---------|
| `--mode quick\|deep` | Kitna gehra scan (default: `deep`) |
| `--workdir PATH` | Output kahan save ho (default: website ke naam ka folder) |
| `--resume` | Ruka hua scan wahin se continue karo |
| `--no-katana` | Bhaari crawler skip karo (tez aur halka) |
| `--limit N` | Har step me zyada se zyada N links |
| `--deny host1,host2` | In sub-websites ko kabhi mat chhuo |
| `--scope-file scope.txt` | Program ka exact scope use karo (neeche dekho) |
| `--rate-limit N` | Dheere chalo: jo tools support karte hain unke liye lagbhag N requests per second |
| `--only 02_subdomains,03_liveness` | Sirf kuch steps chalao |
| `--json` | Aakhri report JSON me print karo |

Sab options dekhne ke liye: `python3 bugbro.py --help`.

### Program scope files

Bug bounty programs batate hain kya test kar sakte ho (*in scope*) aur kya nahi (*out of scope*).
Wo list ek chhoti text file me likho. `+` matlab allowed, `-` matlab not allowed:

```text
+ example.com
+ *.example.com          # example.com ki saari sub-websites
- admin.example.com      # ise (aur iske neeche kuch bhi) kabhi mat chhuo
```

Scope file ke saath Bugbro un website names ko bhi mana kar deta hai jo private ya internal addresses pe point karte hain,
aur apne crawlers ko sahi websites pe hi rakhta hai. Example: [`examples/scope.example.txt`](examples/scope.example.txt).
Web page pe yahi rules **Advanced options** me paste karo.

---

## AI ke saath Bugbro (Bugbro Agent)

**Bugbro Agent** se **Claude Code** ya **Cursor** jaisa AI assistant tumhare liye recon kar sakta hai,
**scope ke bahar jaaye bina**:

- AI sirf wahi chhu sakta hai jo tumhari scope file allow karti hai. Ye code check karta hai, AI se request karke nahi.
- Risky kaam (jaise port scan ya forms bhejna) ke liye pehle **tumhari** approval chahiye.
- AI ka har kaam ek log me likha jata hai, jise baad me check kar sakte ho aur program ya client ke liye report bana sakte ho.

**3 steps me setup:**

```bash
python3 bugbro_agent.py init scope.txt          # 1. scope file banao, phir use edit karo
claude mcp add bugbro -- python3 "$PWD/bugbro_agent.py" serve --scope "$PWD/scope.txt"   # 2. Claude Code se jodo
```

3. Claude se pucho: *"Recon the program in my scope file. Start passive, check what's alive, and give me the top leads."*

📘 Poori guide (Cursor aur VS Code setup, approvals, audit reports, limits):
**[docs/AGENT.md](docs/AGENT.md)** (English me)

---

## Kuch shabd jo dikh sakte hain

| Shabd | Simple matlab |
|---|---|
| **Recon** | Test karne se pehle website ke baare me jaankari ikattha karna |
| **Subdomain / sub-website** | Main website ke neeche ki website, jaise `shop.example.com` |
| **Scope** | Kya test karne ki permission hai, uski list |
| **Port** | Server ka numbered "darwaza". Websites aam taur pe 80 aur 443 use karti hain |
| **Parameter / input** | Jo website tumse padhti hai, jaise link me `?id=5` |
| **CORS** | Rules jo decide karte hain kaunsi dusri websites kisi site ka data padh sakti hain |
| **XSS** | Bug jisse koi website pe apni script chala sakta hai |
| **SQL injection** | Bug jisse koi website ke database se baat kar sakta hai |
| **Lead** | Haath se check karne layak cheez. Abhi confirmed bug nahi |
| **Bug bounty** | Program jisme companies asli security bugs report karne ke paise deti hain |
| **Exit code** | Command khatam hone pe jo number deti hai. `0` matlab theek se chali |

---

## Imaandari ki baat

Bugbro wahi report karta hai jo usne sach me dekha. Match ek **lead hai jise haath se check karna hai**,
confirmed vulnerability nahi. Report karne se pehle hamesha khud verify karo.

---

*Bug bounty aur security seekhne wali community ke liye banaya gaya. Zimmedari se use karo. ❤️*

Released under the [MIT License](LICENSE) © Manish Jangra · [manishjangra.life](https://manishjangra.life)
