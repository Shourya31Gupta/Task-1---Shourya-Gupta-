# Password Strength Checker

A cybersecurity focused Python application that evaluates password security using validation rules, entropy calculation, and risk-based scoring. Built as a portfolio-ready project demonstrating secure coding practices, input validation, and threat-aware password assessment.

---

## Project Overview

Weak passwords remain one of the most exploited attack vectors in cybersecurity. This tool simulates how security engineers assess credential risk by analyzing composition, detecting predictable patterns, comparing against known breached passwords, and calculating Shannon entropy.

The checker produces a detailed security report with actionable recommendations the same principles used in enterprise identity and access management (IAM) systems, penetration testing workflows, and security awareness training.

---

## Features

| Category | Capability |
|----------|------------|
| **Composition Analysis** | Length, uppercase, lowercase, digits, special characters |
| **Pattern Detection** | Repeated characters (`aaa`), sequential runs (`123`, `abc`) |
| **Threat Intelligence** | Common-password blacklist (200+ entries) |
| **Entropy Engine** | `Entropy = Length × log₂(Character Set Size)` |
| **Scoring System** | 0–10 score with 5-tier classification |
| **Recommendations** | Context-aware improvement suggestions |
| **CLI Experience** | Colorized output, strength progress bar |
| **Web UI** | Localhost Flask app with interactive dashboard |
| **Batch Testing** | Interactive multi-password session |
| **Report Export** | Save analysis to plain-text file |
| **Test Suite** | 25+ pytest unit tests |

---

## Project Structure

```
password_strength_checker/
│
├── app.py                   # Web UI (Flask) — localhost server
├── main.py                  # CLI entry point
├── password_checker.py      # Core analysis engine
├── common_passwords.txt     # Blacklist of common passwords
├── requirements.txt         # Python dependencies
├── README.md                # Project documentation
├── templates/
│   └── index.html           # Web UI page
├── static/
│   ├── css/style.css
│   └── js/app.js
└── tests/
    └── test_password_checker.py
```

---

## Installation

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)

### Steps

```bash
# Navigate to the project directory
cd "Password Strength Checker"

# (Recommended) Create a virtual environment
python -m venv venv

# Activate virtual environment
# Windows (PowerShell):
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

After installation, start the web UI with `python app.py` and open **http://127.0.0.1:5000** (see [Web UI](#web-ui-frontend) below).

---

## Usage

### Web UI (Frontend)

The web interface is the easiest way to use this tool. It runs locally in your browser — nothing is uploaded to the internet.

#### 1. Start the server

Open a terminal in the project folder and run:

```bash
python app.py
```

You should see:

```
Password Strength Checker — Web UI
Open http://127.0.0.1:5000 in your browser
 * Running on http://127.0.0.1:5000
```

**Keep this terminal window open** while using the app. Closing it stops the server.

**Windows example:**

```powershell
cd "C:\Internship\Decodelabs (CyberSecurity)\Password Strength Checker"
python app.py
```

#### 2. Open the app in your browser

Go to: **http://127.0.0.1:5000**

Supported browsers: Chrome, Edge, Firefox, or any modern browser.

> **"This site can't be reached"?** The server is not running. Run `python app.py` first, then refresh the page. Do not open `index.html` directly from the file explorer — the frontend needs the Flask server to analyze passwords.

#### 3. Analyze a password

| Step | Action |
|------|--------|
| 1 | Type a password in the **Enter Password** field (max 256 characters) |
| 2 | Click **Show** to reveal the password while testing, or **Hide** to mask it again |
| 3 | Click **Analyze Password**, or press **Enter** |
| 4 | Review the results panel that appears below |

#### 4. Understanding the results

After analysis, the dashboard shows four sections:

**Overall Rating**
- Strength label: `VERY WEAK` → `VERY STRONG`
- Numeric score out of 10 with a color progress bar
- Entropy in bits and an entropy rating (Weak / Moderate / Strong)

**Security Checks**
- Password length
- Uppercase, lowercase, numbers, special characters
- Repeated characters, sequential patterns, common-password match
- Green = pass · Red = fail · Yellow = warning

**Recommendations**
- Specific tips to improve weak passwords
- Shows `None` when the password meets all criteria

**Full Report**
- Plain-text report matching the CLI output
- Click **Download Report** to save as `password_security_report.txt`

#### 5. Clear and test again

Click **Clear** to reset the input and hide results, then enter another password to analyze.

#### Frontend quick reference

| Button / Control | What it does |
|------------------|--------------|
| **Show / Hide** | Toggle password visibility |
| **Analyze Password** | Run security analysis |
| **Clear** | Reset input and hide results |
| **Download Report** | Save the full report as a `.txt` file |

#### Privacy

Passwords are sent only to your local Flask server (`127.0.0.1`). They are analyzed in memory and **never stored, logged, or sent to external servers**.

---

### CLI Usage

#### Interactive Mode (Multiple Passwords)

```bash
python main.py
```

Enter passwords one at a time. Type `quit` to exit.

**Note: In interactive mode, your password is not shown as you type (no characters or dots appear). This is intentional for security — type your password and press Enter. To see the password while testing, use `python main.py -p "YourPassword"`.**

Optionally export all session reports:

```bash
python main.py --export session_report.txt
```

### Single Password Check

```bash
python main.py -p "MyS3cur3P@ss!"
```

### Additional Options

```bash
# Plain text output (no colors)
python main.py -p "test123" --no-color

# Hide progress bar
python main.py -p "test123" --no-progress

# Custom blacklist file
python main.py -p "mypass" --blacklist my_blacklist.txt

# Export single report
python main.py -p "MyS3cur3P@ss!" --export report.txt
```

### Run Unit Tests

```bash
python -m pytest tests/ -v
```

---

## Sample Output

```
+==================================================+
|         PASSWORD STRENGTH CHECKER v1.0           |
|     Cybersecurity Risk Assessment Tool           |
+==================================================+

=================================================
PASSWORD SECURITY REPORT
=================================================
Password Length : 12
Uppercase       : Yes
Lowercase       : Yes
Numbers         : Yes
Special Chars   : Yes
Repeated Chars  : No
Sequential Data : No
Common Password : No
Entropy         : 78.5 bits (Strong)

Strength Score  : 9/10
Overall Rating  : STRONG

Recommendations:
- None
=================================================

Strength Progress: [###########################-] 9/10
```

### Weak Password Example

```
=================================================
PASSWORD SECURITY REPORT
=================================================
Password Length : 8
Uppercase       : No
Lowercase       : Yes
Numbers         : Yes
Special Chars   : No
Repeated Chars  : No
Sequential Data : Yes
Common Password : Yes
Entropy         : 41.4 bits (Moderate)

Strength Score  : 0/10
Overall Rating  : VERY WEAK

Recommendations:
- Increase password length to at least 12 characters
- Add uppercase letters
- Add special characters (!@#$%^&* etc.)
- Avoid common passwords — choose a unique passphrase
- Avoid sequential patterns (e.g., '123456', 'abcdef')
=================================================
```

---

## Entropy Explanation

**Entropy** measures the unpredictability of a password in bits. Higher entropy means a larger search space for brute-force and dictionary attacks.

### Formula

```
Entropy (bits) = Password Length × log₂(Character Set Size)
```

### Character Set Size

The pool size is the sum of character classes present in the password:

| Class | Pool Size |
|-------|-----------|
| Lowercase (a–z) | 26 |
| Uppercase (A–Z) | 26 |
| Digits (0–9) | 10 |
| Special characters | 32 |

**Example:** Password `Aa1!` (length 4) uses all four classes → pool = 94

```
Entropy = 4 × log₂(94) = 4 × 6.55 ≈ 26.2 bits
```

### Entropy Classification

| Entropy Range | Rating |
|---------------|--------|
| < 40 bits | Weak |
| 40–60 bits | Moderate |
| > 60 bits | Strong |

> **Note:** NIST SP 800-63B recommends passwords with sufficient entropy (often 60+ bits) or passphrases of adequate length. This tool uses entropy as one input alongside pattern and blacklist checks.

---

## Security Logic Behind Each Check

### 1. Password Length

Longer passwords exponentially increase brute-force cost. Each additional character multiplies the search space. Minimum 12 characters is recommended; 16+ is preferred for high-value accounts.

### 2. Character Variety (Uppercase, Lowercase, Digits, Special)

Diverse character classes expand the effective alphabet. A password using only lowercase has a pool of 26; adding uppercase, digits, and symbols can push the pool above 90, dramatically increasing entropy.

### 3. Repeated Characters

Sequences like `aaa` or `111` reduce randomness. Attackers and rule-based crackers (e.g., Hashcat rules) specifically target repeated patterns.

### 4. Sequential Patterns

Keyboard walks (`qwerty`), numeric sequences (`123456`), and alphabetic runs (`abcdef`) appear in every major breach corpus. Detecting ascending and descending runs of 3+ characters flags this weakness.

### 5. Common Password Blacklist

Before brute force, attackers use **dictionary attacks** with lists like RockYou, SecLists, and breached credential dumps. Matching against a curated blacklist catches passwords that pass superficial complexity rules but are widely compromised.

### 6. Strength Scoring Model

| Factor | Points |
|--------|--------|
| Length 8–11 | +1 |
| Length 12–15 | +3 |
| Length 16+ | +3 |
| Length 20+ | +1 bonus |
| Each character class present | +1 (max 4) |
| Repeated characters | −2 |
| Sequential patterns | −2 |
| Common password | −4 |

**Ratings:** 0–2 Very Weak · 3–4 Weak · 5–6 Moderate · 7–8 Strong · 9–10 Very Strong

### 7. Recommendations Engine

Suggestions are generated only for failed checks, providing targeted guidance rather than generic advice. A password meeting all criteria receives `"None"`.

---

## Cybersecurity Relevance

This project demonstrates concepts central to **Identity and Access Management (IAM)** and **offensive security**:

- **Defense in depth** — Multiple independent checks (composition, patterns, blacklist, entropy)
- **Threat modeling** — Checks mirror real attacker techniques (dictionary, rule-based, brute force)
- **Secure development** — Input validation, exception handling, no password logging or storage
- **Risk communication** — Clear ratings and recommendations for end users and auditors

Applicable roles: Security Analyst, SOC Engineer, Penetration Tester, IAM Specialist, Security Software Developer.

---

## Dependencies

| Package | Purpose |
|---------|---------|
| [flask](https://pypi.org/project/Flask/) | Localhost web UI server |
| [colorama](https://pypi.org/project/colorama/) | Cross-platform terminal colors |
| [pytest](https://pypi.org/project/pytest/) | Unit testing framework |

---

## Author

Developed as a **DecodeLabs Cybersecurity Internship**  project.

*README documentation was drafted with AI assistance and reviewed by the author.*

---