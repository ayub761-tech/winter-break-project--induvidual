
# Phishing URL Detection

## 1. Project Overview

Malicious and deceptive URLs are one of the most common mechanisms used in phishing attacks to steal login credentials, distribute malware, or redirect users to look-alike login portals. Attackers frequently spin up short-lived domains, abuse URL shorteners, use raw IP addresses instead of domain names, register punycode (`xn--`) or look-alike domains, and craft misleading paths or query parameters to evade static blocklists.

The **Phishing URL Detection** project analyzes input URLs and URL datasets using lexical, structural, host, and domain characteristics to distinguish benign links from phishing or suspicious URLs. By combining clear feature extraction with interpretable risk indicators and a simple interactive interface, security analysts and students can inspect why a link appears risky without opening untrusted pages directly in a browser.

---

## 2. System Architecture & Detection Pipeline

### Mermaid Architecture Diagram

```mermaid
flowchart TD
    A[Input URL / Batch URL List] --> B[URL Normalization & Validation<br/>Scheme, Host, Path, Query, Fragment]
    B --> C[Lexical & Structural Feature Extractor<br/>Lengths, Dots, Digits, Special Chars, @, //]
    C --> D[Host & Domain Analyzer<br/>IP Hosts, Punycode xn--, Subdomains, TLDs]
    D --> E[Heuristic & ML Scoring Engine<br/>Risk Score / Probability & Verdict]
    E --> F[Interactive UI / CLI Output<br/>Flagged Indicators, Risk Level, Exportable Results]

```

### End-to-End Inspection Flow

```text
+-----------------------+
|  Target URL / CSV     |
+-----------------------+
            |
            v
+-----------------------+
|  URL Parser           |  --> Extracts scheme, hostname, TLD, path, query, port
+-----------------------+
            |
            v
+-----------------------+
|  Feature Extractor    |  --> Counts dots, hyphens, digits, '@' symbols, suspicious keywords
+-----------------------+
            |
            v
+-----------------------+
|  Risk Scoring / ML    |  --> Computes risk score & label (Benign / Suspicious / Phishing)
+-----------------------+
            |
            v
+-----------------------+
|  Analyst Report / UI  |  --> Shows triggered rules & top risk factors
+-----------------------+

```

---

## 3. Core Modules & Responsibilities

| Module | File | Key Responsibilities |
| --- | --- | --- |
| **Feature Extractor** | `features.py` | Parses URLs and extracts lexical counts (URL length, hostname length, dot count, digit count, special characters, `@` and `//` redirects), host properties (IP address check, punycode `xn--`, subdomain depth, TLD), and lure keywords. |
| **Detector & Scorer** | `detector.py` | Evaluates extracted URL features to generate an interpretable risk score (`0–100`), triggered indicator reasons, and a verdict (`Phishing`, `Suspicious`, or `Benign`). |
| **Batch & CLI Runner** | `cli.py` | Allows scanning a single URL or a file of URLs from the terminal and exporting results for triage. |
| **Interactive Dashboard** | `app.py` | Provides a browser interface to test individual URLs or bulk lists, inspect feature breakdowns, and filter high-risk links. |

---

## 4. Key URL Indicators & Risk Categories

```text
Risk Level   | Verdict    | Typical Trigger Signals
-------------+------------+-------------------------------------------------------------------
High / Crit  | Phishing   | Raw IP host, punycode (xn--) domain, '@' in authority, multiple
             |            | deceptive/credential keywords + abnormal URL structure
Medium       | Suspicious | URL shorteners, excessive subdomains/dots, unusual TLDs,
             |            | long query strings, or brand/login lures
Low / Safe   | Benign     | Standard domain structure with no high-risk lexical or host flags

```

### Indicator Categories

* **Host & Domain Signals:** Raw IPv4/IPv6 addresses in place of a domain name, internationalized punycode (`xn--`) domains, high subdomain counts, and uncommon or high-abuse TLDs.
* **Lexical & Structural Signals:** Unusually long URLs or hostnames, high counts of `.`, `-`, `@`, `?`, `=`, or extra `//` occurrences, non-standard ports, and URL shortener domains.
* **Content & Lure Cues:** Credential or urgency terms in the path or query string (such as `login`, `verify`, `update`, `secure`, `account`, `signin`, `bank`, or `confirm`).

---

## 5. Summary Chart: Risk Weight & Indicator Focus

```mermaid
xychart-beta
    title "Relative Indicator Emphasis in URL Risk Assessment"
    x-axis ["IP / Punycode Host", "@ / Redirects", "Lure Keywords", "Long / Many Dots", "Uncommon TLD"]
    y-axis "Relative Weight" 0 --> 100
    bar [90, 75, 65, 55, 50]

```

---

## 6. Limitations & Future Scope

* **Static URL Analysis Only:** Inspects URL strings and structural properties without rendering pages in a headless browser or querying live external threat feeds, meaning newly registered or clean-looking compromised domains may be missed.
* **Threshold Tuning:** Static weights and keyword lists can flag benign marketing, redirect, or tracking URLs as `Suspicious`, so thresholds should be tuned against labelled datasets.
* **Future Enhancements:** Add a trained machine-learning classifier (such as Random Forest or Gradient Boosting) evaluated with precision, recall, and F1-score on a labelled URL dataset, integrate domain age / WHOIS and DNS checks, and connect external threat intelligence lookups.

---

## 7. Installation & Quick Start

```bash
# 1. Clone the repository
git clone [https://github.com/ayub761-tech/winter-break-project---group.git](https://github.com/ayub761-tech/winter-break-project---group.git)
cd winter-break-project---group

# 2. Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run single-URL check from CLI or launch the web app
python3 cli.py "[https://example.com](https://example.com)"
streamlit run app.py

```

---

## 8. Author & Academic Affiliation

* **Cheruvu Ayub Basha** (`2023BCSE07AED390`) — [GitHub](https://www.google.com/search?q=https://github.com/ayub761-tech) | [LinkedIn](https://www.google.com/search?q=https://www.linkedin.com/in/cheruvu-ayub-basha-7465a943b/)
* **Department:** Department of Computer Science and Engineering, Alliance School of Advanced Computing, Alliance University, Bangalore (December 2026)
