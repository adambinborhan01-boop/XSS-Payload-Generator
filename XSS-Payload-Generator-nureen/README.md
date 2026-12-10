# XSS-PG: XSS Payload Generator & Automated Testing Tool

# XSS Payload Generator & Tester (XSS-PG)

XSS-PG is a curated, safety-first Python CLI tool designed to help security learners understand and verify Cross-Site Scripting (XSS) vulnerabilities in local applications. It automates the submission of harmless markers and controlled Proof-of-Concept (PoC) payloads using Playwright, while strictly enforcing localhost-only boundaries.

## Attack Category

**Web Application Attack — Cross-Site Scripting (XSS)**
XSS-PG is intentionally limited to local training environments. It is not a general-purpose vulnerability scanner. It tests **45 educational payload variants** across 9 categories (Script Elements, Event Handlers, SVG, HTML Attributes, URLs, JavaScript Contexts, DOM Contexts, CSS Contexts, and HTML Markup).

> **Scope:** Localhost/lab only. The tool does not scan arbitrary sites, crawl applications, steal credentials, access cookies, exfiltrate data, persist, or perform filter-evasion. 

## Key Features & Test Results
During our latest testing phase, XSS-PG was validated against two major vulnerable applications:
*   **DVWA (Port 8081):** 45/45 Reflection tests completed successfully. 4/4 PoC alerts detected.
*   **bWAPP (Port 8080):** 45/45 Reflection tests completed successfully.

*(Note: bWAPP required the specific submit selector `button[name='form']` to prevent Playwright from crashing due to multiple submit buttons).*

## Attack Lifecycle Mapping

The tool demonstrates a constrained portion of the ethical hacking lifecycle:

| Lifecycle stage | XSS-PG activity | Boundary |
|---|---|---|
| Reconnaissance / Target Identification | Validates the explicitly authorized loopback target (DVWA/bWAPP). | No internet-wide discovery or host scanning. |
| Scanning / Input Identification | Opens the configured testing module and locates the input field via CSS selectors. | No crawling or discovery of other application inputs. |
| Payload Preparation | Generates predefined alert-only payloads based on the 45 variants. | No obfuscation, filter bypass, cookie access or data collection. |
| Exploitation / Controlled Testing | Playwright automates browser interactions. Tests Reflection Analysis (harmless markers) or Reflected XSS PoC (real `<script>` injection). | One test at a time. Localhost only. |
| Verification | Confirms if the marker reflects, or if the browser displayed the expected `alert()`. | A reflected string without the matching browser alert is not reported as verified. |
| Reporting | Generates a local `.txt` security report and `.jsonl` log file. | No target data exfiltration. |

## Screenshots and test evidence
The repository's `reports/` directory contains terminal and browser evidence from the local lab. 

## Requirements

- Python 3.10 or newer
- Docker Desktop / Docker Engine with Docker Compose v2
- Playwright Chromium

## 📖 Project Overview
XSS-PG is a curated, safety-first educational tool designed to help security learners understand and verify XSS (Cross-Site Scripting) vulnerabilities in local applications. It automates the submission of harmless markers and controlled Proof-of-Concept (PoC) payloads using Playwright, while strictly enforcing localhost-only boundaries.

##  Assessment Summary (Latest Update)
The tool was rigorously tested against multiple vulnerable applications to evaluate its reflection analysis and PoC automation capabilities. A total of **45 payload variants** across 9 categories were tested.

### Tested Targets & Results
| Target Application | Port | Assessment Mode | Results |
| :--- | :--- | :--- | :--- |
| **DVWA** (Damn Vulnerable Web App) | `8081` | Reflection Analysis | **45/45 Completed** (100% Marker Reflected) |
| **DVWA** | `8081` | Reflected XSS PoC | **4/4 Alerts Detected** (ST-01, EH-01, EH-02, SVG-01) |
| **bWAPP** (Buggy Web App) | `8080` | Reflection Analysis | **45/45 Completed** (100% Marker Reflected) |

*Note: bWAPP required the specific submit selector `button[name='form']` to avoid matching multiple elements on the page.*

## Key Findings & Limitations

### 1. Real PoC Automation (The "4 Real Tests")
While all 45 variants can be tested for reflection, only **4 variants** (ST-01, EH-01, EH-02, SVG-01) have approved, controlled PoCs that trigger an actual browser `alert()`.
- **DVWA** proved to be the most stable target for PoC automation. 
- **bWAPP** occasionally crashed the Playwright Chromium instance when injecting actual `<script>` tags due to server-side connection drops.

### 2. Evaluated but Excluded Targets
We attempted to test the tool on modern applications, but they were excluded due to architectural incompatibilities:
- **OWASP Juice Shop (Angular SPA):** The tool successfully typed the marker and submitted the search, but because Juice Shop is a Single Page Application (SPA), the page never reloads. XSS-PG's Playwright script waits for navigation, causing a `Timeout`/`Input not visible` error.
- **Mutillidae II:** Encountered Chromium `net::ERR_FAILED` connection issues and strict dual-input login requirements.
- **XSSMaze:** Designed for API-driven fuzzing. The `basic` endpoints do not contain traditional HTML `<input>` forms for Playwright to interact with.

##  Why PayloadsAllTheThings is Not Fully Integrated (Yet)
As requested by industry feedback, we evaluated integrating the massive [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) library. 

**Current Limitations:**
XSS-PG is designed as a curated teaching tool, not an automated fuzzer. It relies on single-page form submissions. PayloadsAllTheThings contains thousands of complex bypasses (e.g., DOM clobbering, CSP bypass, polyglots) that require a dedicated fuzzing architecture to execute and detect properly. 

**Future Enhancements (Roadmap to Industry Readiness):**
To make XSS-PG capable of handling PayloadsAllTheThings, the following features are proposed:
1. **Fuzzing Mode:** A feature to iterate through a user-provided `.txt` file of payloads (like PayloadsAllTheThings) and automatically log successful `alert()` triggers without manual confirmation.
2. **SPA Support:** Enhanced Playwright scripts that wait for JavaScript DOM updates (e.g., `networkidle` or mutation observers) rather than just page navigation.
3. **DOM XSS Detection:** Hooking into `document.write` or `innerHTML` to detect DOM-based XSS dynamically.

## ⚙️ How to Use the Tool (Step-by-Step Setup)

### 1. Start the Vulnerable Applications (Docker)
Open a terminal and start both containers:

# Start DVWA on port 8081
```text
docker run -d -p 127.0.0.1:8081:80 --name dvwa vulnerables/web-dvwa
```

# Start bWAPP on port 8080
```text
docker run -d --name bwapp -p 127.0.0.1:8080:80 raesene/bwapp
```
### 2. Launch XSS-PG
powershell
```text
python -m src.xsspg.cli
```

### 3. Target Configuration: DVWA (Recommended for PoC)
Target URL: http://127.0.0.1:8081

- Testing Page: /vulnerabilities/xss_r/
- Input Selector: input[name='name']
- Submit Selector: input[type='submit']
- Login: Yes (/login.php | User: admin | Pass: password)

### 3. Target Configuration: bWAPP (For Reflection Analysis)
Target URL: http://127.0.0.1:8080

- Testing Page: /xss_get.php
- Input Selector: input[name='firstname']
- Submit Selector: button[name='form']
- Login: Yes (/login.php | User: bee | Pass: bug)

(⚠️ CRITICAL: Do NOT use input[type='submit'] for bWAPP. The page has 3 submit buttons, which causes Playwright to fail. You must use button[name='form'] to target the specific "Go" button).

### 4. Run Assessment
Choose Full Assessment for the 45 payload reflection test.
Choose Variant Assessment to test the 4 specific PoC alerts.
Important: When prompted "Does the harmless marker appear in the resulting page content?", you must manually type yes and press Enter.

Ethical Considerations, Safety Controls and Limitations
- Authorization: Explicit confirmation is required at startup.
- Safe Defaults & Localhost Scope: The configure_target() function rejects remote hosts and only permits 127.0.0.1 or localhost. This guarantees the tool cannot be accidentally run against an unauthorized target.
- Browser Egress: Playwright HTTP requests are allowed only to the validated target origin.
- Data Handling: No target data is collected or exported. All findings are stored locally in src/xsspg/output/xss_pg_results.jsonl.
- Kill Switch: Select Q or press Ctrl+C to stop; Playwright context/browser cleanup runs even when the test is interrupted.
- Limitations: XSS-PG is designed for traditional form-based applications. It cannot currently handle Single Page Applications (SPAs) like Juice Shop, nor complex API-driven endpoints like XSSMaze.

Why PayloadsAllTheThings is Not Fully Integrated (Yet)
As requested by industry feedback, we evaluated integrating the massive PayloadsAllTheThings library.
XSS-PG is designed as a curated teaching tool, not an automated fuzzer. PayloadsAllTheThings contains thousands of complex bypasses that require a dedicated fuzzing architecture.

Future Enhancements:

- Fuzzing Mode: Add a feature to ingest a .txt file of payloads and automatically iterate through them, logging successful alerts without manual confirmation.
- SPA & DOM Support: Upgrade the Playwright script to use mutation observers to handle React/Angular applications.
- Automated DOM XSS Detection: Implement hooks into document.write and innerHTML to catch DOM-based XSS.

Rules of Engagement
- Authorized scope: Local Docker containers at 127.0.0.1:8080 (bWAPP) and 127.0.0.1:8081 (DVWA) only.
- Testing window: Run during the group's planned lab or assessment session; stop when the session ends.
- Permitted technique: One harmless JavaScript alert payload submitted to DVWA Reflected XSS, or Reflection Markers submitted to DVWA/bWAPP.
- Prohibited actions: Remote targets, other hosts or ports, crawling, bulk scanning, stored payloads, credential attacks, cookie/session access, exfiltration, persistence, denial-of-service, and attempts to bypass protections on real systems.
- Emergency stop: Select Q, press Ctrl+C, close the browser, and stop the Docker labs.
- Evidence handling: Retain only screenshots and test output that contain no personal or sensitive information.

Responsible Disclosure
This project is designed for local training targets. No third-party vulnerability report should be created from tests against DVWA or bWAPP. If a separate, explicitly authorized assessment identifies a real vulnerability, follow the system owner's written reporting process, include reproducible non-destructive evidence, and coordinate remediation before public disclosure.

Legal Notice
Use only the local lab or systems covered by explicit written authorization. Unauthorized computer access or testing may engage the Malaysian Computer Crimes Act 1997 and other applicable laws. This notice is educational and is not legal advice.

References
- DVWA official repository: https://github.com/digininja/DVWA
- bWAPP official repository: https://github.com/raesene/bWAPP
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings
- Playwright Python documentation: https://playwright.dev/python/
- Malaysian Computer Crimes Act 1997: https://lom.agc.gov.my/
