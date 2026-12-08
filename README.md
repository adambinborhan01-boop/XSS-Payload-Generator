# XSS-PG: XSS Payload Generator & Automated Testing Tool

## 📖 Project Overview
XSS-PG is a curated, safety-first educational tool designed to help security learners understand and verify XSS (Cross-Site Scripting) vulnerabilities in local applications. It automates the submission of harmless markers and controlled Proof-of-Concept (PoC) payloads using Playwright, while strictly enforcing localhost-only boundaries.

## 🎯 Assessment Summary (Latest Update)
The tool was rigorously tested against multiple vulnerable applications to evaluate its reflection analysis and PoC automation capabilities. A total of **45 payload variants** across 9 categories were tested.

### Tested Targets & Results
| Target Application | Port | Assessment Mode | Results |
| :--- | :--- | :--- | :--- |
| **DVWA** (Damn Vulnerable Web App) | `8081` | Reflection Analysis | **45/45 Completed** (100% Marker Reflected) |
| **DVWA** | `8081` | Reflected XSS PoC | **4/4 Alerts Detected** (ST-01, EH-01, EH-02, SVG-01) |
| **bWAPP** (Buggy Web App) | `8080` | Reflection Analysis | **45/45 Completed** (100% Marker Reflected) |

*Note: bWAPP required the specific submit selector `button[name='form']` to avoid matching multiple elements on the page.*

## 🚀 Key Findings & Limitations

### 1. Real PoC Automation (The "4 Real Tests")
While all 45 variants can be tested for reflection, only **4 variants** (ST-01, EH-01, EH-02, SVG-01) have approved, controlled PoCs that trigger an actual browser `alert()`.
- **DVWA** proved to be the most stable target for PoC automation. 
- **bWAPP** occasionally crashed the Playwright Chromium instance when injecting actual `<script>` tags due to server-side connection drops.

### 2. Evaluated but Excluded Targets
We attempted to test the tool on modern applications, but they were excluded due to architectural incompatibilities:
- **OWASP Juice Shop (Angular SPA):** The tool successfully typed the marker and submitted the search, but because Juice Shop is a Single Page Application (SPA), the page never reloads. XSS-PG's Playwright script waits for navigation, causing a `Timeout`/`Input not visible` error.
- **Mutillidae II:** Encountered Chromium `net::ERR_FAILED` connection issues and strict dual-input login requirements.
- **XSSMaze:** Designed for API-driven fuzzing. The `basic` endpoints do not contain traditional HTML `<input>` forms for Playwright to interact with.

## 🛠️ Why PayloadsAllTheThings is Not Fully Integrated (Yet)
As requested by industry feedback, we evaluated integrating the massive [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) library. 

**Current Limitations:**
XSS-PG is designed as a curated teaching tool, not an automated fuzzer. It relies on single-page form submissions. PayloadsAllTheThings contains thousands of complex bypasses (e.g., DOM clobbering, CSP bypass, polyglots) that require a dedicated fuzzing architecture to execute and detect properly. 

**Future Enhancements (Roadmap to Industry Readiness):**
To make XSS-PG capable of handling PayloadsAllTheThings, the following features are proposed:
1. **Fuzzing Mode:** A feature to iterate through a user-provided `.txt` file of payloads (like PayloadsAllTheThings) and automatically log successful `alert()` triggers without manual confirmation.
2. **SPA Support:** Enhanced Playwright scripts that wait for JavaScript DOM updates (e.g., `networkidle` or mutation observers) rather than just page navigation.
3. **DOM XSS Detection:** Hooking into `document.write` or `innerHTML` to detect DOM-based XSS dynamically.

## ⚙️ How to Use the Tool
1. Ensure Docker is running (DVWA on `8081`, bWAPP on `8080`).
2. Start the tool:
   ```bash
   python -m src.xsspg.cli

3. Configure Target: Set to http://127.0.0.1:8081 (DVWA).
4. Configure Page: Path /vulnerabilities/xss_r/, Input input[name='name'], Submit input[type='submit'].
5. Run Assessment: Choose Full Assessment for 45 payloads, or Variant Assessment to test the 4 specific PoC alerts.

Disclaimer: This tool is strictly for educational purposes and authorized local testing only. Never use it against external targets without explicit permission.
