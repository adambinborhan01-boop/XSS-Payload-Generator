# XSS Payload Generator & Tester (XSS-PG)

XSS-PG is a small Python command-line tool for generating one harmless proof-of-execution payload and verifying it against the **Reflected XSS (Low)** training module in a locally hosted **Damn Vulnerable Web Application (DVWA)** instance.

## Attack category

**Web Application Attack — Cross-Site Scripting (XSS)**
**Selected subtype:** Reflected XSS, tested against DVWA at the Low security level.

XSS-PG is intentionally limited to this one training scenario. It is not a general-purpose vulnerability scanner.

> **Scope:** local DVWA lab only. The tool does not scan arbitrary sites, crawl applications, test stored/DOM XSS, steal credentials, access cookies, exfiltrate data, persist, or perform filter-evasion.

## What it does

1. Requires an explicit authorization confirmation.
2. Accepts only `http://localhost:4280` or `http://127.0.0.1:4280`. IPv6 loopback is not currently supported by the supplied Compose binding.
3. Checks that the service presents the DVWA login page before proceeding.
4. Generates a fixed alert-only payload for DVWA's Reflected XSS `name` parameter.
5. Uses Playwright to log in, set the session's DVWA security level to **Low**, and open the Reflected XSS module.
6. Separates payload preparation from submission: after an operator checkpoint, XSS-PG places the payload in the `name` field but does not submit it. It reports that the payload is prepared and waits at a second checkpoint. Only a subsequent Enter submits the form.
7. Restricts browser HTTP requests and WebSocket connections to the validated local origin, reports each testing stage, verifies the expected browser alert, and closes the browser after the test. Option 2 uses five operator checkpoints: after Chromium starts, after login succeeds, after Low security is confirmed, before preparing the payload, and after preparation but immediately before submission. In visible mode, the successful browser alert remains open until the user presses Enter in the terminal.

A matching browser alert is the proof-of-execution signal. An HTTP response that merely contains the payload is not reported as a verified XSS finding.

## Attack lifecycle mapping

The tool demonstrates a constrained portion of the ethical hacking lifecycle:

| Lifecycle stage | XSS-PG activity | Boundary |
|---|---|---|
| Reconnaissance / target identification | Validates the explicitly authorized loopback target and checks for the DVWA login-page signature. | No internet-wide discovery or host scanning. |
| Scanning / input identification | Opens DVWA's Reflected XSS training module and locates its `name` input. | No crawling or discovery of other application inputs. |
| Payload preparation | Generates the fixed alert-only proof payload and places it in the form after an operator checkpoint. | No obfuscation, filter bypass, cookie access or data collection. |
| Exploitation / delivery | Submits the prepared payload only after a separate operator checkpoint. | One test against DVWA Reflected XSS at Low security. |
| Verification | Confirms that the browser displayed the expected `XSS-PG` JavaScript alert. | A reflected string without the matching browser alert is not reported as verified. |
| Reporting | Displays the result in the terminal; the operator may retain local screenshots as evidence. | The tool does not collect target data or generate a remote report. |

Maintaining access, persistence and covering tracks are deliberately outside this project's scope.

## Screenshots and test evidence

The repository's `docs/screenshots/` directory contains terminal and browser evidence from the local DVWA lab. Selected examples:

![XSS-PG application startup](docs/screenshots/01%20%E2%80%94%20Application%20startup.png)

![XSS-PG successful reflected XSS verification](docs/screenshots/03%20%E2%80%94%20Successful%20XSS%20verification%201.png)

Additional evidence: [payload generation](docs/screenshots/02%20%E2%80%94%20Payload%20generation.png) · [browser verification capture](docs/screenshots/03.1%20%E2%80%94%20Successful%20XSS%20verification%202.png) · [automated test output](docs/screenshots/04%20%E2%80%94%20Automated%20testing.png) · [DVWA Low configuration](docs/screenshots/05%20%E2%80%94%20DVWA%20configuration.png) · [authorization declined](docs/screenshots/06-authorization-declined.png) · [invalid credentials](docs/screenshots/07-invalid-credentials.png) · [DVWA unavailable](docs/screenshots/08-dvwa-unavailable.png) · [Ctrl+C interruption](docs/screenshots/09-ctrl-c-interruption.png) · [payload prepared but not submitted](docs/screenshots/10-prepared-but-not-submitted%20state.png).

## Requirements

- Python 3.10 or newer
- Docker Desktop / Docker Engine with Docker Compose v2
- Playwright Chromium

## 1. Start the DVWA lab

This repository includes a minimal Compose file based on the official `digininja/DVWA` project configuration. It publishes the DVWA web service only on the local loopback interface.

From the XSS-PG project directory:

```bash
docker compose up -d
```

Open the setup page:

```text
http://127.0.0.1:4280/setup.php
```

Select **Create / Reset Database**. Then open:

```text
http://127.0.0.1:4280/login.php
```

The standard disposable DVWA lab credentials are:

```text
Username: admin
Password: password
```

Change neither the host binding nor the port mapping to expose DVWA to a LAN or the public internet. DVWA is intentionally vulnerable.

Useful Docker commands:

```bash
docker compose ps
docker compose logs -f dvwa
docker compose down
```

`docker compose down` stops and removes the containers but leaves the named database volume. To remove the lab database as well, use `docker compose down -v`.

## 2. Install XSS-PG

Create and activate a virtual environment.

**Windows PowerShell:**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the dependency and browser:

```bash
python -m pip install -r requirements.txt
python -m playwright install chromium
```

## 3. Run

From the project root:

```bash
python -m pip install -e .
xss-pg
```

Alternatively, without installing the package:

**Windows PowerShell:**

```powershell
$env:PYTHONPATH = "src"
python -m xsspg.cli
```

**macOS / Linux:**

```bash
PYTHONPATH=src python -m xsspg.cli
```

The application displays the legal notice and asks for authorization before checking the target. The default target is `http://127.0.0.1:4280`.

Choose **1** to display the payload or **2** to run the browser verification. Option 2 is deliberately operator-controlled: after Chromium starts, after login succeeds, after Low security is confirmed, before placing the payload in the form, and again after the payload is prepared but before submission, XSS-PG pauses and requires Enter before proceeding. These are operator checkpoints, not repeated legal authorization prompts. Press `Ctrl+C` at any checkpoint to abort; browser resources are closed during cleanup. The browser opens visibly by default. When the expected `XSS-PG` alert appears, the tool displays its message and keeps the browser dialog open until you press Enter in the terminal. Enter the DVWA credentials when prompted (press Enter to use the standard lab password `password`); the password is not saved by XSS-PG. Use `--headless` to run Chromium without a visible window or final browser-alert pause; all five operator checkpoints remain enabled.

```bash
python -m xsspg.cli --target http://127.0.0.1:4280 --headless
```

### Configure a local form with two required inputs

For a locally hosted bWAPP form that requires both First Name and Last Name:

1. Choose **Configure Target** and select **Custom**. Enter the local base URL only, such as `http://127.0.0.1:8080`.
2. Choose **Configure Testing Page & Input** and enter the relative bWAPP page path.
3. Enter a CSS selector for the First Name input, then a selector for the Last Name input as the additional input.
4. Enter the Submit button selector.

For example, the selectors may look like `input[name='firstname']` and `input[name='lastname']`; inspect the page to confirm the actual names. Each assessment fills both configured inputs with the same approved test value and submits the form once. Leave the additional selector blank for a one-input form. The target must remain on localhost, and you must be authorized to test it.

## 4. Run tests

```bash
python -m unittest discover -s tests -v
```

The automated unit tests cover target-scope validation, payload generation, DVWA fingerprint recognition, browser-origin/payload guards, authentication-state handling, operator-checkpoint order, preparation-before-submission sequencing, timeout handling, and browser/context cleanup on interruption. The Playwright lifecycle tests use mocks; a real browser integration test still requires the local DVWA Docker lab, working credentials, and Playwright Chromium.

## Test scenario

XSS-PG uses the DVWA **Reflected XSS** module and its `name` GET parameter. The tool authenticates to DVWA, sets the test browser's security cookie to `low`, then submits the alert-only proof payload. It reports a verified result only when the browser dialog contains the expected `XSS-PG` marker.

The default demonstration payload is:

```html
<script>alert("XSS-PG")</script>
```

This is intentionally limited to a visible alert. Do not replace it with payloads that access cookies, credentials, local storage, or transmit data.

## Ethical considerations, safety controls and limitations

- **Authorization:** explicit confirmation is required at startup.
- **Scope:** target scheme, host and port are fixed to local HTTP loopback on port 4280; target paths, URL credentials and remote hosts are rejected.
- **Target identification:** the application checks for DVWA's login-page signature before starting a browser and reports connection refusal/timeouts without exposing raw operating-system error text.
- **Browser egress:** Playwright HTTP requests and WebSocket connections are allowed only to the validated target origin. Service workers are blocked so they cannot bypass Playwright request routing. This is an application-level lab safeguard, not a replacement for an operating-system firewall. The tool does not claim to control unrelated browser traffic mechanisms such as WebRTC.
- **Test scope:** only the Reflected XSS module at Low security is exercised.
- **Credentials:** requested interactively and used only for the local DVWA login session; not written to files or displayed.
- **Data handling:** no target data is collected or exported.
- **Kill switch:** select `Q` or press `Ctrl+C` to stop; Playwright context/browser cleanup runs even when the test is interrupted.
- **Limitations:** this is a controlled proof-of-concept tester, not a general-purpose XSS scanner. A successful result demonstrates execution of this one test payload in this one DVWA configuration; a negative result does not prove the application is free of XSS.

## Rules of Engagement

- **Authorized scope:** the local DVWA container at `127.0.0.1:4280` only.
- **Testing window:** run during the group's planned lab or assessment session; stop when the session ends.
- **Permitted technique:** one harmless JavaScript alert payload submitted to DVWA Reflected XSS at Low security.
- **Prohibited actions:** remote targets, other hosts or ports, crawling, bulk scanning, stored payloads, credential attacks, cookie/session access, exfiltration, persistence, denial-of-service, and attempts to bypass protections on real systems.
- **Emergency stop:** select `Q`, press `Ctrl+C`, close the browser, and stop the Docker lab with `docker compose down`.
- **Evidence handling:** retain only screenshots and test output that contain no personal or sensitive information.

## Responsible disclosure

This project is designed for a local training target. No third-party vulnerability report should be created from tests against DVWA. If a separate, explicitly authorized assessment identifies a real vulnerability, follow the system owner's written reporting process, include reproducible non-destructive evidence, avoid accessing or retaining unrelated data, and coordinate remediation before public disclosure.

## Legal notice

Use only the local lab or systems covered by explicit written authorization. Unauthorized computer access or testing may engage the Malaysian Computer Crimes Act 1997 and other applicable laws. This notice is educational and is not legal advice.

## References

- DVWA official repository and documentation: https://github.com/digininja/DVWA
- DVWA Reflected XSS module source: https://github.com/digininja/DVWA/tree/master/vulnerabilities/xss_r
- Playwright Python documentation: https://playwright.dev/python/
- Malaysian Computer Crimes Act 1997: https://lom.agc.gov.my/ (refer to the official legislation portal)

## Project status

Current development baseline: 41 automated unit tests pass. The project team has also completed a live Windows demonstration against its local DVWA Reflected XSS (Low) module, including the separate payload-preparation and submission checkpoints and visible browser alert. Browser lifecycle unit tests use mocked Playwright objects; they supplement but do not replace the live DVWA demonstration. Repeat the documented installation and live test when preparing a clean release candidate.
