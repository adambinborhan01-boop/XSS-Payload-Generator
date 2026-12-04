"""
browser_test.py - XSS-PG Browser Assessment Engine

Purpose:
- Manage controlled browser-based XSS assessments.
- Perform Reflection Analysis using approved harmless markers.
- Perform Reflected XSS Proof-of-Concept testing using approved PoCs.
- Support configurable testing pages and input selectors.
- Handle authorized application login and browser sessions.
- Configure and verify DVWA security settings when required.
- Collect returned HTML for context assessment.

Security:
- Only authorized localhost targets are supported.
- Enforces same-origin navigation and request restrictions.
- Uses approved harmless markers for Reflection Analysis.
- Uses only predefined and approved PoC definitions.
- Does not access external websites.
- Does not perform data exfiltration.
- Closes browser sessions and clears credential references.
"""

from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, unquote

from .security import ScopeError, normalize_local_target
from .markers import ALLOWED_MARKERS
from .poc_payloads import (
    POC_DEFINITIONS,
    get_variant_poc_definition,
)


@dataclass(frozen=True)
class BrowserTestResult:
    completed: bool
    message: str
    target: str
    test_case: str = "Reflection Analysis"
    reflection_detected: bool = None
    javascript_executed: bool = None


def validate_page_url(target: str, page_path: str) -> str:

    base = normalize_local_target(target)

    if not isinstance(page_path, str) or not page_path.strip():
        raise ScopeError("Page path cannot be empty.")

    page_path = page_path.strip()
    parts = urlsplit(page_path)

    if (
        parts.scheme
        or parts.netloc
        or not parts.path.startswith("/")
        or parts.path.startswith("//")
        or "\\" in page_path
        or "\x00" in page_path
        or any(ord(character) < 32 for character in page_path)
    ):
        raise ScopeError("Invalid testing page path.")

    decoded_path = unquote(parts.path)

    if any(
        segment in {".", ".."}
        for segment in decoded_path.split("/")
    ):
        raise ScopeError("Path traversal is not permitted.")

    page_url = urljoin(
        base.rstrip("/") + "/",
        page_path.lstrip("/"),
    )

    base_parts = urlsplit(base)
    page_parts = urlsplit(page_url)

    if (
        page_parts.scheme != base_parts.scheme
        or page_parts.hostname != base_parts.hostname
        or page_parts.port != base_parts.port
        or page_parts.username is not None
        or page_parts.password is not None
    ):
        raise ScopeError(
            "Page URL is outside the configured local scope."
        )

    return page_url


def _is_same_origin(request_url: str, target: str) -> bool:

    try:
        request_parts = urlsplit(request_url)
        target_parts = urlsplit(target)

        return (
            request_parts.scheme == target_parts.scheme
            and request_parts.hostname == target_parts.hostname
            and request_parts.port == target_parts.port
            and request_parts.username is None
            and request_parts.password is None
        )

    except (ValueError, TypeError):
        return False


def _is_safe_marker(marker: str) -> bool:

    return (
        isinstance(marker, str)
        and marker in ALLOWED_MARKERS
    )


def _find_visible_field(page, selectors):

    for selector in selectors:
        fields = page.locator(selector)

        for index in range(fields.count()):
            candidate = fields.nth(index)

            if candidate.is_visible() and candidate.is_enabled():
                return candidate

    return None


def _login_fields_still_visible(page) -> bool:

    try:
        password_fields = page.locator(
            "input[type='password']"
        )

        for index in range(password_fields.count()):
            if password_fields.nth(index).is_visible():
                return True

        return False

    except Exception:
        return True


def _operator_prompt(message: str):

    try:
        return input(message)

    except (EOFError, KeyboardInterrupt):
        return None


def _validate_unique_visible_element(page, selector, description):

    if not isinstance(selector, str) or not selector.strip():
        raise ValueError(
            f"{description} selector cannot be empty."
        )

    locator = page.locator(selector.strip())
    count = locator.count()

    if count != 1:
        raise RuntimeError(
            f"{description} selector matched {count} elements. "
            "It must match exactly one element."
        )

    element = locator.first

    if not element.is_visible():
        raise RuntimeError(f"{description} is not visible.")

    if not element.is_enabled():
        raise RuntimeError(f"{description} is disabled.")

    return element


def _wait_for_unique_visible_element(
    page,
    selector,
    description,
    timeout_ms,
):

    if not isinstance(selector, str) or not selector.strip():
        raise ValueError(
            f"{description} selector cannot be empty."
        )

    locator = page.locator(selector.strip())

    try:
        locator.first.wait_for(
            state="visible",
            timeout=timeout_ms,
        )

    except Exception as exc:
        raise RuntimeError(
            f"{description} did not become visible. "
            f"Selector: {selector}. "
            f"Current page: {page.url}"
        ) from exc

    return _validate_unique_visible_element(
        page,
        selector,
        description,
    )


def _automatic_login(
    page,
    login_url: str,
    target: str,
    username: str,
    password: str,
    timeout_ms: int,
):

    if not username or not password:
        raise RuntimeError("Username or password is missing.")

    print("\n[*] Opening configured login page...")

    page.goto(
        login_url,
        wait_until="domcontentloaded",
        timeout=timeout_ms,
    )

    if not _is_same_origin(page.url, target):
        raise RuntimeError(
            "Login page redirected outside the configured local target."
        )

    username_field = _find_visible_field(
        page,
        [
            "input[name='username']",
            "input#username",
            "input[autocomplete='username']",
            "input[name='user']",
            "input[type='text']",
        ],
    )

    password_field = _find_visible_field(
        page,
        [
            "input[name='password']",
            "input#password",
            "input[autocomplete='current-password']",
            "input[type='password']",
        ],
    )

    if username_field is None or password_field is None:
        raise RuntimeError(
            "Login fields could not be identified. "
            "Check the login page and its field selectors."
        )

    print("[+] Login fields identified.")

    username_field.fill(username)
    password_field.fill(password)

    login_path = urlsplit(page.url).path.rstrip("/") or "/"

    submit_button = _find_visible_field(
        page,
        [
            "input[name='Login']",
            "button[type='submit']",
            "input[type='submit']",
            "button:has-text('Login')",
        ],
    )

    if submit_button is None:
        raise RuntimeError(
            "Login submit button could not be identified. "
            "Inspect the login page HTML."
        )

    print("[*] Submitting application login form...")
    submit_button.click()

    try:
        page.wait_for_function(
            """
            (loginPath) => {
                const currentPath =
                    window.location.pathname.replace(/\\/$/, "") || "/";

                const passwordField =
                    document.querySelector("input[type='password']");

                return (
                    currentPath !== loginPath ||
                    !passwordField ||
                    passwordField.offsetParent === null
                );
            }
            """,
            arg=login_path,
            timeout=timeout_ms,
        )

    except Exception as exc:
        raise RuntimeError(
            "Login could not be verified. "
            "Check the configured credentials and login form."
        ) from exc

    if not _is_same_origin(page.url, target):
        raise RuntimeError(
            "Login navigation is outside the configured local target."
        )

    if _login_fields_still_visible(page):
        raise RuntimeError(
            "Login could not be verified because the password "
            "field remains visible."
        )

    print("[+] Login state changed and no visible password field remains.")
    print(f"[+] Current browser page: {page.url}")


def _configure_dvwa_security(
    page,
    context,
    target: str,
    security_settings: dict,
    timeout_ms: int,
):
    """Configure and verify the DVWA security level."""

    if not isinstance(security_settings, dict):
        raise RuntimeError("DVWA security settings are missing.")

    if not security_settings.get("supported"):
        raise RuntimeError(
            "DVWA security configuration is not enabled."
        )

    configuration_page = security_settings.get(
        "configuration_page",
        "/security.php",
    )

    selector = security_settings.get(
        "selector",
        "select[name='security']",
    )

    submit_selector = security_settings.get(
        "submit_selector",
        "input[name='seclev_submit']",
    )

    security_level = security_settings.get(
        "default_level",
        "low",
    )

    available_levels = security_settings.get(
        "available_levels",
        [],
    )

    if security_level not in available_levels:
        raise RuntimeError(
            "The requested DVWA security level is not supported."
        )

    security_url = validate_page_url(
        target,
        configuration_page,
    )

    if security_settings.get("requires_user_confirmation", True):
        answer = _operator_prompt(
            f"\nConfigure DVWA security level to "
            f"'{security_level.upper()}'? (Y/N): "
        )

        if answer is None or answer.strip().lower() != "y":
            raise RuntimeError(
                "DVWA security configuration was cancelled. "
                "Assessment will not continue."
            )

    print("\n========== DVWA SECURITY CONFIGURATION ==========")
    print("[*] Opening DVWA security settings...")

    page.goto(
        security_url,
        wait_until="domcontentloaded",
        timeout=timeout_ms,
    )

    if not _is_same_origin(page.url, target):
        raise RuntimeError(
            "DVWA security page redirected outside the configured target."
        )

    if _login_fields_still_visible(page):
        raise RuntimeError(
            "DVWA authentication is required before changing security settings."
        )

    security_select = _wait_for_unique_visible_element(
        page,
        selector,
        "DVWA security selector",
        timeout_ms,
    )

    submit_button = _wait_for_unique_visible_element(
        page,
        submit_selector,
        "DVWA security submit control",
        timeout_ms,
    )

    print(
        f"[*] Selecting DVWA security level: "
        f"{security_level.upper()}"
    )

    security_select.select_option(security_level)

    print("[*] Submitting DVWA security configuration...")

    submit_button.click()

    try:
        page.wait_for_load_state(
            "domcontentloaded",
            timeout=timeout_ms,
        )
    except Exception:
        pass

    if not _is_same_origin(page.url, target):
        raise RuntimeError(
            "DVWA security configuration navigated outside the local target."
        )

    setting_name = security_settings.get(
        "setting_name",
        "security",
    )

    cookies = context.cookies(target)

    actual_level = next(
        (
            cookie["value"]
            for cookie in cookies
            if cookie["name"] == setting_name
        ),
        None,
    )

    if actual_level != security_level:
        raise RuntimeError(
            "[SECURITY LEVEL NOT CONFIRMED] "
            f"Expected '{security_level}', but received "
            f"'{actual_level}'. Assessment cannot continue."
        )

    print(
        f"[+] DVWA security level successfully confirmed: "
        f"{actual_level.upper()}"
    )

    return actual_level


class BrowserAssessmentSession:

    def __init__(
        self,
        target: str,
        test_cases=None,
        testing_config=None,
        security_settings=None,
        login_required: bool = False,
        login_path: str = "/login.php",
        username: str = None,
        password: str = None,
        timeout_ms: int = 15000,
    ):

        self.target = normalize_local_target(target)

        self.login_required = login_required
        self.login_path = login_path

        self.username = username
        self.password = password

        self.timeout_ms = timeout_ms
        self.security_settings = security_settings

        self.testing_config = testing_config or {}
        self.test_cases = list(test_cases or [])

        self.playwright = None
        self.browser = None
        self.context = None
        self.page = None

        self._dvwa_security_configured = False

    def __enter__(self):

        try:
            from playwright.sync_api import sync_playwright

        except ImportError as exc:
            raise RuntimeError(
                "Playwright is not installed. Run "
                "'pip install playwright' and "
                "'playwright install chromium'."
            ) from exc

        if self.login_required:
            if not self.username or not self.password:
                raise RuntimeError("Login credentials are missing.")

            login_url = validate_page_url(
                self.target,
                self.login_path,
            )
        else:
            login_url = None

        print("\n[*] Starting Chromium browser...")

        self.playwright = sync_playwright().start()

        try:
            self.browser = self.playwright.chromium.launch(
                headless=False,
                args=["--no-proxy-server"],
            )

            self.context = self.browser.new_context(
                service_workers="block",
            )

            def local_only(route):

                request_url = route.request.url

                if _is_same_origin(request_url, self.target):
                    route.continue_()
                else:
                    route.abort()

            self.context.route("**/*", local_only)

            self.page = self.context.new_page()
            self.page.set_default_timeout(self.timeout_ms)

            print("[+] Chromium browser started.")

            if self.login_required:
                _automatic_login(
                    page=self.page,
                    login_url=login_url,
                    target=self.target,
                    username=self.username,
                    password=self.password,
                    timeout_ms=self.timeout_ms,
                )

            return self

        except Exception:
            self.__exit__(None, None, None)
            raise

    def _configure_security_if_required(self):

        if self._dvwa_security_configured:
            return

        if self.security_settings is None:
            return

        _configure_dvwa_security(
            page=self.page,
            context=self.context,
            target=self.target,
            security_settings=self.security_settings,
            timeout_ms=self.timeout_ms,
        )

        self._dvwa_security_configured = True

    def _open_testing_page(self, page_path):

        page_url = validate_page_url(
            self.target,
            page_path,
        )

        self.page.goto(
            page_url,
            wait_until="domcontentloaded",
            timeout=self.timeout_ms,
        )

        if not _is_same_origin(self.page.url, self.target):
            raise ScopeError(
                "Testing page redirected outside the configured local target."
            )

        print(f"[*] Current testing page: {self.page.url}")

    def _prepare_marker(self, page_path, input_selector, marker):

        if not _is_safe_marker(marker):
            raise ValueError(
                "Only approved harmless markers are permitted."
            )

        if (
            not isinstance(input_selector, str)
            or not input_selector.strip()
        ):
            raise ValueError("Input selector cannot be empty.")

        self._open_testing_page(page_path)

        print("[*] Waiting for the configured input...")

        field = self.page.locator(input_selector.strip())

        try:
            field.first.wait_for(
                state="visible",
                timeout=max(self.timeout_ms, 20000),
            )

        except Exception as exc:
            raise RuntimeError(
                "The configured input did not become visible. "
                f"Selector: {input_selector}. "
                f"Current page: {self.page.url}. "
                "Check the page, authentication state and selector."
            ) from exc

        field = _validate_unique_visible_element(
            self.page,
            input_selector,
            "Input field",
        )

        field.fill(marker)

        print("[+] Configured input was located.")
        print("[+] Harmless marker placed in the input.")

    def analyze_reflection(
        self,
        page_path: str,
        input_selector: str,
        submit_selector: str,
        marker: str,
    ) -> BrowserTestResult:

        assessment_mode = "Reflection Analysis"

        try:
            if (
                not isinstance(submit_selector, str)
                or not submit_selector.strip()
            ):
                raise ValueError(
                    "A Submit CSS Selector is required for Reflection Analysis."
                )

            self._prepare_marker(
                page_path,
                input_selector,
                marker,
            )

            submit_button = _validate_unique_visible_element(
                self.page,
                submit_selector,
                "Submit control",
            )

            print("\n========== REFLECTION ANALYSIS ==========")
            print("[+] Harmless marker is ready.")
            print("[+] Configured Submit control was identified.")
            print("[!] This method will submit the configured form.")
            print("[!] No JavaScript execution test is performed.")

            print("\n[*] Submitting the configured testing form...")
            submit_button.click()

            try:
                self.page.wait_for_load_state(
                    "domcontentloaded",
                    timeout=self.timeout_ms,
                )
            except Exception:
                pass

            if not _is_same_origin(self.page.url, self.target):
                raise ScopeError(
                    "Form submission navigated outside the configured local target."
                )

            print("[+] Form submission completed.")
            print(f"[+] Resulting page: {self.page.url}")

            answer = _operator_prompt(
                "\nDoes the harmless marker appear in the resulting "
                "page content?\n"
                "(yes/no/undefined): "
            )

            if answer is None:
                return BrowserTestResult(
                    False,
                    "[ASSESSMENT CANCELLED] The form was submitted, "
                    "but no reflection observation was recorded.",
                    self.target,
                    assessment_mode,
                )

            answer = answer.strip().lower()

            if answer == "y":
                return BrowserTestResult(
                    True,
                    "[MARKER REFLECTED] The operator reported that "
                    "the harmless marker appeared in the resulting "
                    "page content. This does not confirm JavaScript "
                    "execution or XSS.",
                    self.target,
                    assessment_mode,
                    reflection_detected=True,
                    javascript_executed=False,
                )
            
            answer = answer.strip().lower()

            if answer in ("yes", "y"):
                return BrowserTestResult(
                    True,
                    "[MARKER REFLECTED] The operator reported that "
                    "the harmless marker appeared in the resulting "
                    "page content. This does not confirm JavaScript "
                    "execution or XSS.",
                    self.target,
                    assessment_mode,
                    reflection_detected=True,
                    javascript_executed=False,
                )

            if answer in ("no", "n"):
                return BrowserTestResult(
                    True,
                    "[MARKER NOT REFLECTED] The operator reported "
                    "that the harmless marker did not appear in "
                    "the resulting page content.",
                    self.target,
                    assessment_mode,
                    reflection_detected=False,
                    javascript_executed=False,
                )

            if answer in ("undefined", "u"):
                return BrowserTestResult(
                    True,
                    "[INCONCLUSIVE] The operator could not determine "
                    "whether the harmless marker appeared in the "
                    "resulting page content.",
                    self.target,
                    assessment_mode,
                )

            return BrowserTestResult(
                False,
                "[INVALID SELECTION] The form was submitted, "
                "but no valid reflection observation was recorded.",
                self.target,
                assessment_mode,
            )

        except Exception as exc:
            return BrowserTestResult(
                False,
                f"[BROWSER ERROR] {type(exc).__name__}: {exc}",
                self.target,
                assessment_mode,
            )

    def analyze_poc(
        self,
        page_path: str,
        input_selector: str,
        submit_selector: str,
        variant_id: str,
    ) -> BrowserTestResult:

        assessment_mode = "Reflected XSS Proof-of-Concept"

        try:
            if (
                not isinstance(submit_selector, str)
                or not submit_selector.strip()
            ):
                raise ValueError(
                    "A Submit CSS Selector is required for PoC assessment."
                )

            if (
                not isinstance(variant_id, str)
                or not variant_id.strip()
            ):
                raise ValueError("A valid variant ID is required.")

            variant_id = variant_id.strip().upper()

            variant_mapping = get_variant_poc_definition(variant_id)

            if not isinstance(variant_mapping, dict):
                raise ValueError(
                    f"No PoC mapping exists for {variant_id}."
                )

            poc_definition = variant_mapping.get("poc")

            if not isinstance(poc_definition, dict):
                raise ValueError(
                    f"No controlled PoC is assigned to {variant_id}."
                )

            approved_poc = None

            for poc in POC_DEFINITIONS.values():
                if poc == poc_definition:
                    approved_poc = poc
                    break

            if approved_poc is None:
                raise ValueError(
                    "The selected variant references a PoC "
                    "that is not in the approved definitions catalogue."
                )

            payload = approved_poc.get("value")
            expected_alert = approved_poc.get("expected_alert")

            if not isinstance(payload, str) or not payload:
                raise ValueError("The approved PoC payload is invalid.")

            if not isinstance(expected_alert, str) or not expected_alert:
                raise ValueError("The expected alert message is invalid.")

            if (
                not isinstance(input_selector, str)
                or not input_selector.strip()
            ):
                raise ValueError("Input selector cannot be empty.")

            print("\n========== REFLECTED XSS PoC ==========")
            print(f"[+] Selected variant: {variant_id}")
            print(
                f"[+] Approved PoC: "
                f"{approved_poc.get('poc_id', 'Unknown')} - "
                f"{approved_poc.get('name', 'Controlled PoC')}"
            )

            self._configure_security_if_required()

            self._open_testing_page(page_path)

            input_field = _wait_for_unique_visible_element(
                self.page,
                input_selector,
                "Input field",
                max(self.timeout_ms, 20000),
            )

            submit_button = _wait_for_unique_visible_element(
                self.page,
                submit_selector,
                "Submit control",
                max(self.timeout_ms, 20000),
            )

            input_field.fill(payload)

            print("\n[DEBUG] Input verification")
            print(f"[DEBUG] Input value: {input_field.input_value()}")
            print(f"[DEBUG] Input name: {input_field.get_attribute('name')}")
            print(f"[DEBUG] Input type: {input_field.get_attribute('type')}")

            form = input_field.locator("xpath=ancestor::form[1]")

            print(f"[DEBUG] Form count: {form.count()}")

            if form.count() == 1:
                print(f"[DEBUG] Form method: {form.get_attribute('method')}")
                print(f"[DEBUG] Form action: {form.get_attribute('action')}")

            print("[+] Approved PoC placed in the configured input.")
            print("[+] Submit control identified.")
            print("[!] Submitting the configured form.")

            detected_dialogs = []

            def handle_dialog(dialog):

                print("\n[DEBUG] Browser dialog detected.")
                print(f"[DEBUG] Dialog type: {dialog.type}")
                print(f"[DEBUG] Dialog message: {dialog.message}")

                detected_dialogs.append({
                    "type": dialog.type,
                    "message": dialog.message,
                })

                if dialog.type == "alert":
                    dialog.accept()
                else:
                    dialog.dismiss()

                print("[DEBUG] Dialog handled.")

            self.page.on("dialog", handle_dialog)

            try:
                print(f"[DEBUG] Page before submission: {self.page.url}")

                submit_button.click()

                print(f"[DEBUG] Page after click: {self.page.url}")
                print(f"[DEBUG] Dialogs captured: {len(detected_dialogs)}")

                try:
                    self.page.wait_for_load_state(
                        "domcontentloaded",
                        timeout=self.timeout_ms,
                    )
                except Exception as exc:
                    print(f"[DEBUG] Navigation wait: {exc}")

                print(f"[DEBUG] Final page URL: {self.page.url}")
                print(f"[DEBUG] Final dialog count: {len(detected_dialogs)}")

                if not _is_same_origin(self.page.url, self.target):
                    raise ScopeError(
                        "Form submission navigated outside the configured local target."
                    )

                self.page.wait_for_timeout(3000)

            finally:
                self.page.remove_listener("dialog", handle_dialog)

            javascript_executed = any(
                dialog["type"] == "alert"
                and dialog["message"] == expected_alert
                for dialog in detected_dialogs
            )

            unexpected_alerts = [
                dialog
                for dialog in detected_dialogs
                if (
                    dialog["type"] == "alert"
                    and dialog["message"] != expected_alert
                )
            ]

            try:
                resulting_html = self.page.content()
                resulting_text = self.page.locator("body").inner_text(
                    timeout=3000
                )

                reflection_detected = (
                    payload in resulting_html
                    or payload in resulting_text
                )

            except Exception:
                reflection_detected = False

            print("\n--- PoC Assessment Observations ---")
            print(
                "[+] Expected JavaScript alert detected: "
                f"{'YES' if javascript_executed else 'NO'}"
            )
            print(
                "[+] Input payload reflected: "
                f"{'YES' if reflection_detected else 'NO'}"
            )
            print(
                "[+] Unexpected alert dialogs detected: "
                f"{len(unexpected_alerts)}"
            )

            if javascript_executed and reflection_detected:
                message = (
                    "[JAVASCRIPT EXECUTED] The expected browser alert "
                    "was detected. "
                    "[INPUT REFLECTED] The PoC payload was also found "
                    "in the resulting page content. "
                    "This confirms execution for this tested input "
                    "and context only."
                )

            elif javascript_executed:
                message = (
                    "[JAVASCRIPT EXECUTED] The expected browser alert "
                    "was detected. "
                    "[INPUT NOT DETECTED IN RESULT] The payload was "
                    "not found by the resulting-page reflection check. "
                    "Execution was observed, but reflection was not confirmed."
                )

            elif reflection_detected:
                message = (
                    "[REFLECTED BUT NOT EXECUTED] The PoC payload "
                    "was found in the resulting page content, but "
                    "the expected browser alert was not detected. "
                    "Reflection alone does not confirm XSS."
                )

            else:
                message = (
                    "[EXECUTION NOT OBSERVED] The expected browser "
                    "alert was not detected. "
                    "[INPUT NOT DETECTED IN RESULT] The payload was "
                    "not found by the resulting-page reflection check. "
                    "This result does not prove that the application is secure."
                )

            if unexpected_alerts:
                message += (
                    f" [UNEXPECTED ALERTS] "
                    f"{len(unexpected_alerts)} other alert dialog(s) "
                    "were detected."
                )

            return BrowserTestResult(
                True,
                message,
                self.target,
                assessment_mode,
                reflection_detected=reflection_detected,
                javascript_executed=javascript_executed,
            )

        except Exception as exc:
            return BrowserTestResult(
                False,
                f"[BROWSER ERROR] {type(exc).__name__}: {exc}",
                self.target,
                assessment_mode,
            )

    def collect_context_html(self, page_path: str) -> str:

        print("\n========== CONTEXT HTML COLLECTION ==========")

        self._open_testing_page(page_path)

        print("[*] Collecting current page HTML...")

        html_source = self.page.content()

        if not isinstance(html_source, str) or not html_source.strip():
            raise RuntimeError(
                "The testing page returned empty HTML content."
            )

        max_html_size = 2 * 1024 * 1024

        if len(html_source.encode("utf-8")) > max_html_size:
            raise RuntimeError(
                "The returned HTML exceeds the 2 MB assessment limit."
            )

        print("[+] HTML collection completed.")
        print(f"[+] HTML characters collected: {len(html_source)}")

        return html_source

    def __exit__(
        self,
        exc_type,
        exc_value,
        traceback,
    ):

        if self.context is not None:
            try:
                self.context.close()
            except Exception:
                pass

            self.context = None

        if self.browser is not None:
            try:
                self.browser.close()
            except Exception:
                pass

            self.browser = None

        if self.playwright is not None:
            try:
                self.playwright.stop()
            except Exception:
                pass

            self.playwright = None

        self.page = None
        self.username = None
        self.password = None

        print("\n[*] Browser session closed.")
        print("[*] Browser credential references cleared.")
