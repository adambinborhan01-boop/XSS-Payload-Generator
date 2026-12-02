
"""
browser_test.py - XSS-PG Local Browser Assessment

Provides configurable browser observation for authorized local
web applications.

Features:
- Configurable target URL
- Configurable testing page
- Configurable input selector
- Local target validation
- Same-origin request protection
- Automatic login using configured credentials
- Reuse of one authenticated browser session
- Harmless marker observation
- Input Observation mode
- Manual Reflection Review mode
- Browser timeout handling
- Automatic browser cleanup

Automated submission of testing markers and JavaScript
execution are not performed by this module.
"""

import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from .security import ScopeError, normalize_local_target


# --------------------------------------------------
# RESULT MODEL
# --------------------------------------------------

@dataclass(frozen=True)
class BrowserTestResult:
    completed: bool
    message: str
    target: str
    test_case: str = "Input Observation"


# --------------------------------------------------
# URL SCOPE VALIDATION
# --------------------------------------------------

def validate_page_url(target: str, page_path: str) -> str:
    """Build a page URL while keeping it on the configured origin."""

    base = normalize_local_target(target)

    if not isinstance(page_path, str) or not page_path.strip():
        raise ScopeError("Page path cannot be empty.")

    page_path = page_path.strip()

    if "://" in page_path:
        raise ScopeError("Full URLs are not accepted as page paths.")

    if "\\" in page_path:
        raise ScopeError("Backslashes are not allowed in page paths.")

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


# --------------------------------------------------
# SAME-ORIGIN REQUEST PROTECTION
# --------------------------------------------------

def _is_same_origin(request_url: str, target: str) -> bool:
    """Check whether a request belongs to the configured origin."""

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


# --------------------------------------------------
# MARKER VALIDATION
# --------------------------------------------------

def _is_safe_marker(marker: str) -> bool:
    """Accept only simple, non-executable test markers."""

    return bool(
        isinstance(marker, str)
        and re.fullmatch(
            r"[A-Za-z0-9_-]{1,200}",
            marker,
        )
    )


# --------------------------------------------------
# LOGIN FIELD DETECTION
# --------------------------------------------------

def _find_visible_field(page, selectors):
    """Find the first visible and enabled matching field."""

    for selector in selectors:
        fields = page.locator(selector)

        for index in range(fields.count()):
            candidate = fields.nth(index)

            if candidate.is_visible() and candidate.is_enabled():
                return candidate

    return None


# --------------------------------------------------
# LOGIN STATUS CHECK
# --------------------------------------------------

def _login_fields_still_visible(page) -> bool:
    """Check whether a visible password field remains."""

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


# --------------------------------------------------
# OPERATOR INPUT
# --------------------------------------------------

def _operator_prompt(message: str):
    """Safely request operator input from the terminal."""

    try:
        return input(message)

    except EOFError:
        return None

    except KeyboardInterrupt:
        return None


# --------------------------------------------------
# AUTOMATIC LOGIN
# --------------------------------------------------

def _automatic_login(
    page,
    login_url: str,
    target: str,
    username: str,
    password: str,
    timeout_ms: int,
):
    """
    Enter the credentials configured in XSS-PG Setup.

    Credentials are used only in memory.
    The login form is submitted automatically.
    """

    if not username or not password:
        raise RuntimeError(
            "Username or password is missing."
        )

    print("\n[*] Opening configured login page...")

    page.goto(
        login_url,
        wait_until="domcontentloaded",
        timeout=timeout_ms,
    )

    # Verify the login page belongs to the configured origin.
    if not _is_same_origin(page.url, target):
        raise RuntimeError(
            "Login page redirected outside the configured local target."
        )

    # Locate username field.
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

    # Locate password field.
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

    # Enter configured credentials.
    username_field.fill(username)
    password_field.fill(password)

    print("[+] Credentials entered automatically.")

    login_path = (
        urlsplit(page.url).path.rstrip("/") or "/"
    )

    # Find the login form submit button.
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
            "Inspect the login page HTML and configure "
            "the correct selector."
        )

    print("[*] Submitting application login form...")

    submit_button.click()

    # Wait until the password field disappears or the URL changes.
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

    except Exception:
        raise RuntimeError(
            "Login could not be verified. "
            "Check the configured credentials and login form."
        )

    # Correct same-origin verification.
    if not _is_same_origin(page.url, target):
        raise RuntimeError(
            "Login navigation is outside the configured local target."
        )

    # Check whether the login form is still visible.
    if _login_fields_still_visible(page):
        raise RuntimeError(
            "Login could not be verified because the password "
            "field remains visible."
        )

    print("[+] Login state changed and no visible password field remains.")
    print("[+] Login page check completed.")
    print(f"[+] Current browser page: {page.url}")

    # Note:
    # This is a basic login-state check, not definitive proof
    # that the application accepted the credentials.


# --------------------------------------------------
# BROWSER ASSESSMENT SESSION
# --------------------------------------------------

class BrowserAssessmentSession:
    """
    Manage one browser session for multiple test cases.

    The browser and authenticated context remain open until
    the assessment manager finishes processing the test cases.
    """

    def __init__(
        self,
        target: str,
        login_required: bool = False,
        login_path: str = "/login.php",
        username: str = None,
        password: str = None,
        timeout_ms: int = 10000,
    ):

        self.target = normalize_local_target(target)

        self.login_required = login_required
        self.login_path = login_path

        self.username = username
        self.password = password

        self.timeout_ms = timeout_ms

        self.playwright = None
        self.browser = None
        self.context = None
        self.page = None

    # --------------------------------------------------
    # START SESSION
    # --------------------------------------------------

    def __enter__(self):
        """Start Chromium and authenticate once if required."""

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
                raise RuntimeError(
                    "Login credentials are missing."
                )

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

            # Same-origin request protection.
            def local_only(route):

                request_url = route.request.url

                if _is_same_origin(request_url, self.target):
                    route.continue_()

                else:
                    route.abort()

            self.context.route(
                "**/*",
                local_only,
            )

            self.page = self.context.new_page()

            self.page.set_default_timeout(
                self.timeout_ms
            )

            print("[+] Chromium browser started.")

            # Authenticate once.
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

            # Clean up resources if session startup fails.
            self.__exit__(None, None, None)
            raise

    # --------------------------------------------------
    # OBSERVE MARKER
    # --------------------------------------------------

    def observe_marker(
        self,
        page_path: str,
        input_selector: str,
        marker: str,
        manual_review: bool = False,
    ) -> BrowserTestResult:
        """
        Observe one harmless marker using the existing session.

        Input Observation:
            Place a harmless marker without submitting the form.

        Manual Reflection Review:
            Allow the operator to manually interact with the
            application and record the observation.
        """

        assessment_mode = (
            "Manual Reflection Review"
            if manual_review
            else "Input Observation"
        )

        try:

            # Validate page URL.
            page_url = validate_page_url(
                self.target,
                page_path,
            )

            # Validate marker.
            if not _is_safe_marker(marker):
                raise ValueError(
                    "Only harmless alphanumeric markers are permitted."
                )

            # Validate selector.
            if (
                not isinstance(input_selector, str)
                or not input_selector.strip()
            ):
                raise ValueError(
                    "Input selector cannot be empty."
                )

            print("\n[*] Opening configured testing page...")

            self.page.goto(
                page_url,
                wait_until="domcontentloaded",
                timeout=self.timeout_ms,
            )

            # Verify that navigation stayed within scope.
            if not _is_same_origin(self.page.url, self.target):
                raise ScopeError(
                    "Testing page redirected outside the configured local target."
                )

            print(f"[*] Current testing page: {self.page.url}")
            print("[*] Waiting for the lesson input to load...")

            # WebGoat loads lesson content dynamically after the
            # initial page has loaded. Wait for the configured input
            # to become visible before counting or interacting with it.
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
                    "Check the lesson URL, authentication state, "
                    "and input selector."
                ) from exc

            # Confirm that exactly one matching input exists.
            field_count = field.count()

            if field_count != 1:
                raise RuntimeError(
                    f"Input selector matched {field_count} elements. "
                    "It must match exactly one element."
                )

            if not field.is_visible():
                raise RuntimeError(
                    "Selected input is not visible."
                )

            if not field.is_enabled():
                raise RuntimeError(
                    "Selected input is disabled."
                )

            # Place harmless marker.
            field.fill(marker)

            print("[+] Configured input was located.")
            print("[+] Harmless marker placed in the input.")

            # ------------------------------------------
            # INPUT OBSERVATION
            # ------------------------------------------

            if not manual_review:

                return BrowserTestResult(
                    True,
                    "[OBSERVATION COMPLETED] The configured "
                    "input was located and a harmless marker "
                    "was placed. The testing form was not submitted.",
                    self.target,
                    "Input Observation",
                )

            # ------------------------------------------
            # MANUAL REFLECTION REVIEW
            # ------------------------------------------

            print(
                "\n========== MANUAL REFLECTION REVIEW =========="
            )

            print("[!] The Chromium browser will remain open.")
            print("[!] Inspect the testing page.")
            print("[!] You may interact with the application manually.")
            print("[!] XSS-PG will not submit the testing form.")

            answer = _operator_prompt(
                "\nAfter completing your manual interaction "
                "and inspecting the resulting page, press ENTER "
                "to record your observation: "
            )

            if answer is None:
                return BrowserTestResult(
                    False,
                    "[REVIEW CANCELLED] Terminal input was unavailable.",
                    self.target,
                    assessment_mode,
                )

            print("\nSelect the result of your manual inspection:")

            print("[1] Marker observed in the resulting page content")
            print("[2] Marker not observed in the resulting page content")
            print("[3] Unable to determine")

            observation = _operator_prompt(
                "Enter your choice (1/2/3): "
            )

            if observation is None:
                return BrowserTestResult(
                    False,
                    "[REVIEW CANCELLED] No observation was recorded.",
                    self.target,
                    assessment_mode,
                )

            observation = observation.strip()

            if observation == "1":

                return BrowserTestResult(
                    True,
                    "[MARKER OBSERVED] The operator reported "
                    "that the harmless marker appeared in the "
                    "resulting page content. This observation "
                    "does not confirm JavaScript execution or XSS.",
                    self.target,
                    assessment_mode,
                )

            if observation == "2":

                return BrowserTestResult(
                    True,
                    "[MARKER NOT OBSERVED] The operator reported "
                    "that the harmless marker did not appear in "
                    "the resulting page content. This does not "
                    "prove that the application is secure.",
                    self.target,
                    assessment_mode,
                )

            if observation == "3":

                return BrowserTestResult(
                    True,
                    "[INCONCLUSIVE] The operator could not "
                    "determine whether the marker appeared. "
                    "No XSS conclusion can be made.",
                    self.target,
                    assessment_mode,
                )

            return BrowserTestResult(
                False,
                "[INVALID SELECTION] No valid observation "
                "was recorded.",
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

    # --------------------------------------------------
    # CLOSE SESSION
    # --------------------------------------------------

    def __exit__(
        self,
        exc_type,
        exc_value,
        traceback,
    ):
        """Close browser resources and clear credential references."""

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
